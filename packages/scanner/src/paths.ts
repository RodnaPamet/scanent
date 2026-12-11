/**
 * Whether a path someone typed is one the scanner may use: the one place
 * that decides it, for every platform the scanner runs on (#106).
 *
 * Every caller used to assume POSIX: absolute meant a leading `/`, and the
 * `..` check split on `/` alone. On Windows that refused `C:\scan` and
 * `\\server\share\scan`, and let `C:\scan\..\elsewhere` through, which is the
 * half that matters. The platform is read when a path is judged, never when
 * this module loads, so a test can judge both kinds on one machine.
 *
 * Pure: it reads no file and resolves nothing.
 */

export type PathPlatform = 'win32' | 'posix';

/** The platform the scanner is running on, as far as paths are concerned. */
export function pathPlatform(): PathPlatform {
    return process.platform === 'win32' ? 'win32' : 'posix';
}

/** A control character: below U+0020, or DEL. */
const hasControlCharacter = (v: string): boolean => [...v].some((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f);

const segmentsOf = (v: string, platform: PathPlatform): string[] => v.split(platform === 'win32' ? /[\\/]/ : '/');

/**
 * No `..` segment and no control character. Relative paths pass: this is the
 * check for an argument the caller then resolves against its working
 * directory. On Windows a segment ends at `\` as well as at `/`.
 */
export function isCleanPath(v: string, platform: PathPlatform = pathPlatform()): boolean {
    return !segmentsOf(v, platform).includes('..') && !hasControlCharacter(v);
}

/** A Windows device name, which names a device whatever directory it is in, and with any extension. */
const WINDOWS_DEVICE = /^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(\..*)?$/i;

/** Characters a Windows path segment cannot hold. `:` is judged separately (the drive). */
const WINDOWS_FORBIDDEN = /[<>"|?*]/;

function isAbsoluteWindowsPath(v: string): boolean {
    // `\\?\` and `\\.\` (and their `/` spellings) skip Windows' own path
    // checks or name a device namespace: never a place to read or write.
    if (/^[\\/]{2}[?.][\\/]/.test(v)) return false;
    let rest: string;
    const drive = /^[A-Za-z]:[\\/]/.exec(v);
    if (drive !== null) {
        rest = v.slice(drive[0].length);
    } else {
        // \\server\share\…: a server and a share, each a non-empty name.
        const unc = /^[\\/]{2}([^\\/]+)[\\/]([^\\/]+)(?:[\\/]|$)/.exec(v);
        if (unc === null) return false; // C:foo, \foo and foo are relative to something
        rest = v.slice(unc[0].length);
        if ([unc[1], unc[2]].some((name) => name === '.' || name === '..' || name.includes(':') || WINDOWS_FORBIDDEN.test(name))) return false;
    }
    // A second `:` is an alternate data stream (`file.txt:hidden`).
    if (rest.includes(':') || WINDOWS_FORBIDDEN.test(rest)) return false;
    // Windows drops trailing dots and spaces before it looks a name up, so `NUL .txt` is still NUL.
    return !rest.split(/[\\/]/).some((segment) => WINDOWS_DEVICE.test(segment.replace(/[. ]+$/, '').replace(/ +(?=\.)/, '')));
}

/**
 * An absolute path with no `..` segment and no control character, at most
 * `max` characters long.
 *
 *   - On POSIX: it starts with `/`.
 *   - On Windows: a drive path (`C:\…` or `C:/…`) or a UNC path
 *     (`\\server\share\…`). It refuses the `\\?\` and `\\.\` prefixes, a
 *     reserved device name as any segment (`NUL`, `con.txt`, `COM1`), a `:`
 *     anywhere but after the drive letter, and the characters `<>"|?*`. A
 *     drive-relative `C:foo`, a root-relative `\foo` and a POSIX `/foo` are
 *     not absolute there.
 */
export function isAbsoluteCleanPath(v: string, opts: { readonly max: number; readonly platform?: PathPlatform }): boolean {
    const platform = opts.platform ?? pathPlatform();
    if (v.length === 0 || v.length > opts.max || !isCleanPath(v, platform)) return false;
    return platform === 'win32' ? isAbsoluteWindowsPath(v) : v.startsWith('/');
}
