/**
 * Paths someone typed, judged for the platform the scanner runs on (#106).
 * Every case runs for both platforms here, on whatever machine runs the
 * tests: the platform is an argument, or `process.platform` set for one call.
 */
import { readdirSync, readFileSync } from 'fs';
import { join, resolve } from 'path';
import ts from 'typescript';

import { parseScannerConfig } from '../src/config';
import { resolveOutputs } from '../src/outputs';
import { isAbsoluteCleanPath, isCleanPath, pathPlatform, type PathPlatform } from '../src/paths';
import { isSecretFilePath } from '../src/secrets';

const abs = (v: string, platform: PathPlatform, max = 1024) => isAbsoluteCleanPath(v, { max, platform });

/** Run `fn` with `process.platform` set to `platform`, and put it back. */
function onPlatform<T>(platform: NodeJS.Platform, fn: () => T): T {
    const original = Object.getOwnPropertyDescriptor(process, 'platform');
    if (original === undefined) throw new Error('process.platform has no descriptor');
    Object.defineProperty(process, 'platform', { ...original, value: platform });
    try {
        return fn();
    } finally {
        Object.defineProperty(process, 'platform', original);
    }
}

describe('isAbsoluteCleanPath on POSIX: unchanged', () => {
    it.each(['/', '/etc/scanent', '/var/lib/scanent/out', '/a/b..c/d', '/a/.b/c'])('accepts %j', (v) => {
        expect(abs(v, 'posix')).toBe(true);
    });
    it.each([
        ['relative', 'etc/scanent'],
        ['empty', ''],
        ['a .. segment', '/var/../etc'],
        ['a trailing .. segment', '/var/..'],
        ['a newline', '/var/a\nb'],
        ['a NUL', '/var/a\u0000b'],
        ['DEL', '/var/a\u007fb'],
        ['a Windows drive path', 'C:\\scan'],
        ['a UNC path', '\\\\server\\share\\scan'],
    ])('refuses %s', (_name, v) => {
        expect(abs(v, 'posix')).toBe(false);
    });
    it('keeps a backslash a character, as POSIX does', () => {
        expect(abs('/var/a\\..\\b', 'posix')).toBe(true);
    });
    it('caps the length', () => {
        expect(abs(`/${'a'.repeat(1023)}`, 'posix')).toBe(true);
        expect(abs(`/${'a'.repeat(1024)}`, 'posix')).toBe(false);
        expect(abs(`/${'a'.repeat(4095)}`, 'posix', 4096)).toBe(true);
    });
});

describe('isAbsoluteCleanPath on Windows', () => {
    it.each([
        'C:\\scan',
        'c:\\scan\\out',
        'C:/scan/out',
        'D:\\',
        'C:\\Program Files\\scanent\\config.json',
        '\\\\server\\share',
        '\\\\server\\share\\scanent\\out',
        '//server/share/scanent',
        'C:\\scan\\nullable.txt',
        'C:\\scan\\console',
        'C:\\scan\\com10',
    ])('accepts %j', (v) => {
        expect(abs(v, 'win32')).toBe(true);
    });
    it.each([
        ['a .. segment after a backslash', 'C:\\scan\\..\\Windows'],
        ['a .. segment after a slash', 'C:/scan/../Windows'],
        ['a .. segment in a UNC path', '\\\\server\\share\\..\\other'],
        ['.. as the share', '\\\\server\\..\\x'],
        ['a drive-relative path', 'C:scan'],
        ['a root-relative path', '\\scan'],
        ['a POSIX path', '/etc/scanent'],
        ['a relative path', 'scan\\out'],
        ['a bare drive', 'C:'],
        ['a UNC path with no share', '\\\\server'],
        ['the \\\\?\\ prefix', '\\\\?\\C:\\scan'],
        ['the \\\\.\\ prefix', '\\\\.\\pipe\\scan'],
        ['the //?/ prefix', '//?/C:/scan'],
        ['the //./ prefix', '//./PhysicalDrive0'],
        ['a device name', 'C:\\scan\\NUL'],
        ['a device name in lower case', 'C:\\scan\\con'],
        ['a device name with an extension', 'C:\\scan\\con.txt'],
        ['a device name with a trailing dot', 'C:\\scan\\aux.'],
        ['a device name with a space before its extension', 'C:\\scan\\nul .txt'],
        ['a device name as a directory', 'C:\\com1\\scan'],
        ['an LPT device', 'C:\\scan\\LPT9'],
        ['an alternate data stream', 'C:\\scan\\file.txt:hidden'],
        ['a pipe character', 'C:\\scan\\a|b'],
        ['a question mark', 'C:\\scan\\a?b'],
        ['a star', 'C:\\scan\\*'],
        ['a quote', 'C:\\scan\\"a"'],
        ['angle brackets', 'C:\\scan\\<a>'],
        ['a newline', 'C:\\scan\\a\nb'],
        ['DEL', 'C:\\scan\\a\u007fb'],
        ['empty', ''],
    ])('refuses %s', (_name, v) => {
        expect(abs(v, 'win32')).toBe(false);
    });
});

describe('isCleanPath: no .. segment, no control character, relative allowed', () => {
    it('splits on a backslash on Windows only', () => {
        expect(isCleanPath('keys\\..\\other', 'win32')).toBe(false);
        expect(isCleanPath('keys\\..\\other', 'posix')).toBe(true);
        expect(isCleanPath('keys/../other', 'posix')).toBe(false);
        expect(isCleanPath('keys/../other', 'win32')).toBe(false);
    });
    it('accepts a relative path on both', () => {
        expect(isCleanPath('scanent', 'posix')).toBe(true);
        expect(isCleanPath('scanent\\signing.key', 'win32')).toBe(true);
    });
    it('refuses a control character on both', () => {
        expect(isCleanPath('a\tb', 'posix')).toBe(false);
        expect(isCleanPath('a\u007fb', 'win32')).toBe(false);
    });
});

describe('the platform is read when a path is judged', () => {
    it('follows process.platform', () => {
        expect(onPlatform('win32', () => pathPlatform())).toBe('win32');
        expect(onPlatform('linux', () => pathPlatform())).toBe('posix');
        expect(onPlatform('darwin', () => pathPlatform())).toBe('posix');
    });
});

describe('every caller judges paths through paths.ts', () => {
    const config = (patch: Record<string, unknown>) => ({
        estate: 'acme',
        scanner: { agentId: 'agt', signingKeyEnv: 'SCANNER_SIGNING_KEY' },
        outputs: [{ kind: 'stdout' }],
        schedule: { everyHours: 24 },
        sources: [{ kind: 'code', product: 'langchain', roots: [{ label: 'app', path: 'C:\\srv\\app' }] }],
        ...patch,
    });
    const codeRoot = (path: string) => config({ sources: [{ kind: 'code', product: 'langchain', roots: [{ label: 'app', path }] }] });

    it('a secret file path', () => {
        expect(onPlatform('win32', () => isSecretFilePath('C:\\ProgramData\\scanent\\key'))).toBe(true);
        expect(onPlatform('win32', () => isSecretFilePath('C:\\ProgramData\\..\\key'))).toBe(false);
        expect(onPlatform('linux', () => isSecretFilePath('C:\\ProgramData\\scanent\\key'))).toBe(false);
        expect(onPlatform('linux', () => isSecretFilePath('/run/secrets/key'))).toBe(true);
    });

    it("a code root, the file output's directory and the inventory file in the configuration", () => {
        expect(() => onPlatform('win32', () => parseScannerConfig(codeRoot('C:\\src\\app')))).not.toThrow();
        expect(() => onPlatform('win32', () => parseScannerConfig(codeRoot('C:\\src\\..\\Windows')))).toThrow(/sources\.0\.roots\.0\.path/);
        expect(() => onPlatform('linux', () => parseScannerConfig(codeRoot('C:\\src\\app')))).toThrow(/sources\.0\.roots\.0\.path/);
        expect(() => onPlatform('win32', () => parseScannerConfig(config({ outputs: [{ kind: 'file', dir: 'D:\\scanent\\out' }] })))).not.toThrow();
        expect(() => onPlatform('win32', () => parseScannerConfig(config({ outputs: [{ kind: 'file', dir: 'D:\\scanent\\NUL' }] })))).toThrow(/outputs\.0\.dir/);
        expect(() => onPlatform('win32', () => parseScannerConfig(config({ inventory: { path: '\\\\files\\it\\agents.csv' } })))).not.toThrow();
        // A POSIX path is not absolute on Windows, and the reverse.
        expect(() => onPlatform('win32', () => parseScannerConfig(codeRoot('/srv/app')))).toThrow(/sources\.0\.roots\.0\.path/);
        expect(() => onPlatform('linux', () => parseScannerConfig(codeRoot('/srv/app')))).not.toThrow();
    });

    it('--out', () => {
        const parsed = onPlatform('win32', () => parseScannerConfig(config({})));
        expect(onPlatform('win32', () => resolveOutputs(parsed, { out: 'C:\\scanent\\out' }))).toContainEqual({ kind: 'file', dir: 'C:\\scanent\\out' });
        expect(() => onPlatform('win32', () => resolveOutputs(parsed, { out: 'C:\\scanent\\..\\out' }))).toThrow('--out takes an absolute path with no .. segment');
        expect(() => onPlatform('linux', () => resolveOutputs(parsed, { out: 'C:\\scanent\\out' }))).toThrow('--out takes an absolute path with no .. segment');
    });

    /**
     * No other source file decides on its own what an absolute path is, or
     * splits on `/` alone to look for `..`. Read through the TypeScript AST,
     * so a comment that mentions the pattern does not count. `zip.ts` checks
     * entry NAMES inside an archive, which the zip format writes with `/` on
     * every platform: not a path on this machine.
     */
    it('no source file judges a path by its own leading slash or `..` check', () => {
        const SRC = resolve(__dirname, '..', 'src');
        const NOT_A_LOCAL_PATH = new Set(['zip.ts']);
        const files = (readdirSync(SRC, { recursive: true }) as string[]).filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts'));
        const found: string[] = [];
        for (const rel of files) {
            if (rel === 'paths.ts' || NOT_A_LOCAL_PATH.has(rel)) continue;
            const sf = ts.createSourceFile(rel, readFileSync(join(SRC, rel), 'utf8'), ts.ScriptTarget.Latest, true);
            const visit = (node: ts.Node): void => {
                if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
                    const method = node.expression.name.text;
                    const arg = node.arguments[0];
                    const literal = arg !== undefined && ts.isStringLiteral(arg) ? arg.text : null;
                    if (method === 'startsWith' && literal === '/') found.push(`${rel}: startsWith('/')`);
                    if (method === 'includes' && literal === '..') {
                        const target = node.expression.expression;
                        if (ts.isCallExpression(target) && ts.isPropertyAccessExpression(target.expression) && target.expression.name.text === 'split') {
                            found.push(`${rel}: split(…).includes('..')`);
                        }
                    }
                }
                ts.forEachChild(node, visit);
            };
            visit(sf);
        }
        expect(files.length).toBeGreaterThan(50);
        expect(found).toEqual([]);
    });
});
