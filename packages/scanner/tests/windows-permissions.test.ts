/**
 * Permission bits on Windows (#106, step 2). Windows keeps none: Node reports
 * 0o666 for every file and 0o777 for every directory there. So on Windows the
 * scanner judges no bits, refuses nothing on them, and never says a
 * permission check passed; who can read or write is the folder's access list,
 * which the Windows launcher checks. Every case runs on both platforms here:
 * the same mode, judged as on Windows and as on Linux.
 */
import { generateKeyPairSync } from 'crypto';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { main } from '../src/cli';
import { parseScannerConfig, type ScannerConfig } from '../src/config';
import { checkConfigMode, checkOutputDir, checkSecretFiles, type DoctorFs, type DoctorStat } from '../src/doctor/local';
import { checkInitTarget, InitRefused, SIGNING_KEY_FILE } from '../src/init/write';
import { readSecretFile, SecretFileError, type SecretFs } from '../src/secrets';
import { onPlatform, onPlatformAsync } from './helpers/platform';

/** What Node reports on Windows, whatever the access list says. */
const WINDOWS_FILE_MODE = 0o100666;
const WINDOWS_DIR_MODE = 0o40777;

const PEM = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

/** A file system of these paths, each with the mode Windows reports. */
function windowsLikeFs(files: Record<string, string>, dirs: readonly string[] = []): DoctorFs & SecretFs {
    const missing = (path: string) => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' });
    const stat = (path: string): DoctorStat & { readonly size: number } => {
        const isDir = dirs.includes(path);
        if (!isDir && files[path] === undefined) throw missing(path);
        return {
            isFile: () => !isDir,
            isDirectory: () => isDir,
            isSymbolicLink: () => false,
            mode: isDir ? WINDOWS_DIR_MODE : WINDOWS_FILE_MODE,
            size: isDir ? 0 : Buffer.byteLength(files[path] ?? ''),
        };
    };
    const read = (path: string) => {
        if (files[path] === undefined) throw missing(path);
        return Buffer.from(files[path]);
    };
    return {
        stat,
        lstat: stat,
        statSync: stat,
        readFile: read,
        readFileSync: read,
        access: (path) => void stat(path),
    };
}

const config = (extra: Record<string, unknown> = {}): ScannerConfig =>
    parseScannerConfig({
        estate: 'acme',
        scanner: { agentId: 'agt', signingKeyEnv: 'SCANNER_SIGNING_KEY' },
        schedule: { everyHours: 24 },
        sources: [{ kind: 'okta-app', orgUrl: 'https://acme.okta.com', apiTokenEnv: 'OKTA_API_TOKEN' }],
        outputs: [{ kind: 'stdout' }],
        ...extra,
    });

describe('a secret file', () => {
    const fs = windowsLikeFs({ 'C:\\keys\\okta': 'token-value\n', '/keys/okta': 'token-value\n' });

    it('is read on Windows, whatever the bits say', () => {
        expect(onPlatform('win32', () => readSecretFile('OKTA_API_TOKEN', 'C:\\keys\\okta', fs))).toBe('token-value');
    });

    it('is refused on Linux with the same bits', () => {
        expect(() => onPlatform('linux', () => readSecretFile('OKTA_API_TOKEN', '/keys/okta', fs))).toThrow(SecretFileError);
        try {
            onPlatform('linux', () => readSecretFile('OKTA_API_TOKEN', '/keys/okta', fs));
        } catch (err) {
            expect((err as SecretFileError).reason).toBe('WORLD_WRITABLE');
        }
    });

    it('is still refused on Windows for what is not about bits', () => {
        const empty = windowsLikeFs({ 'C:\\keys\\empty': '' });
        expect(() => onPlatform('win32', () => readSecretFile('OKTA_API_TOKEN', 'C:\\keys\\empty', empty))).toThrow(SecretFileError);
        expect(() => onPlatform('win32', () => readSecretFile('OKTA_API_TOKEN', 'C:\\keys\\absent', empty))).toThrow(SecretFileError);
    });
});

describe('doctor: config.mode', () => {
    const fs = windowsLikeFs({ 'C:\\scanent\\config.json': '{}', '/scanent/config.json': '{}' });

    it('is not checked on Windows, and says what is', () => {
        const check = onPlatform('win32', () => checkConfigMode(fs, 'C:\\scanent\\config.json'));
        expect(check).toMatchObject({ status: 'SKIPPED', cause: 'NOT_OBSERVABLE' });
        expect(check.detail).toContain("the folder's access list, which the Windows launcher checks");
    });

    it('warns on Linux with the same bits', () => {
        expect(onPlatform('linux', () => checkConfigMode(fs, '/scanent/config.json'))).toMatchObject({ status: 'WARN' });
    });
});

describe('doctor: secret-files', () => {
    const fs = windowsLikeFs({ 'C:\\keys\\key.pem': PEM, 'C:\\keys\\okta': 'v', '/keys/key.pem': PEM, '/keys/okta': 'v' });

    it('passes on Windows on readability alone, and says who-else-can-read was not checked', () => {
        const env = { SCANNER_SIGNING_KEY_FILE: 'C:\\keys\\key.pem', OKTA_API_TOKEN_FILE: 'C:\\keys\\okta' };
        const { check } = onPlatform('win32', () => checkSecretFiles(config(), env, fs));
        expect(check.status).toBe('PASS');
        expect(check.detail).toBe("2 credentials read from a file; who else can read them was not checked here: on Windows that is the folder's access list, which the Windows launcher checks");
    });

    it('is refused on Linux with the same bits (writable by others)', () => {
        const env = { SCANNER_SIGNING_KEY_FILE: '/keys/key.pem', OKTA_API_TOKEN_FILE: '/keys/okta' };
        expect(onPlatform('linux', () => checkSecretFiles(config(), env, fs)).check).toMatchObject({ status: 'FAIL', class: 'CONFIG' });
    });
});

describe('doctor: output.dir', () => {
    const fs = windowsLikeFs({}, ['C:\\scanent\\out', '/scanent/out']);

    it('passes on Windows when this user can write, and says the access list was not checked', () => {
        const check = onPlatform('win32', () => checkOutputDir('C:\\scanent\\out', fs, null));
        expect(check.status).toBe('PASS');
        expect(check.detail).toContain('who else can write to it was not checked here');
    });

    it('warns on Linux with the same bits', () => {
        expect(onPlatform('linux', () => checkOutputDir('/scanent/out', fs, 1000))).toMatchObject({ status: 'WARN' });
    });
});

describe('init: the target directory', () => {
    let dir: string;
    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), 'scanent-winperm-'));
        chmodSync(dir, 0o777);
    });
    afterEach(() => rmSync(dir, { recursive: true, force: true }));

    it('is not refused on Windows for its bits, and init says who-can-read was not checked', () => {
        writeFileSync(join(dir, SIGNING_KEY_FILE), PEM, { mode: 0o666 });
        chmodSync(join(dir, SIGNING_KEY_FILE), 0o666);
        const warnings = onPlatform('win32', () => checkInitTarget(dir));
        expect(warnings).toEqual([`Windows keeps no permission bits, so who can read or replace the files in ${dir} was not checked; keep the folder to your own account.`]);
    });

    it('is refused on Linux with the same bits', () => {
        expect(() => onPlatform('linux', () => checkInitTarget(dir))).toThrow(InitRefused);
    });

    it('still refuses on Windows what is not about bits: a key that is not a regular file', () => {
        chmodSync(dir, 0o700);
        const { mkdirSync } = jest.requireActual<typeof import('fs')>('fs');
        mkdirSync(join(dir, SIGNING_KEY_FILE));
        expect(() => onPlatform('win32', () => checkInitTarget(dir))).toThrow(/not a regular file/);
    });
});

describe('init: what it prints', () => {
    let dir: string;
    let err: string[];
    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), 'scanent-winperm-'));
        err = [];
        jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
        jest.spyOn(process.stderr, 'write').mockImplementation((chunk) => (err.push(String(chunk)), true));
    });
    afterEach(() => {
        jest.restoreAllMocks();
        rmSync(dir, { recursive: true, force: true });
    });

    it('lists the files with no mode on Windows, and with one on Linux', async () => {
        const answers = (outputDir: string) => {
            const path = join(dir, `answers-${outputDir.length}.json`);
            writeFileSync(path, JSON.stringify({ answers: 'scanent-init-answers/1', estate: 'acme', outputDir, sources: [{ kind: 'okta-app', orgUrl: 'https://acme.okta.com' }] }));
            return path;
        };
        expect(await onPlatformAsync('win32', () => main(['init', '--dir', join(dir, 'win'), '--answers', answers('C:\\scanent\\out')], {}))).toBe(0);
        const windows = err.join('');
        expect(windows).toContain(join(dir, 'win', 'config.json'));
        expect(windows).not.toContain('(mode 0');
        err.length = 0;
        expect(await onPlatformAsync('linux', () => main(['init', '--dir', join(dir, 'linux'), '--answers', answers('/var/lib/scanent')], {}))).toBe(0);
        expect(err.join('')).toContain(`${join(dir, 'linux', 'config.json')}  (mode 0600)`);
    });
});
