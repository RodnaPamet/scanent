/**
 * The Windows zip (#106, step 3): the Node pin, the zip's tree, the launcher
 * and what the scanner does with the launcher's marker. The build itself
 * downloads Node and runs `npm ci`, so it runs in CI's `windows-zip` job (two
 * builds, compared byte for byte, then run on Windows); here its parts run on
 * a staged tree of a few files.
 */
import { spawnSync } from 'child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import path from 'path';

import { checkConfigMode, LAUNCHER_ACL_CHECKED, LAUNCHER_ACL_ENV, type DoctorFs } from '../src/doctor/local';
import { EXIT } from '../src/exit-codes';
import { planDraft } from '../src/init/draft';
import { defaultOutputDirFor, DEFAULT_OUTPUT_DIR, planInit } from '../src/init/plan';
import type { InitAnswers } from '../src/init/answers';
import { zipArchive } from '../src/zip';
import { onPlatform } from './helpers/platform';

const REPO = path.resolve(__dirname, '..', '..', '..');
const read = (rel: string): string => readFileSync(path.join(REPO, rel), 'utf8');

interface Pin {
    readonly version: string;
    readonly file: string;
    readonly sha256: string;
    readonly signedBy: string;
}
interface Entry {
    readonly name: string;
    readonly content: Buffer;
}
interface Build {
    readNodePin(): Pin;
    readZipEntry(zip: Buffer, name: string): Buffer;
    zipEntries(o: { version: string; stage: string; nodeZipBuf: Buffer; pin: Pin }): { prefix: string; entries: Entry[] };
    LAUNCHER_FILES: readonly string[];
    notAscii(text: string): boolean;
    BuildError: new (m: string) => Error;
}
// eslint-disable-next-line @typescript-eslint/no-require-imports
const build = require(path.join(REPO, 'scripts/build-windows-zip.js')) as Build;

describe('the Node pin', () => {
    const pin = build.readNodePin();

    it('names the version\'s win-x64 zip and a sha256', () => {
        expect(pin.file).toBe(`node-v${pin.version}-win-x64.zip`);
        expect(pin.sha256).toMatch(/^[0-9a-f]{64}$/);
        expect(pin.signedBy).toMatch(/^[0-9A-F]{40}$/);
    });

    it('is the same Node major as the container image, and meets the engines floor', () => {
        const dockerfile = read('deploy/Dockerfile');
        const major = pin.version.split('.')[0];
        expect(dockerfile).toMatch(new RegExp(`^FROM node:${major}-alpine@`, 'm'));
        expect(dockerfile).toMatch(new RegExp(`^FROM gcr\\.io/distroless/nodejs${major}-`, 'm'));
        const floor = (JSON.parse(read('package.json')) as { engines: { node: string } }).engines.node.replace('>=', '').split('.').map(Number);
        const [maj, min] = pin.version.split('.').map(Number);
        expect(maj > floor[0] || (maj === floor[0] && min >= (floor[1] ?? 0))).toBe(true);
    });

    it('was signed by a key the update script lists, and that script only moves within the image\'s major', () => {
        const script = read('scripts/update-windows-node.sh');
        const keys = /^KEYS=\(([^)]*)\)$/m.exec(script)?.[1].trim().split(/\s+/) ?? [];
        expect(keys.length).toBeGreaterThan(10);
        expect(keys.every((k) => /^[0-9A-F]{40}$/.test(k))).toBe(true);
        expect(keys).toContain(pin.signedBy);
        expect(script).toContain(`=~ ^${pin.version.split('.')[0]}\\.[0-9]+\\.[0-9]+$ ]]`);
    });
});

describe('the zip\'s tree', () => {
    let stage: string;
    const pin = { version: '24.9.9', file: 'node-v24.9.9-win-x64.zip', sha256: '0'.repeat(64), signedBy: 'A'.repeat(40) };
    const nodeZipBuf = zipArchive(
        [
            { name: 'node-v24.9.9-win-x64/node.exe', content: 'MZ fake node' },
            { name: 'node-v24.9.9-win-x64/LICENSE', content: 'Node licence' },
            { name: 'node-v24.9.9-win-x64/npm.cmd', content: 'not shipped' },
        ],
        new Date('2026-01-01T00:00:00Z'),
    );
    const put = (rel: string, text: string) => {
        mkdirSync(path.dirname(path.join(stage, rel)), { recursive: true });
        writeFileSync(path.join(stage, rel), text);
    };

    beforeEach(() => {
        stage = mkdtempSync(path.join(tmpdir(), 'winzip-stage-'));
        for (const p of ['contract', 'report', 'scanner']) {
            put(`packages/${p}/package.json`, `{"name":"${p}"}`);
            put(`packages/${p}/dist/index.js`, `// ${p}`);
            put(`packages/${p}/dist/index.d.ts`, 'export {};');
        }
        put('packages/scanner/dist/cli.js', '// cli');
        put('packages/scanner/node_modules/js-yaml/index.js', '// nested');
        put('packages/report/node_modules/dep/index.js', '// report nested');
        put('node_modules/zod/index.js', '// zod');
        put('node_modules/.package-lock.json', '{}');
        put('node_modules/.bin/tsc', 'x');
        mkdirSync(path.join(stage, 'node_modules/@rodnapamet'), { recursive: true });
        mkdirSync(path.join(stage, 'node_modules/@scanent'), { recursive: true });
        symlinkSync('../../packages/contract', path.join(stage, 'node_modules/@rodnapamet/scanent-contract'));
        symlinkSync('../../packages/report', path.join(stage, 'node_modules/@scanent/report'));
        symlinkSync('../../packages/scanner', path.join(stage, 'node_modules/@scanent/scanner'));
    });
    afterEach(() => rmSync(stage, { recursive: true, force: true }));

    it('holds the launcher, Node, and the app with the workspace links made real copies', () => {
        const { prefix, entries } = build.zipEntries({ version: '9.8.7', stage, nodeZipBuf, pin });
        expect(prefix).toBe('scanent-9.8.7-windows-x64');
        const names = entries.map((e) => e.name.slice(prefix.length + 1));
        expect(names).toEqual([
            'README.txt',
            'app/LICENSE',
            'app/NOTICE',
            'app/node_modules/@rodnapamet/scanent-contract/dist/index.js',
            'app/node_modules/@rodnapamet/scanent-contract/package.json',
            'app/node_modules/@scanent/report/dist/index.js',
            'app/node_modules/@scanent/report/node_modules/dep/index.js',
            'app/node_modules/@scanent/report/package.json',
            'app/node_modules/zod/index.js',
            'app/packages/scanner/dist/cli.js',
            'app/packages/scanner/dist/index.js',
            'app/packages/scanner/node_modules/js-yaml/index.js',
            'app/packages/scanner/package.json',
            'node/LICENSE',
            'node/node.exe',
            'scanent.cmd',
            'scanent.ps1',
        ]);
        const byName = new Map(entries.map((e) => [e.name.slice(prefix.length + 1), e.content.toString('utf8')]));
        expect(byName.get('node/node.exe')).toBe('MZ fake node');
        expect(byName.get('app/node_modules/@scanent/report/package.json')).toBe('{"name":"report"}');
    });

    it('writes the launcher and README with CRLF, and the README names both versions', () => {
        const { prefix, entries } = build.zipEntries({ version: '9.8.7', stage, nodeZipBuf, pin });
        for (const f of build.LAUNCHER_FILES) {
            const text = entries.find((e) => e.name === `${prefix}/${f}`)?.content.toString('utf8') ?? '';
            expect(text.length).toBeGreaterThan(0);
            expect(text.replace(/\r\n/g, '')).not.toContain('\n');
        }
        const readme = entries.find((e) => e.name === `${prefix}/README.txt`)?.content.toString('utf8') ?? '';
        expect(readme).toContain('scanent 9.8.7 for Windows');
        expect(readme).toContain('Node.js 24.9.9');
        expect(readme).not.toMatch(/@[A-Z_]+@/);
    });

    it('gives the same bytes twice', () => {
        const when = new Date('2026-12-11T00:00:00Z');
        const a = zipArchive(build.zipEntries({ version: '9.8.7', stage, nodeZipBuf, pin }).entries, when);
        const b = zipArchive(build.zipEntries({ version: '9.8.7', stage, nodeZipBuf, pin }).entries, when);
        expect(a.equals(b)).toBe(true);
    });

    it('refuses a link in node_modules that leads outside the workspace packages', () => {
        symlinkSync('/etc', path.join(stage, 'node_modules/elsewhere'));
        expect(() => build.zipEntries({ version: '9.8.7', stage, nodeZipBuf, pin })).toThrow(/links outside the workspace packages/);
    });

    it('reads one file out of a zip, and refuses a name it does not hold', () => {
        expect(build.readZipEntry(nodeZipBuf, 'node-v24.9.9-win-x64/LICENSE').toString()).toBe('Node licence');
        expect(() => build.readZipEntry(nodeZipBuf, 'node-v24.9.9-win-x64/missing')).toThrow(/is not in the zip/);
        expect(() => build.readZipEntry(Buffer.from('not a zip at all, padded out past twenty-two bytes'), 'x')).toThrow(/not a zip/);
    });
});

describe('the launcher', () => {
    const ps1 = read('deploy/windows/scanent.ps1');
    const cmd = read('deploy/windows/scanent.cmd');

    it('is ASCII, for Windows PowerShell 5.1', () => {
        for (const text of [ps1, cmd, read('deploy/windows/README.txt')]) expect(build.notAscii(text)).toBe(false);
        expect(build.notAscii('caf\u00e9')).toBe(true);
        expect(ps1).toMatch(/^#Requires -Version 5\.1$/m);
    });

    it('refuses with the scanner\'s own configuration exit code', () => {
        expect(ps1).toMatch(new RegExp(`^\\$ExitConfig = ${EXIT.CONFIG}$`, 'm'));
        expect(ps1).toMatch(/^\s+exit \$ExitConfig$/m);
    });

    it('sets the marker the doctor reads, only after the configuration folder was checked', () => {
        expect(ps1).toContain(`if ($ConfigChecked) { $env:${LAUNCHER_ACL_ENV} = '${LAUNCHER_ACL_CHECKED}' } else { Remove-Item Env:${LAUNCHER_ACL_ENV}`);
    });

    it('trusts exactly you, SYSTEM, Administrators, TrustedInstaller and CREATOR OWNER with write rights', () => {
        const trusted = /^\$Trusted = @\(([^)]*)\)$/m.exec(ps1)?.[1] ?? '';
        expect(trusted.split(',').map((s) => s.trim())).toEqual(['$Me', "'S-1-5-18'", "'S-1-5-32-544'", "'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'", "'S-1-3-0'"]);
    });

    it('runs Node with every argument as given, and passes its exit code on', () => {
        expect(ps1).toMatch(/^& \$Node \$Cli @args\r?\nexit \$LASTEXITCODE$/m);
        expect(cmd).toContain('powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0scanent.ps1" %*');
        expect(cmd).toContain('exit /b %ERRORLEVEL%');
    });

    it('works when started from a PowerShell 7 window: its own modules, not 7\'s', () => {
        // 5.1 inherits 7's PSModulePath and cannot load 7's Microsoft.PowerShell.Security (Get-Acl): CI's first run.
        expect(cmd).toMatch(/^setlocal\r?\nset "PSModulePath="\r?\npowershell\.exe /m);
        expect(ps1).toContain('Import-Module (Join-Path $PSHOME "Modules\\$m\\$m.psd1")');
        expect(ps1.indexOf('Import-Module')).toBeLessThan(ps1.indexOf('Get-Acl'));
    });

    it('parses (where pwsh is installed; always on CI)', () => {
        const probe = spawnSync('pwsh', ['-NoProfile', '-Command', '1'], { encoding: 'utf8' });
        if (probe.status !== 0 && process.env.CI === undefined) return;
        const parse =
            '$e = $null; $null = [System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$null, [ref]$e); ' +
            '$e | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }';
        const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', parse], { input: ps1, encoding: 'utf8' });
        expect([r.status, r.stdout.trim(), r.stderr]).toEqual([0, '', '']);
    });
});

describe('doctor: the launcher\'s marker', () => {
    const fs: DoctorFs = {
        readFile: () => Buffer.from('{}'),
        stat: () => ({ isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false, mode: 0o100666, size: 2 }),
        lstat: () => ({ isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false, mode: 0o100666, size: 2 }),
        access: () => undefined,
    };
    const marker = { [LAUNCHER_ACL_ENV]: LAUNCHER_ACL_CHECKED };

    it('on Windows says the launcher checked, and stays SKIPPED: never a pass of doctor\'s own', () => {
        const check = onPlatform('win32', () => checkConfigMode(fs, 'C:\\scanent\\config.json', marker));
        expect(check).toMatchObject({ status: 'SKIPPED', cause: 'NOT_OBSERVABLE' });
        expect(check.detail).toContain("the Windows launcher checked the configuration folder's access list before this run");
        expect(check.detail).toContain("That is the launcher's check, not one made here");
    });

    it('on Windows without it, says only who would check', () => {
        const check = onPlatform('win32', () => checkConfigMode(fs, 'C:\\scanent\\config.json', { [LAUNCHER_ACL_ENV]: 'yes' }));
        expect(check.detail).not.toContain('launcher checked');
        expect(check.detail).toContain('which the Windows launcher checks');
    });

    it('off Windows is ignored: the bits are judged', () => {
        expect(onPlatform('linux', () => checkConfigMode(fs, '/scanent/config.json', marker))).toMatchObject({ status: 'WARN' });
    });
});

describe('init: the default results folder', () => {
    const answers: InitAnswers = { answers: 'scanent-init-answers/1', estate: 'acme', sources: [{ kind: 'okta-app', orgUrl: 'https://acme.okta.com' }] } as InitAnswers;
    const outputDir = (text: string) => (JSON.parse(text) as { outputs: { dir?: string }[] }).outputs[0].dir;

    it('is `out` inside the set-up folder on Windows, and /out in the container', () => {
        expect(defaultOutputDirFor('C:\\Users\\a\\scanent', 'win32')).toBe('C:\\Users\\a\\scanent\\out');
        expect(defaultOutputDirFor('/home/a/scanent', 'posix')).toBe(DEFAULT_OUTPUT_DIR);
    });

    it('is what a Windows plan writes, and a plan with it is accepted there', () => {
        const plan = onPlatform('win32', () => planInit(answers, { outputDir: defaultOutputDirFor('C:\\Users\\a\\scanent', 'win32') }));
        expect(outputDir(plan.configText)).toBe('C:\\Users\\a\\scanent\\out');
        expect(onPlatform('win32', () => planDraft(answers, { outputDir: 'C:\\Users\\a\\scanent\\out' })).pack.length).toBeGreaterThan(0);
    });

    it('was refused on Windows before: /out is not an absolute path there', () => {
        expect(() => onPlatform('win32', () => planInit(answers))).toThrow();
    });

    it('stays /out when no default is given, as before', () => {
        expect(outputDir(planInit(answers).configText)).toBe('/out');
        expect(outputDir(planInit({ ...answers, outputDir: '/srv/out' }, { outputDir: '/ignored' }).configText)).toBe('/srv/out');
    });
});
