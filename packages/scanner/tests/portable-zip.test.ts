/**
 * The portable zips: Windows (#106) and Linux and macOS (#105). The Node pin,
 * each zip's tree, the launchers, and what the scanner does with the Windows
 * launcher's marker and the Unix launcher's portable flag. The build itself
 * downloads Node and runs `npm ci`, so it runs in CI's `portable-zip` job
 * (each platform built twice, compared byte for byte, then run on Windows,
 * Linux x64 and arm64, and macOS); here its parts run on a staged tree of a
 * few files.
 */
import { spawnSync } from 'child_process';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { gunzipSync, gzipSync } from 'zlib';
import path from 'path';

import { main, PORTABLE_ENV } from '../src/cli';
import { checkConfigMode, LAUNCHER_ACL_CHECKED, LAUNCHER_ACL_ENV, type DoctorFs } from '../src/doctor/local';
import { EXIT } from '../src/exit-codes';
import { planDraft } from '../src/init/draft';
import { defaultOutputDirFor, DEFAULT_OUTPUT_DIR, planInit } from '../src/init/plan';
import type { InitAnswers } from '../src/init/answers';
import { zipArchive } from '../src/zip';
import { onPlatform } from './helpers/platform';

const REPO = path.resolve(__dirname, '..', '..', '..');
const read = (rel: string): string => readFileSync(path.join(REPO, rel), 'utf8');

type Platform = 'windows-x64' | 'linux-x64' | 'linux-arm64' | 'darwin-arm64';
interface Pin {
    readonly version: string;
    readonly signedBy: string;
    readonly files: Record<string, { readonly file: string; readonly sha256: string }>;
}
interface Entry {
    readonly name: string;
    readonly content: Buffer;
    readonly executable?: boolean;
}
interface Build {
    guidePages(): string[];
    readNodePin(file?: string): Pin;
    readZipEntry(zip: Buffer, name: string): Buffer;
    readTarGzEntries(tgz: Buffer, names: readonly string[]): Map<string, Buffer>;
    zipEntries(o: { platform: Platform; version: string; stage: string; nodeArchiveBuf: Buffer; pin: Pin }): { prefix: string; entries: Entry[] };
    nodeArchiveName(version: string, platform: Platform): string;
    PLATFORMS: Record<Platform, { readonly files: readonly string[]; readonly launchers: string }>;
    PLATFORM_NAMES: readonly Platform[];
    notAscii(text: string): boolean;
    BuildError: new (m: string) => Error;
}
// eslint-disable-next-line @typescript-eslint/no-require-imports
const build = require(path.join(REPO, 'scripts/build-portable-zip.js')) as Build;

/** A ustar archive, gzipped: what Node's Linux and macOS tarballs are. Long names go in a pax header. */
function tarGz(files: readonly { name: string; content: string; type?: string }[]): Buffer {
    const blocks: Buffer[] = [];
    const header = (name: string, size: number, type: string): Buffer => {
        const h = Buffer.alloc(512);
        h.write(name.slice(0, 100), 0, 'utf8');
        h.write('0000644\0', 100);
        h.write('0000000\0', 108);
        h.write('0000000\0', 116);
        h.write(`${size.toString(8).padStart(11, '0')}\0`, 124);
        h.write('00000000000\0', 136);
        h.write('        ', 148);
        h.write(type, 156);
        h.write('ustar\0' + '00', 257);
        let sum = 0;
        for (const b of h) sum += b;
        h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
        return h;
    };
    const body = (data: Buffer): Buffer => Buffer.concat([data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
    for (const f of files) {
        const data = Buffer.from(f.content);
        if (f.name.length > 100) {
            const record = (len: number) => `${len} path=${f.name}\n`;
            let len = record(0).length;
            while (record(len).length !== len) len = record(len).length;
            const pax = Buffer.from(record(len));
            blocks.push(header('PaxHeader', pax.length, 'x'), body(pax));
        }
        blocks.push(header(f.name, data.length, f.type ?? '0'), body(data));
    }
    blocks.push(Buffer.alloc(1024));
    return gzipSync(Buffer.concat(blocks));
}

describe('the Node pin', () => {
    const pin = build.readNodePin();

    it('is one version, with each platform\'s archive and a sha256', () => {
        expect(Object.keys(pin.files).sort()).toEqual([...build.PLATFORM_NAMES].sort());
        expect(build.PLATFORM_NAMES).toEqual(['windows-x64', 'linux-x64', 'linux-arm64', 'darwin-arm64']);
        for (const p of build.PLATFORM_NAMES) {
            expect(pin.files[p].file).toBe(build.nodeArchiveName(pin.version, p));
            expect(pin.files[p].sha256).toMatch(/^[0-9a-f]{64}$/);
        }
        expect(pin.files['windows-x64'].file).toBe(`node-v${pin.version}-win-x64.zip`);
        expect(pin.files['darwin-arm64'].file).toBe(`node-v${pin.version}-darwin-arm64.tar.gz`);
        expect(pin.signedBy).toMatch(/^[0-9A-F]{40}$/);
    });

    it('refuses a pin that leaves a platform out, or names another version\'s archive', () => {
        const dir = mkdtempSync(path.join(tmpdir(), 'node-pin-'));
        try {
            const without = { ...pin, files: { ...pin.files } };
            delete (without.files as Record<string, unknown>)['linux-arm64'];
            writeFileSync(path.join(dir, 'a.json'), JSON.stringify(without));
            expect(() => build.readNodePin(path.join(dir, 'a.json'))).toThrow(/must name exactly/);
            const other = { ...pin, files: { ...pin.files, 'linux-x64': { ...pin.files['linux-x64'], file: 'node-v1.2.3-linux-x64.tar.gz' } } };
            writeFileSync(path.join(dir, 'b.json'), JSON.stringify(other));
            expect(() => build.readNodePin(path.join(dir, 'b.json'))).toThrow(/does not name the version's/);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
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
        const script = read('scripts/update-node.sh');
        const keys = /^KEYS=\(([^)]*)\)$/m.exec(script)?.[1].trim().split(/\s+/) ?? [];
        expect(keys.length).toBeGreaterThan(10);
        expect(keys.every((k) => /^[0-9A-F]{40}$/.test(k))).toBe(true);
        expect(keys).toContain(pin.signedBy);
        expect(script).toContain(`=~ ^${pin.version.split('.')[0]}\\.[0-9]+\\.[0-9]+$ ]]`);
    });
});

describe('the zip\'s tree', () => {
    let stage: string;
    const pin: Pin = { version: '24.9.9', signedBy: 'A'.repeat(40), files: {} };
    const nodeZipBuf = zipArchive(
        [
            { name: 'node-v24.9.9-win-x64/node.exe', content: 'MZ fake node' },
            { name: 'node-v24.9.9-win-x64/LICENSE', content: 'Node licence' },
            { name: 'node-v24.9.9-win-x64/npm.cmd', content: 'not shipped' },
        ],
        new Date('2026-01-01T00:00:00Z'),
    );
    const nodeTarBuf = (dir: string): Buffer =>
        tarGz([
            { name: `${dir}/bin/node`, content: '\x7fELF fake node' },
            { name: `${dir}/bin/npm`, content: '../lib/node_modules/npm/bin/npm-cli.js', type: '2' },
            { name: `${dir}/LICENSE`, content: 'Node licence' },
            { name: `${dir}/lib/node_modules/npm/package.json`, content: 'not shipped' },
        ]);
    const win = (o: { version: string; stage: string; nodeZipBuf: Buffer; pin: Pin }) => build.zipEntries({ platform: 'windows-x64', version: o.version, stage: o.stage, nodeArchiveBuf: o.nodeZipBuf, pin: o.pin });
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
        put('packages/scanner/proto/openshell/v0.1.10/openshell.proto', 'syntax = "proto3";');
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
        const { prefix, entries } = win({ version: '9.8.7', stage, nodeZipBuf, pin });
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
            'app/packages/scanner/proto/openshell/v0.1.10/openshell.proto',
            ...build.guidePages().map((f) => `guide/${f}`),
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
        const { prefix, entries } = win({ version: '9.8.7', stage, nodeZipBuf, pin });
        for (const f of build.PLATFORMS['windows-x64'].files) {
            const text = entries.find((e) => e.name === `${prefix}/${f}`)?.content.toString('utf8') ?? '';
            expect(text.length).toBeGreaterThan(0);
            expect(text.replace(/\r\n/g, '')).not.toContain('\n');
        }
        const readme = entries.find((e) => e.name === `${prefix}/README.txt`)?.content.toString('utf8') ?? '';
        expect(readme).toContain('scanent 9.8.7 for Windows');
        expect(readme).toContain('Node.js 24.9.9');
        expect(readme).not.toMatch(/@[A-Z_]+@/);
    });

    it('carries the client guide, every page of docs/guide/, with CRLF and otherwise as written', () => {
        const { prefix, entries } = win({ version: '9.8.7', stage, nodeZipBuf, pin });
        const pages = readdirSync(path.join(REPO, 'docs', 'guide')).filter((f) => f.endsWith('.md')).sort();
        expect(pages).toEqual(expect.arrayContaining(['README.md', 'run-it.md', 'what-it-reads.md']));
        expect(build.guidePages()).toEqual(pages);
        for (const f of pages) {
            const text = entries.find((e) => e.name === `${prefix}/guide/${f}`)?.content.toString('utf8');
            expect(text).toBe(read(`docs/guide/${f}`).replace(/\r\n/g, '\n').replace(/\n/g, '\r\n'));
        }
        const readme = entries.find((e) => e.name === `${prefix}/README.txt`)?.content.toString('utf8') ?? '';
        for (const f of ['README.md', 'run-it.md', 'what-it-reads.md']) expect(readme).toContain(`guide\\${f}`);
        expect(readme).toContain('init --draft');
    });

    it('carries no guide in the Linux and macOS zips', () => {
        const { entries } = build.zipEntries({ platform: 'linux-x64', version: '9.8.7', stage, nodeArchiveBuf: nodeTarBuf('node-v24.9.9-linux-x64'), pin });
        expect(entries.some((e) => e.name.includes('/guide/'))).toBe(false);
    });

    it('gives the same bytes twice', () => {
        const when = new Date('2026-12-11T00:00:00Z');
        const a = zipArchive(win({ version: '9.8.7', stage, nodeZipBuf, pin }).entries, when);
        const b = zipArchive(win({ version: '9.8.7', stage, nodeZipBuf, pin }).entries, when);
        expect(a.equals(b)).toBe(true);
    });

    it('refuses a link in node_modules that leads outside the workspace packages', () => {
        symlinkSync('/etc', path.join(stage, 'node_modules/elsewhere'));
        expect(() => win({ version: '9.8.7', stage, nodeZipBuf, pin })).toThrow(/links outside the workspace packages/);
    });

    it.each(['linux-x64', 'linux-arm64', 'darwin-arm64'] as const)('on %s: the sh launcher and Node marked executable, LF line ends, the same app', (platform) => {
        const node = { 'linux-x64': 'linux-x64', 'linux-arm64': 'linux-arm64', 'darwin-arm64': 'darwin-arm64' }[platform];
        const { prefix, entries } = build.zipEntries({ platform, version: '9.8.7', stage, nodeArchiveBuf: nodeTarBuf(`node-v24.9.9-${node}`), pin });
        expect(prefix).toBe(`scanent-9.8.7-${platform}`);
        const names = entries.map((e) => e.name.slice(prefix.length + 1));
        expect(names.filter((n) => !n.startsWith('app/'))).toEqual(['README.txt', 'node/LICENSE', 'node/bin/node', 'scanent']);
        const windowsApp = win({ version: '9.8.7', stage, nodeZipBuf, pin }).entries.map((e) => e.name.replace('windows-x64', platform)).filter((n) => n.includes('/app/'));
        expect(entries.filter((e) => e.name.includes('/app/')).map((e) => e.name)).toEqual(windowsApp);
        const executable = entries.filter((e) => e.executable === true).map((e) => e.name.slice(prefix.length + 1));
        expect(executable).toEqual(['node/bin/node', 'scanent']);
        const byName = new Map(entries.map((e) => [e.name.slice(prefix.length + 1), e.content.toString('utf8')]));
        expect(byName.get('node/bin/node')).toBe('\x7fELF fake node');
        expect(byName.get('scanent')).toBe(read('deploy/unix/scanent'));
        const readme = byName.get('README.txt') ?? '';
        expect(readme).not.toContain('\r');
        expect(readme).toContain(`scanent-9.8.7-${platform}.zip`);
        expect(readme).toContain('Node.js 24.9.9');
        expect(readme).not.toMatch(/@[A-Z_]+@/);
    });

    it('marks nothing executable in the Windows zip, so its bytes are as before', () => {
        expect(win({ version: '9.8.7', stage, nodeZipBuf, pin }).entries.some((e) => e.executable === true)).toBe(false);
    });

    it('reads files out of a gzipped tarball, long names included, and passes links over', () => {
        const long = `node-v24.9.9-linux-x64/${'d/'.repeat(60)}file`;
        const tgz = tarGz([{ name: 'a/link', content: 'target', type: '2' }, { name: long, content: 'deep' }, { name: 'a/b', content: 'bee' }]);
        const got = build.readTarGzEntries(tgz, [long, 'a/b']);
        expect([got.get(long)?.toString(), got.get('a/b')?.toString()]).toEqual(['deep', 'bee']);
        expect(() => build.readTarGzEntries(tgz, ['a/link'])).toThrow(/is not in the tarball/);
        const cut = gzipSync(gunzipSync(tarGz([{ name: 'a/big', content: 'x'.repeat(2000) }])).subarray(0, 1024));
        expect(() => build.readTarGzEntries(cut, ['a/big'])).toThrow(/the archive ends inside it/);
    });

    it('reads one file out of a zip, and refuses a name it does not hold', () => {
        expect(build.readZipEntry(nodeZipBuf, 'node-v24.9.9-win-x64/LICENSE').toString()).toBe('Node licence');
        expect(() => build.readZipEntry(nodeZipBuf, 'node-v24.9.9-win-x64/missing')).toThrow(/is not in the zip/);
        expect(() => build.readZipEntry(Buffer.from('not a zip at all, padded out past twenty-two bytes'), 'x')).toThrow(/not a zip/);
    });
});

describe('the Linux and macOS launcher', () => {
    const shells = ['sh', 'dash'].filter((s) => spawnSync(s, ['-c', 'true']).status === 0);
    let dir: string;
    let app: string;
    /** A zip's tree with a fake node: a sh script that prints its arguments and the variables under test. */
    const unpack = () => {
        dir = mkdtempSync(path.join(tmpdir(), 'unix-launcher-'));
        app = path.join(dir, 'scanent-9.8.7-linux-x64');
        mkdirSync(path.join(app, 'node', 'bin'), { recursive: true });
        mkdirSync(path.join(app, 'app', 'packages', 'scanner', 'dist'), { recursive: true });
        writeFileSync(path.join(app, 'scanent'), read('deploy/unix/scanent'));
        writeFileSync(
            path.join(app, 'node', 'bin', 'node'),
            '#!/bin/sh\nshift\nprintf "args=%s|" "$@"; echo\nfor v in NODE_ENV NODE_USE_ENV_PROXY SCANENT_PORTABLE NODE_OPTIONS NODE_EXTRA_CA_CERTS TOKEN_A TOKEN_B ALREADY_SET; do eval "echo $v=\\${$v-}"; done\n',
        );
        writeFileSync(path.join(app, 'app', 'packages', 'scanner', 'dist', 'cli.js'), '// cli');
        for (const f of ['scanent', 'node/bin/node']) chmodSync(path.join(app, f), 0o755);
        chmodSync(path.join(app, 'app', 'packages', 'scanner', 'dist', 'cli.js'), 0o644);
        for (const d of [app, path.join(app, 'node'), path.join(app, 'app')]) chmodSync(d, 0o755);
        const setup = path.join(dir, 'setup');
        mkdirSync(setup, { mode: 0o700 });
        writeFileSync(path.join(setup, 'config.json'), '{}', { mode: 0o600 });
        writeFileSync(
            path.join(setup, 'scanent.env'),
            ['# a comment', 'TOKEN_A=value with = and spaces', 'TOKEN_B=', 'NODE_OPTIONS=--require /tmp/evil.js', 'NODE_EXTRA_CA_CERTS=/etc/ca.pem', 'ALREADY_SET=from-file', 'bad-name=x', '1X=y', 'no equals sign'].join('\n'),
            { mode: 0o600 },
        );
        return setup;
    };
    const run = (shell: string, args: readonly string[], env: NodeJS.ProcessEnv = {}) => {
        const r = spawnSync(shell, [path.join(app, 'scanent'), ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: dir, ...env } });
        const vars = Object.fromEntries(r.stdout.split('\n').filter((l) => /^[A-Z_]+=/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
        return { status: r.status, stdout: r.stdout, stderr: r.stderr, vars };
    };
    afterEach(() => {
        if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
    });

    it('parses as POSIX sh', () => {
        for (const s of shells) expect(spawnSync(s, ['-n', path.join(REPO, 'deploy/unix/scanent')]).status).toBe(0);
        expect(build.notAscii(read('deploy/unix/scanent'))).toBe(false);
        expect(read('deploy/unix/scanent')).not.toContain('\r');
    });

    it.each(shells)('under %s: runs node with every argument, sets what the image sets, and reads scanent.env as --env-file would', (shell) => {
        const setup = unpack();
        const r = run(shell, ['doctor', '--config', path.join(setup, 'config.json'), 'a b'], { ALREADY_SET: 'from-shell' });
        expect(r.status).toBe(0);
        expect(r.stdout).toContain(`args=doctor|args=--config|args=${path.join(setup, 'config.json')}|args=a b|`);
        expect(r.vars).toMatchObject({ NODE_ENV: 'production', NODE_USE_ENV_PROXY: '1', SCANENT_PORTABLE: '1' });
        expect(r.vars).toMatchObject({ TOKEN_A: 'value with = and spaces', TOKEN_B: '', NODE_OPTIONS: '', NODE_EXTRA_CA_CERTS: '/etc/ca.pem', ALREADY_SET: 'from-shell' });
        expect(r.stderr).toContain('NODE_OPTIONS in');
        expect(r.stderr).toContain('was not loaded');
        expect(r.stderr).not.toContain('--require');
    });

    it.each(shells)('under %s: reads no scanent.env without --config, and takes --config=<file> too', (shell) => {
        const setup = unpack();
        expect(run(shell, ['help']).vars.TOKEN_A).toBe('');
        expect(run(shell, [`--config=${path.join(setup, 'config.json')}`]).vars.TOKEN_A).toBe('value with = and spaces');
    });

    it.each(shells)('under %s: refuses a configuration folder or file others can change, and runs nothing', (shell) => {
        const setup = unpack();
        chmodSync(setup, 0o707);
        const r = run(shell, ['doctor', '--config', path.join(setup, 'config.json')]);
        expect(r.status).toBe(EXIT.CONFIG);
        expect(r.stderr).toContain(`scanent: refused: ${setup} can be changed by others (fix: chmod o-w "${setup}")`);
        expect(r.stderr).toContain('nothing was run');
        expect(r.stdout).toBe('');
        chmodSync(setup, 0o700);
        chmodSync(path.join(setup, 'scanent.env'), 0o602);
        expect(run(shell, ['doctor', '--config', path.join(setup, 'config.json')]).status).toBe(EXIT.CONFIG);
    });

    it.each(shells)('under %s: refuses the zip\'s own code when others can change it', (shell) => {
        unpack();
        chmodSync(path.join(app, 'app', 'packages', 'scanner', 'dist', 'cli.js'), 0o646);
        const r = run(shell, ['help']);
        expect(r.status).toBe(EXIT.CONFIG);
        expect(r.stderr).toContain('cli.js can be changed by others');
    });

    it.each(shells)('under %s: warns, and still runs, when others can read the configuration folder', (shell) => {
        const setup = unpack();
        chmodSync(setup, 0o705);
        const r = run(shell, ['doctor', '--config', path.join(setup, 'config.json')]);
        expect(r.status).toBe(0);
        expect(r.stderr).toContain(`scanent: warning: ${setup} can be read by others`);
    });

    it.each(shells)('under %s: says so when the zip was unpacked in part', (shell) => {
        unpack();
        rmSync(path.join(app, 'app', 'packages', 'scanner', 'dist', 'cli.js'));
        const r = run(shell, ['help']);
        expect(r.status).toBe(1);
        expect(r.stderr).toContain('is missing; unpack the whole zip again');
    });

    it('a group-writable file is accepted only in your own private group', () => {
        const text = read('deploy/unix/scanent');
        expect(text).toContain('[ "$(id -gn)" = "$(id -un)" ] && own_group=$my_group');
        expect(text).toMatch(/elif \[ -n "\$\(find "\$p" -prune -perm -020 -print 2>\/dev\/null\)" \]; then\n\s+if \[ -z "\$own_group" \] \|\| \[ -z "\$\(find "\$p" -prune -group "\$own_group" -print 2>\/dev\/null\)" \]; then/);
    });

    it('marks the portable run for init, and exits with the scanner\'s own configuration code', () => {
        const text = read('deploy/unix/scanent');
        expect(text).toMatch(new RegExp(`^EXIT_CONFIG=${EXIT.CONFIG}$`, 'm'));
        expect(text).toMatch(/^SCANENT_PORTABLE=1$/m);
        expect(text).toMatch(/^exec "\$node" "\$cli" "\$@"$/m);
    });
});

describe('the Windows launcher', () => {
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

    it('is `out` inside the set-up folder on Windows and from the Linux and macOS zips, and /out in the container', () => {
        expect(defaultOutputDirFor('C:\\Users\\a\\scanent', 'win32')).toBe('C:\\Users\\a\\scanent\\out');
        expect(defaultOutputDirFor('/home/a/scanent', 'posix')).toBe(DEFAULT_OUTPUT_DIR);
        expect(defaultOutputDirFor('/home/a/scanent', 'posix', true)).toBe('/home/a/scanent/out');
    });

    it('is what init writes when the Unix launcher says it is portable', async () => {
        const dir = mkdtempSync(path.join(tmpdir(), 'portable-init-'));
        try {
            const answersFile = path.join(dir, 'answers.json');
            writeFileSync(answersFile, JSON.stringify(answers));
            const out = jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
            const err = jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
            try {
                expect(await main(['init', '--dir', path.join(dir, 'setup'), '--answers', answersFile, '--no-keygen'], { [PORTABLE_ENV]: '1' }, { interactive: false })).toBe(0);
            } finally {
                out.mockRestore();
                err.mockRestore();
            }
            expect(outputDir(readFileSync(path.join(dir, 'setup', 'config.json'), 'utf8'))).toBe(path.join(dir, 'setup', 'out'));
            expect(statSync(path.join(dir, 'setup')).isDirectory()).toBe(true);
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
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
