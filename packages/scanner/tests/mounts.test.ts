/**
 * `scanent mounts`: the host paths a configuration needs, for the launcher
 * around the container (#104). Offline, and it reads no credential's value.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { main } from '../src/cli';
import { parseScannerConfig } from '../src/config';
import { MOUNTS_SCHEMA, mountsFor, MountsRefused, renderMounts } from '../src/mounts';
import { fullEstateConfig, fullEstateEnv } from './helpers/doctor-world';

let dir: string;
beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'scanent-mounts-'));
});
afterEach(() => {
    jest.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
});

const codeConfig = (extra: Record<string, unknown> = {}) => ({
    estate: 'acme-code',
    scanner: { agentId: 'scanent-acme-code', signingKeyEnv: 'SCANNER_SIGNING_KEY' },
    outputs: [{ kind: 'file', dir: '/home/op/scanent/out' }],
    schedule: { everyHours: 24 },
    sources: [{ kind: 'code', product: 'langchain', roots: [{ label: 'agents', path: '/srv/agents' }, { label: 'tools', path: '/home/op/scanent/tools' }] }],
    ...extra,
});

describe('mountsFor', () => {
    it('lists the configuration\'s folder, each code root and the inventory read-only, and the output folder writable, sorted', () => {
        const config = parseScannerConfig(codeConfig({ inventory: { path: '/home/op/inventory.csv' } }));
        expect(mountsFor(config, {}, { configPath: '/home/op/scanent/config.json' })).toEqual([
            { path: '/home/op/inventory.csv', access: 'ro', why: 'the inventory' },
            { path: '/home/op/scanent', access: 'ro', why: 'the configuration' },
            { path: '/home/op/scanent/out', access: 'rw', why: 'the output folder' },
            { path: '/home/op/scanent/tools', access: 'ro', why: 'code root tools' },
            { path: '/srv/agents', access: 'ro', why: 'code root agents' },
        ]);
    });

    it('adds the file of each credential the configuration names, and the extra certificate authorities, and nothing else from the environment', () => {
        const config = parseScannerConfig(codeConfig());
        const env = {
            SCANNER_SIGNING_KEY_FILE: '/home/op/scanent/signing-key.pem',
            NODE_EXTRA_CA_CERTS: '/etc/pki/corp-ca.pem',
            UNRELATED_FILE: '/etc/shadow',
            SCANNER_SIGNING_KEY: 'a value that must never be read',
        };
        const paths = mountsFor(config, env, { configPath: '/home/op/scanent/config.json' });
        expect(paths.map((m) => [m.path, m.access, m.why])).toContainEqual(['/home/op/scanent/signing-key.pem', 'ro', 'the file of SCANNER_SIGNING_KEY']);
        expect(paths.map((m) => m.path)).toContain('/etc/pki/corp-ca.pem');
        expect(paths.map((m) => m.path)).not.toContain('/etc/shadow');
        expect(JSON.stringify(paths)).not.toContain('never be read');
    });

    it('lists every credential file of a configuration with every source', () => {
        const config = parseScannerConfig(fullEstateConfig('/out'));
        const env = Object.fromEntries(Object.keys(fullEstateEnv()).map((name) => [`${name}_FILE`, `/run/secrets/${name.toLowerCase()}`]));
        const files = mountsFor(config, env, { configPath: '/etc/scanent/config.json' }).filter((m) => m.why.startsWith('the file of'));
        expect(files.length).toBeGreaterThan(5);
        for (const m of files) expect(m.access).toBe('ro');
    });

    it('lists a path named twice once, writable if anything writes it, and adds --out', () => {
        const config = parseScannerConfig(codeConfig({ outputs: [{ kind: 'file', dir: '/srv/agents' }] }));
        const mounts = mountsFor(config, {}, { configPath: '/home/op/scanent/config.json', out: '/home/op/runs' });
        expect(mounts.filter((m) => m.path === '/srv/agents')).toEqual([{ path: '/srv/agents', access: 'rw', why: 'the output folder' }]);
        expect(mounts).toContainEqual({ path: '/home/op/runs', access: 'rw', why: 'the output folder (--out)' });
    });

    it('refuses a credential file that is not an absolute clean path, naming the variable and not the value', () => {
        const config = parseScannerConfig(codeConfig());
        expect(() => mountsFor(config, { SCANNER_SIGNING_KEY_FILE: 'relative/key.pem' }, { configPath: '/c/config.json' })).toThrow(MountsRefused);
        expect(() => mountsFor(config, { SCANNER_SIGNING_KEY_FILE: '/a/../etc/key' }, { configPath: '/c/config.json' })).toThrow(/^SCANNER_SIGNING_KEY_FILE is not/);
        expect(() => mountsFor(config, { NODE_EXTRA_CA_CERTS: 'ca.pem' }, { configPath: '/c/config.json' })).toThrow(/NODE_EXTRA_CA_CERTS/);
    });
});

describe('renderMounts', () => {
    const mounts = [
        { path: '/a', access: 'ro' as const, why: 'x' },
        { path: '/b c', access: 'rw' as const, why: 'y' },
    ];
    it('json: the schema and the list', () => {
        expect(JSON.parse(renderMounts(mounts, 'json'))).toEqual({ schema: MOUNTS_SCHEMA, mounts });
    });
    it('lines: access, a tab, the path, one per line', () => {
        expect(renderMounts(mounts, 'lines')).toBe('ro\t/a\nrw\t/b c\n');
    });
});

describe('scanent mounts', () => {
    const run = async (argv: string[], env: NodeJS.ProcessEnv = {}) => {
        const out: string[] = [];
        const err: string[] = [];
        jest.spyOn(process.stdout, 'write').mockImplementation((c) => (out.push(String(c)), true));
        jest.spyOn(process.stderr, 'write').mockImplementation((c) => (err.push(String(c)), true));
        const code = await main(argv, env, { interactive: false });
        jest.restoreAllMocks();
        return { code, out: out.join(''), err: err.join('') };
    };

    it('prints the mounts of a configuration, in either format, and exits 0', async () => {
        const file = join(dir, 'config.json');
        writeFileSync(file, JSON.stringify(codeConfig()));
        const json = await run(['mounts', '--config', file], { SCANNER_SIGNING_KEY_FILE: join(dir, 'signing-key.pem') });
        expect(json.code).toBe(0);
        const parsed = JSON.parse(json.out) as { schema: string; mounts: { path: string }[] };
        expect(parsed.schema).toBe(MOUNTS_SCHEMA);
        expect(parsed.mounts.map((m) => m.path)).toEqual([dir, join(dir, 'signing-key.pem'), '/home/op/scanent/out', '/home/op/scanent/tools', '/srv/agents'].sort());
        const lines = await run(['mounts', '--config', file, '--format', 'lines', '--out', '/data/runs']);
        expect(lines.code).toBe(0);
        expect(lines.out.split('\n')).toContain('rw\t/data/runs');
    });

    it('refuses a wrong format or a relative --out as usage, and a bad credential file path as configuration', async () => {
        const file = join(dir, 'config.json');
        writeFileSync(file, JSON.stringify(codeConfig()));
        expect((await run(['mounts', '--config', file, '--format', 'yaml'])).code).toBe(2);
        expect((await run(['mounts', '--config', file, '--out', 'runs'])).code).toBe(2);
        expect((await run(['mounts', '--config', file, '--bogus'])).code).toBe(2);
        const bad = await run(['mounts', '--config', file], { SCANNER_SIGNING_KEY_FILE: 'key.pem' });
        expect(bad.code).toBe(4);
        expect(bad.err).toBe('SCANNER_SIGNING_KEY_FILE is not an absolute path with no .. segment and no control character\n');
        expect((await run(['mounts'])).err).toContain('usage: scanent mounts --config <file>');
    });
});
