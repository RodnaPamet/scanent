/**
 * `scanent assess`: doctor, then one scan, then its share pack, stopping at
 * the first step that is not right.
 *
 * Over real runs of `examples/code-only`. Doctor warns that the example's
 * root is writable by the scanner (it is a checkout); where a test needs
 * doctor to say Ready, the root is made to read as not writable, which is
 * what mounting it read-only does. Nothing reaches a network.
 */
import nodeFs from 'node:fs';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { RUN_FILE_NAMES } from '@scanent/report/render/files';

import { main } from '../src/cli';
import { configJson, ENV, ESTATE } from './helpers/output-fixtures';

const LOCAL_ENV = { SCANNER_SIGNING_KEY: ENV.SCANNER_SIGNING_KEY };

let dir: string;
let outDir: string;
let out: string[];
let err: string[];

beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-assess-'));
    outDir = path.join(dir, 'out');
    out = [];
    err = [];
    jest.spyOn(process.stdout, 'write').mockImplementation((chunk) => (out.push(String(chunk)), true));
    jest.spyOn(process.stderr, 'write').mockImplementation((chunk) => (err.push(String(chunk)), true));
    jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('no test reaches the network'));
});
afterEach(() => {
    jest.restoreAllMocks();
    fs.rmSync(dir, { recursive: true, force: true });
});

/** A configuration of the example with the file output only; `roots` replace the example's root. */
function writeConfig(extra: Record<string, unknown> = {}, roots?: { label: string; path: string }[]): string {
    const { inflect: _inflect, ...json } = configJson({ outputs: [{ kind: 'file', dir: outDir }], ...extra }, roots);
    const file = path.join(dir, 'config.json');
    fs.writeFileSync(file, JSON.stringify(json), { mode: 0o600 });
    return file;
}

/** Make each of these roots read as not writable, as a read-only mount does (a test running as root could not otherwise). */
function readOnly(...roots: string[]): void {
    // The module object itself: doctor reads `accessSync` off it at each call.
    const access = nodeFs.accessSync;
    jest.spyOn(nodeFs, 'accessSync').mockImplementation((p, mode) => {
        if (mode === fs.constants.W_OK && roots.includes(String(p))) throw Object.assign(new Error('read-only'), { code: 'EROFS' });
        return access(p, mode);
    });
}

const runs = () => (fs.existsSync(path.join(outDir, 'runs')) ? fs.readdirSync(path.join(outDir, 'runs')) : []);
const shares = () => (fs.existsSync(path.join(outDir, 'shares')) ? fs.readdirSync(path.join(outDir, 'shares')) : []);
const stdoutText = () => out.join('');
const stderrText = () => err.filter((l) => !l.startsWith('{')).join('');

describe('assess', () => {
    it('with doctor Ready: scans, writes the pack of THAT run, and ends with where the results and the pack are', async () => {
        readOnly(ESTATE);
        const config = writeConfig();
        expect(await main(['assess', '--config', config], LOCAL_ENV)).toBe(0);
        expect(stderrText()).toBe('assess 1/3: doctor\nassess 2/3: scan\nassess 3/3: share\n');
        expect(stdoutText()).toContain('Ready');
        const [run] = runs();
        expect(shares()).toEqual([`${run}.zip`]);
        const pack = path.join(outDir, 'shares', `${run}.zip`);
        expect(fs.statSync(pack).mode & 0o777).toBe(0o600);
        const tail = stdoutText().slice(stdoutText().lastIndexOf('\nResults: '));
        expect(tail).toBe(
            [
                '',
                `Results: ${path.join(outDir, 'runs', run, RUN_FILE_NAMES.summary)}`,
                `Share pack: ${pack}`,
                'Sources:',
                '  agents code: COMPLETE, 1 row',
                '',
            ].join('\n'),
        );
    });

    it('stops after doctor when it warns, and says how to accept the warnings: nothing is scanned or written', async () => {
        const config = writeConfig();
        expect(await main(['assess', '--config', config], LOCAL_ENV)).toBe(3);
        expect(stdoutText()).toContain('WARN     write.absent');
        expect(stderrText()).toBe('assess 1/3: doctor\nassess stopped after doctor: fix the warnings, or accept them with --continue-on-warn. Nothing was scanned.\n');
        expect(fs.existsSync(outDir)).toBe(false);
    });

    it('with --continue-on-warn, scans past doctor\'s warnings, and says it did', async () => {
        const config = writeConfig();
        expect(await main(['assess', '--config', config, '--continue-on-warn'], LOCAL_ENV)).toBe(0);
        expect(stderrText()).toBe('assess 1/3: doctor\nassess 2/3: scan (doctor warned; --continue-on-warn)\nassess 3/3: share\n');
        expect(shares()).toEqual([`${runs()[0]}.zip`]);
    });

    it('stops at a doctor FAILURE whatever --continue-on-warn says, with doctor\'s own exit code', async () => {
        const config = writeConfig();
        // No signing key: a CREDENTIAL failure, exit 5.
        expect(await main(['assess', '--config', config, '--continue-on-warn'], {})).toBe(5);
        expect(stdoutText()).toContain('FAIL');
        expect(stderrText()).toBe('assess 1/3: doctor\nassess stopped after doctor: fix what it reports and run assess again. Nothing was scanned.\n');
        expect(fs.existsSync(outDir)).toBe(false);
    });

    it('stops after doctor on a configuration it cannot read, exit 4', async () => {
        const config = path.join(dir, 'config.json');
        fs.writeFileSync(config, '{ not json', { mode: 0o600 });
        expect(await main(['assess', '--config', config, '--continue-on-warn'], LOCAL_ENV)).toBe(4);
        expect(stdoutText()).toContain('config.valid');
    });

    it('--without-local-names: the pack leaves them out, as share does', async () => {
        const config = writeConfig();
        expect(await main(['assess', '--config', config, '--continue-on-warn', '--without-local-names'], LOCAL_ENV)).toBe(0);
        expect(shares()).toEqual([`${runs()[0]}-without-local-names.zip`]);
        expect(stdoutText()).toContain('local names withheld for');
    });

    it('--out puts the run and the pack there, as scan and share do', async () => {
        // A configuration with no file output: --out is the only place there is to pack from.
        const config = writeConfig({ outputs: [{ kind: 'stdout' }] });
        const elsewhere = path.join(dir, 'elsewhere');
        expect(await main(['assess', '--config', config, '--continue-on-warn', '--out', elsewhere], LOCAL_ENV)).toBe(0);
        const [run] = fs.readdirSync(path.join(elsewhere, 'runs'));
        expect(fs.readdirSync(path.join(elsewhere, 'shares'))).toEqual([`${run}.zip`]);
    });

    it('found nothing: the pack is written, and assess exits 3, as scan --strict does', async () => {
        const empty = path.join(dir, 'empty');
        fs.mkdirSync(empty);
        const config = writeConfig({}, [{ label: 'empty', path: empty }]);
        expect(await main(['assess', '--config', config, '--continue-on-warn'], LOCAL_ENV)).toBe(3);
        expect(shares()).toHaveLength(1);
        expect(stdoutText()).toContain('Not everything could be established');
    });

    it('refuses, before doctor makes any request, a configuration with no file output and no --out', async () => {
        const config = writeConfig({ outputs: [{ kind: 'stdout' }] });
        expect(await main(['assess', '--config', config], LOCAL_ENV)).toBe(2);
        expect(stderrText()).toContain('assess packs a run the file output wrote');
        expect(stderrText()).not.toContain('1/3');
    });

    it.each([
        [['--out', 'relative/dir']],
        [['--out']],
        [['--run', 'x']],
        [['--strict']],
    ])('refuses the arguments %j', async (extra) => {
        const config = writeConfig();
        expect(await main(['assess', '--config', config, ...extra], LOCAL_ENV)).toBe(2);
        expect(fs.existsSync(outDir)).toBe(false);
    });

    it('refuses NODE_TLS_REJECT_UNAUTHORIZED=0, as scan does', async () => {
        const config = writeConfig();
        expect(await main(['assess', '--config', config], { ...LOCAL_ENV, NODE_TLS_REJECT_UNAUTHORIZED: '0' })).toBe(4);
        expect(fs.existsSync(outDir)).toBe(false);
    });
});
