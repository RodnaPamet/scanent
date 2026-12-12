/**
 * `scanent verify` and `scanent share`, and the ZIP writer under them.
 *
 * Over a real scan of `examples/code-only` with an inventory, so that the run
 * carries the operator's declared name, owner and purpose. The archive is read
 * back by a minimal reader written here from the format (not from the
 * writer), and by `unzip -t` and Python's `zipfile` where they are installed.
 * Nothing reaches a network.
 */
import { createHash, generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { crc32, inflateRawSync } from 'node:zlib';

import { AGENT_RULES_RUN_FILE_NAMES, RUN_FILE_NAMES } from '@scanent/report/render/files';
import { INVENTORY_SCHEMA_ID } from '@scanent/report/results/inventory';

import { main } from '../src/cli';
import { buildIntegrationsReportBody, signIntegrationsReport } from '../src/integrations-report';
import { loadSigningKey } from '../src/scan';
import { rawPublicKeyHex } from '../src/report';
import { buildSharePack, ShareRefused, withoutLocalNames } from '../src/share';
import { runVerify, verifySignedReport } from '../src/verify-command';
import { dosDateTime, zipArchive, ZipRefused } from '../src/zip';
import { configJson, ENV, EXAMPLE_AGENT, pdfTextOf, PEM, PUBLIC_HEX } from './helpers/output-fixtures';

const LOCAL_ENV = { SCANNER_SIGNING_KEY: ENV.SCANNER_SIGNING_KEY };
const DECLARED = { name: 'Orders helper Zephyrine', owner: 'team-quillon', purpose: 'Answers order questions for Marisol' };

/** Read a ZIP from the format: the end record, the central directory, each local header, then inflate. */
function unzip(bytes: Buffer): { name: string; content: Buffer; method: number; flags: number; date: number; time: number; mode: number }[] {
    const end = bytes.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    expect(end).toBe(bytes.byteLength - 22);
    const count = bytes.readUInt16LE(end + 10);
    let at = bytes.readUInt32LE(end + 16);
    const out = [];
    for (let i = 0; i < count; i++) {
        expect(bytes.readUInt32LE(at)).toBe(0x02014b50);
        const method = bytes.readUInt16LE(at + 10);
        const flags = bytes.readUInt16LE(at + 8);
        const crc = bytes.readUInt32LE(at + 16);
        const size = bytes.readUInt32LE(at + 20);
        const nameLength = bytes.readUInt16LE(at + 28);
        const extra = bytes.readUInt16LE(at + 30);
        const comment = bytes.readUInt16LE(at + 32);
        const mode = bytes.readUInt32LE(at + 38) >>> 16;
        const local = bytes.readUInt32LE(at + 42);
        const name = bytes.subarray(at + 46, at + 46 + nameLength).toString('utf8');
        expect(bytes.readUInt32LE(local)).toBe(0x04034b50);
        const start = local + 30 + bytes.readUInt16LE(local + 26) + bytes.readUInt16LE(local + 28);
        const data = bytes.subarray(start, start + size);
        const content = method === 8 ? inflateRawSync(data) : Buffer.from(data);
        expect(crc32(content) >>> 0).toBe(crc);
        out.push({ name, content, method, flags, date: bytes.readUInt16LE(at + 14), time: bytes.readUInt16LE(at + 12), mode });
        at += 46 + nameLength + extra + comment;
    }
    return out;
}

describe('1. the ZIP writer', () => {
    it('writes what a reader of the format reads back: names, content, UTF-8 flag, one time, mode 0644', () => {
        const big = 'x'.repeat(10_000);
        const bytes = zipArchive(
            [
                { name: 'run/a.txt', content: 'hello' },
                { name: 'run/ü.txt', content: big },
                { name: 'run/b.bin', content: new Uint8Array([0, 1, 2, 255]) },
            ],
            new Date('2026-12-10T16:38:03Z'),
        );
        const entries = unzip(bytes);
        expect(entries.map((e) => [e.name, e.content.toString('latin1')])).toEqual([
            ['run/a.txt', 'hello'],
            ['run/ü.txt', big],
            ['run/b.bin', Buffer.from([0, 1, 2, 255]).toString('latin1')],
        ]);
        expect(entries.map((e) => e.method)).toEqual([0, 8, 0]); // stored where deflate does not shrink, deflated where it does
        expect(entries.every((e) => (e.flags & 0x0800) !== 0 && e.mode === 0o100644)).toBe(true);
        const { date, time } = dosDateTime(new Date('2026-12-10T16:38:03Z'));
        expect(entries.every((e) => e.date === date && e.time === time)).toBe(true);
        expect(date).toBe(((2026 - 1980) << 9) | (12 << 5) | 10);
        expect(time).toBe((16 << 11) | (38 << 5) | 1);
    });

    it('marks an entry 0755 only when it says it is executable, so the default bytes do not move', () => {
        const plain = [{ name: 'a/b', content: 'x' }];
        const marked = [{ name: 'a/b', content: 'x', executable: false }];
        expect(zipArchive(marked, new Date(0)).equals(zipArchive(plain, new Date(0)))).toBe(true);
        const entries = unzip(zipArchive([{ name: 'a/run', content: '#!/bin/sh', executable: true }, { name: 'a/doc', content: 'd' }], new Date(0)));
        expect(entries.map((e) => [e.name, e.mode])).toEqual([['a/run', 0o100755], ['a/doc', 0o100644]]);
    });

    it('gives the same bytes for the same entries', () => {
        const entries = [{ name: 'a/b', content: 'same' }];
        expect(zipArchive(entries, new Date(0)).equals(zipArchive(entries, new Date(0)))).toBe(true);
    });

    it.each(['/etc/passwd', '../x', 'a/../b', 'a//b', 'a\\b', 'a\nb', '', './a'])('refuses the name %j, which could land outside its folder', (name) => {
        expect(() => zipArchive([{ name, content: 'x' }], new Date(0))).toThrow(ZipRefused);
    });

    it('refuses two entries with one name', () => {
        expect(() => zipArchive([{ name: 'a', content: '1' }, { name: 'a', content: '2' }], new Date(0))).toThrow(ZipRefused);
    });

    it('passes unzip -t and Python\'s zipfile, where they are installed', () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-zip-'));
        try {
            const file = path.join(dir, 'a.zip');
            fs.writeFileSync(file, zipArchive([{ name: 'run/a.txt', content: 'hello '.repeat(100) }, { name: 'run/b.txt', content: 'b' }], new Date('2026-01-01T00:00:00Z')));
            for (const [cmd, args] of [['unzip', ['-tq', file]], ['python3', ['-m', 'zipfile', '-t', file]]] as const) {
                const probe = spawnSync(cmd, cmd === 'unzip' ? ['-v'] : ['--version']);
                if (probe.status !== 0 && probe.error !== undefined) continue;
                expect(spawnSync(cmd, args, { encoding: 'utf8' }).status).toBe(0);
            }
        } finally {
            fs.rmSync(dir, { recursive: true, force: true });
        }
    });
});

let dir: string;
let outDir: string;
let out: string[];
let err: string[];

beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-share-'));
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

/** One scan of the example with an inventory that declares its agent; returns the config path and the run id. */
async function scanWithInventory(): Promise<{ config: string; run: string }> {
    const inventory = path.join(dir, 'inventory.json');
    fs.writeFileSync(
        inventory,
        JSON.stringify({
            inventory: INVENTORY_SCHEMA_ID,
            agents: [
                {
                    discoveredId: EXAMPLE_AGENT,
                    ...DECLARED,
                    axes: { autonomyLevel: 1, dataAccessScope: 'READ_TENANT_DATA', reversibility: 'REVERSIBLE', provenance: 'FIRST_PARTY' },
                    riskTier: 'LOW',
                    riskAssessedOn: new Date(Date.now() - 86_400_000).toISOString().slice(0, 10),
                },
            ],
        }),
    );
    const { inflect: _inflect, ...json } = configJson({ inventory: { path: inventory }, outputs: [{ kind: 'file', dir: outDir }] });
    const config = path.join(dir, 'config.json');
    fs.writeFileSync(config, JSON.stringify(json));
    expect(await main(['scan', '--config', config], LOCAL_ENV)).toBe(0);
    const [run] = fs.readdirSync(path.join(outDir, 'runs'));
    // The run does carry the declared names: otherwise withholding them would prove nothing.
    expect(fs.readFileSync(path.join(outDir, 'runs', run, RUN_FILE_NAMES.agents), 'utf8')).toContain(DECLARED.owner);
    out = [];
    err = [];
    return { config, run };
}

/** One complete read of an Okta org that granted nothing: the smallest integrations report there is. */
const OKTA_READ = { kind: 'okta-integrations', status: 'COMPLETE', rows: 0, signInActivity: { status: 'NOT_READ' }, applications: [] } as const;

const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

describe('2. verify', () => {
    it('verifies the agent report and the agent-rules report of a run, pinned or not, and says which', async () => {
        const { run } = await scanWithInventory();
        const report = path.join(outDir, 'runs', run, RUN_FILE_NAMES.report);
        const rules = path.join(outDir, 'runs', run, AGENT_RULES_RUN_FILE_NAMES.report);
        expect(await main(['verify', report, rules], {})).toBe(0);
        expect(out.join('')).toContain('VERIFIED');
        expect(out.join('')).toContain('NOT PINNED');
        out = [];
        expect(await main(['verify', report, rules, '--trust-key', PUBLIC_HEX], {})).toBe(0);
        expect(out.join('').match(/the key given with --trust-key/g)).toHaveLength(2);
        const outcome = verifySignedReport(fs.readFileSync(report, 'utf8'), null);
        expect(outcome).toMatchObject({ ok: true, kind: 'agents', signerKey: PUBLIC_HEX, scanId: run, complete: true });
    });

    it('verifies an integrations report', () => {
        const body = buildIntegrationsReportBody({ scanId: 'acme-20261210T000000Z-0a1b2c3d', asOf: new Date('2026-12-10T00:00:00Z'), scannerAgentId: 'agt_x' }, [OKTA_READ]);
        const raw = signIntegrationsReport(body, loadSigningKey(PEM));
        expect(verifySignedReport(raw, PUBLIC_HEX)).toMatchObject({ ok: true, kind: 'integrations', signerPinned: true });
    });

    it('spells a hybrid key as --trust-key takes it, and that spelling verifies', () => {
        const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-key-'));
        try {
            const keyFile = path.join(keyDir, 'k.pem');
            expect(spawnSync(process.execPath, [path.join(__dirname, '..', 'dist', 'cli.js'), 'keygen', '--out', keyFile, '--ml-dsa'], { encoding: 'utf8' }).status).toBe(0);
            const keys = loadSigningKey(fs.readFileSync(keyFile, 'utf8'));
            const body = buildIntegrationsReportBody({ scanId: 'acme-20261210T000000Z-0a1b2c3d', asOf: new Date('2026-12-10T00:00:00Z'), scannerAgentId: 'agt_x' }, [OKTA_READ]);
            const raw = signIntegrationsReport(body, keys);
            const carried = verifySignedReport(raw, null);
            expect(carried.ok && carried.signerKey.split(':')).toHaveLength(2);
            if (!carried.ok) return;
            expect(verifySignedReport(raw, carried.signerKey)).toMatchObject({ ok: true, signerPinned: true });
            // The Ed25519 half alone is not the key a hybrid report must be checked against.
            expect(verifySignedReport(raw, carried.signerKey.split(':')[0])).toMatchObject({ ok: false });
        } finally {
            fs.rmSync(keyDir, { recursive: true, force: true });
        }
    });

    it('refuses a changed report, another key, a file that is no report, and an argument that is no key', async () => {
        const { run } = await scanWithInventory();
        const raw = fs.readFileSync(path.join(outDir, 'runs', run, RUN_FILE_NAMES.report), 'utf8');
        const changed = raw.replace('"rows":1', '"rows":2');
        expect(changed).not.toBe(raw);
        expect(verifySignedReport(changed, null)).toEqual({ ok: false, reason: 'BAD_SIGNATURE' });
        const other = rawPublicKeyHex(generateKeyPairSync('ed25519').publicKey);
        expect(verifySignedReport(raw, other)).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
        expect(verifySignedReport(fs.readFileSync(path.join(outDir, 'runs', run, RUN_FILE_NAMES.results), 'utf8'), null)).toEqual({ ok: false, reason: 'NOT_A_SIGNED_REPORT' });
        expect(verifySignedReport(raw, 'not-a-key')).toEqual({ ok: false, reason: 'NOT_A_KEY' });

        const file = path.join(dir, 'changed.json');
        fs.writeFileSync(file, changed);
        expect(await main(['verify', file], {})).toBe(1);
        expect(out.join('')).toContain('REFUSED');
        expect(out.join('')).toContain('the file was changed after it was signed');
    });

    it('says usage on no file or an unknown flag, and an error on a file it cannot read', () => {
        const io = { stdout: (t: string) => void out.push(t), stderr: (t: string) => void err.push(t) };
        expect(runVerify([], io)).toBe(2);
        expect(runVerify(['a.json', '--bogus'], io)).toBe(2);
        expect(runVerify([path.join(dir, 'absent.json')], io)).toBe(2);
        expect(err.join('')).toContain('could not be read (ENOENT)');
    });

    it('--json is one scanent-verify/1 document', async () => {
        const { run } = await scanWithInventory();
        expect(await main(['verify', path.join(outDir, 'runs', run, RUN_FILE_NAMES.report), '--json'], {})).toBe(0);
        const doc = JSON.parse(out.join('')) as { verify: string; files: { ok: boolean; sha256: string }[] };
        expect(doc.verify).toBe('scanent-verify/1');
        expect(doc.files[0]).toMatchObject({ ok: true, sha256: sha(fs.readFileSync(path.join(outDir, 'runs', run, RUN_FILE_NAMES.report))) });
    });
});

describe('3. share', () => {
    it('packs the latest run: every file as the run wrote it, its signed reports checked, the pack\'s own three files', async () => {
        const { config, run } = await scanWithInventory();
        expect(await main(['share', '--config', config], {})).toBe(0);
        const zip = path.join(outDir, 'shares', `${run}.zip`);
        // Measured and read through one descriptor: the mode is the file's whose bytes are read.
        const fd = fs.openSync(zip, 'r');
        const [mode, bytes] = [fs.fstatSync(fd).mode, fs.readFileSync(fd)];
        fs.closeSync(fd);
        expect(mode & 0o777).toBe(0o600);
        expect(fs.statSync(path.dirname(zip)).mode & 0o777).toBe(0o700);
        const entries = unzip(bytes);
        const manifest = JSON.parse(fs.readFileSync(path.join(outDir, 'runs', run, RUN_FILE_NAMES.manifest), 'utf8')) as { files: { name: string }[] };
        expect(entries.map((e) => e.name)).toEqual([...manifest.files.map((f) => `${run}/${f.name}`), `${run}/manifest.json`, `${run}/SIGNER.txt`, `${run}/VERIFY.md`, `${run}/SHA256SUMS`]);
        for (const e of entries.filter((x) => !/SIGNER|VERIFY|SHA256SUMS/.test(x.name))) {
            expect(e.content.equals(fs.readFileSync(path.join(outDir, 'runs', e.name)))).toBe(true);
        }
        // The sums cover every other entry, and only them.
        const sums = (entries.find((e) => e.name.endsWith('SHA256SUMS')) as { content: Buffer }).content.toString('utf8');
        expect(sums.trimEnd().split('\n')).toEqual(entries.filter((e) => !e.name.endsWith('SHA256SUMS')).map((e) => `${sha(e.content)}  ${e.name.slice(run.length + 1)}`));
        const signer = (entries.find((e) => e.name.endsWith('SIGNER.txt')) as { content: Buffer }).content.toString('utf8');
        const outcome = verifySignedReport(fs.readFileSync(path.join(outDir, 'runs', run, RUN_FILE_NAMES.report), 'utf8'), null);
        expect(outcome.ok && signer.includes(outcome.signerFingerprint) && signer.includes(PUBLIC_HEX)).toBe(true);
        const verifyMd = (entries.find((e) => e.name.endsWith('VERIFY.md')) as { content: Buffer }).content.toString('utf8');
        expect(verifyMd).toContain(`--trust-key ${PUBLIC_HEX}`);
        expect(verifyMd).toContain('--network none');
        expect(out.join('')).toContain('verified, signed by');
    });

    it('gives the same bytes for the same run, with and without local names', async () => {
        const { run } = await scanWithInventory();
        for (const withoutLocalNames of [false, true]) {
            const a = buildSharePack(outDir, { scanId: run, withoutLocalNames });
            const b = buildSharePack(outDir, { scanId: run, withoutLocalNames });
            expect(a.bytes.equals(b.bytes)).toBe(true);
        }
    });

    it('--without-local-names: no declared name, owner or purpose in any file, the signed reports unchanged', async () => {
        const { config, run } = await scanWithInventory();
        expect(await main(['share', '--config', config, '--without-local-names'], {})).toBe(0);
        const entries = unzip(fs.readFileSync(path.join(outDir, 'shares', `${run}-without-local-names.zip`)));
        const names = entries.map((e) => e.name.slice(run.length + 1));
        expect(names).not.toContain(RUN_FILE_NAMES.inventoryStarter);
        expect(names).not.toContain(RUN_FILE_NAMES.manifest);
        for (const e of entries) {
            // The PDF's text is in compressed streams; it is read as the canary test reads it.
            const text = e.name.endsWith('.pdf') ? pdfTextOf(e.content).joined : e.content.toString('utf8');
            for (const value of Object.values(DECLARED)) expect([e.name, text.includes(value)]).toEqual([e.name, false]);
        }
        for (const signed of [RUN_FILE_NAMES.report, AGENT_RULES_RUN_FILE_NAMES.report]) {
            expect((entries.find((e) => e.name === `${run}/${signed}`) as { content: Buffer }).content.equals(fs.readFileSync(path.join(outDir, 'runs', run, signed)))).toBe(true);
        }
        const verifyMd = (entries.find((e) => e.name.endsWith('VERIFY.md')) as { content: Buffer }).content.toString('utf8');
        expect(verifyMd).toContain('Withheld before sharing');
        expect(verifyMd).toContain('`summary.html`');
        expect(out.join('')).toContain('local names withheld for 1 agent;');
    });

    it('--without-local-names withholds what a principal presumably does with its name: a summary quotes workflows, projects and addresses', async () => {
        const { run } = await scanWithInventory();
        const results = JSON.parse(fs.readFileSync(path.join(outDir, 'runs', run, RUN_FILE_NAMES.results), 'utf8')) as Parameters<typeof withoutLocalNames>[0];
        const first = results.agents[0];
        const marked = { ...results, agents: [{ ...first, declared: null, observedName: null, observedSummary: 'Presumably deploys MARKER-PROJECT to Cloud Run.' }, ...results.agents.slice(1)] };
        const out = withoutLocalNames(marked);
        expect(out.results.agents[0].observedSummary).toBeNull();
        expect(JSON.stringify(out.results)).not.toContain('MARKER-PROJECT');
        // An agent with only a summary still counts as one whose local names were withheld.
        expect(out.withheld).toBeGreaterThanOrEqual(1);
    });

    it('refuses a run whose file was changed after it was written, and writes nothing', async () => {
        const { config, run } = await scanWithInventory();
        const results = path.join(outDir, 'runs', run, RUN_FILE_NAMES.agents);
        fs.appendFileSync(results, '\r\n');
        expect(await main(['share', '--config', config], {})).toBe(1);
        expect(err.join('')).toContain(`runs/${run}/agents.csv is not what the run wrote`);
        expect(fs.existsSync(path.join(outDir, 'shares', `${run}.zip`))).toBe(false);
    });

    it('refuses a run whose signed report does not verify, even when the manifest was rewritten to match', async () => {
        const { run } = await scanWithInventory();
        const runDir = path.join(outDir, 'runs', run);
        const report = path.join(runDir, RUN_FILE_NAMES.report);
        const changed = fs.readFileSync(report, 'utf8').replace('"rows":1', '"rows":2');
        fs.writeFileSync(report, changed);
        const manifestPath = path.join(runDir, RUN_FILE_NAMES.manifest);
        const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as { files: { name: string; bytes: number; sha256: string }[] };
        const entry = manifest.files.find((f) => f.name === RUN_FILE_NAMES.report) as { bytes: number; sha256: string };
        entry.bytes = Buffer.byteLength(changed);
        entry.sha256 = sha(changed);
        fs.writeFileSync(manifestPath, JSON.stringify(manifest));
        expect(() => buildSharePack(outDir, { scanId: null, withoutLocalNames: false })).toThrow(/report\.signed\.json does not verify \(BAD_SIGNATURE\)/);
    });

    it('never replaces a pack, and takes --run and --out', async () => {
        const { config, run } = await scanWithInventory();
        expect(await main(['share', '--config', config, '--run', run, '--out', outDir], {})).toBe(0);
        expect(await main(['share', '--config', config], {})).toBe(1);
        expect(err.join('')).toContain('already exists; nothing was replaced');
    });

    it('refuses a --run that is no run of the output, and a configuration with no file output', async () => {
        const { config } = await scanWithInventory();
        expect(() => buildSharePack(outDir, { scanId: 'other-20261210T000000Z-0a1b2c3d', withoutLocalNames: false })).toThrow(ShareRefused);
        expect(() => buildSharePack(outDir, { scanId: '../etc', withoutLocalNames: false })).toThrow(ShareRefused);
        const noFile = path.join(dir, 'nofile.json');
        const json = JSON.parse(fs.readFileSync(config, 'utf8')) as Record<string, unknown>;
        delete json.outputs;
        fs.writeFileSync(noFile, JSON.stringify({ ...json, outputs: [{ kind: 'stdout' }] }));
        expect(await main(['share', '--config', noFile], {})).toBe(2);
        expect(err.join('')).toContain('the configuration has no file output');
    });
});
