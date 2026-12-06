/**
 * The scanner's hybrid signature (docs/design/hybrid-signatures.md): a key
 * file with an ML-DSA-65 key beside its Ed25519 key signs every report with
 * both, under the report's hybrid id; `keygen` makes such a file or adds the
 * key to one; `public-key --ml-dsa` prints the half a tenant registers; `diff`
 * reads hybrid reports, trusting a key held with both halves.
 */
import { createPublicKey, generateKeyPairSync, type KeyObject } from 'crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { HARNESS_CONTRACT_V4, HARNESS_CONTRACT_V5, rawPublicKeyHexOf, verifyAndParseHarnessReport } from '@rodnapamet/scanent-contract/harness-contract';

import { main } from '../src/cli';
import { loadRunSide } from '../src/diff-command';
import { addMlDsaKey, generateSigningKey, KeygenError } from '../src/keygen';
import { buildReportBody, contractIdForKeys, rawPublicKeyHex, ReportRefusedLocally, signReport } from '../src/report';
import { loadSigningKey } from '../src/scan';
import { configJson, ENV, PUBLIC_HEX } from './helpers/output-fixtures';

const NOW = Date.parse('2026-12-05T10:00:00.000Z');

let dir: string;
let out: string[];
let err: string[];
beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'scanent-hybrid-'));
    out = [];
    err = [];
    jest.spyOn(process.stdout, 'write').mockImplementation((chunk) => (out.push(String(chunk)), true));
    jest.spyOn(process.stderr, 'write').mockImplementation((chunk) => (err.push(String(chunk)), true));
});
afterEach(() => {
    jest.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
});

function body() {
    return buildReportBody({ scanId: 's1', asOf: new Date(NOW), scannerAgentId: 'agt' }, [
        { kind: 'vault', status: 'COMPLETE', rows: 1, observations: [{ discoveredId: 'entra:sp:a', owner: null, credentials: [], verdicts: [] }] },
    ]);
}

describe('signing with both keys', () => {
    it('signs the agent report as inflect-agent-harness/5, verified under the key held with both halves', () => {
        const path = join(dir, 'key.pem');
        const { publicKeyHex, mlDsaPublicKeyHex } = generateSigningKey(path, { mlDsa: true });
        const keys = loadSigningKey(readFileSync(path, 'utf8'));
        expect(keys.mlDsa65?.asymmetricKeyType).toBe('ml-dsa-65');
        const raw = signReport(body(), keys);
        expect(JSON.parse(raw).contract).toBe(HARNESS_CONTRACT_V5);
        expect(verifyAndParseHarnessReport(raw, [{ ed25519: publicKeyHex, mlDsa65: mlDsaPublicKeyHex as string }])).toMatchObject({ ok: true, suite: 'ed25519+ml-dsa-65' });
        // A reader that has not registered the second half yet refuses it, and says so.
        expect(verifyAndParseHarnessReport(raw, [publicKeyHex])).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
    });

    it('signs with Ed25519 alone, under the same id as before, when the file holds one key', () => {
        const path = join(dir, 'key.pem');
        const { publicKeyHex } = generateSigningKey(path);
        const raw = signReport(body(), loadSigningKey(readFileSync(path, 'utf8')));
        expect(JSON.parse(raw).contract).toBe(HARNESS_CONTRACT_V4);
        expect(verifyAndParseHarnessReport(raw, [publicKeyHex])).toMatchObject({ ok: true, suite: 'ed25519' });
    });

    it('chooses each kind’s hybrid id, and refuses an id it has none for', () => {
        const keys = { ...loadSigningKey(generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()), mlDsa65: generateKeyPairSync('ml-dsa-65').privateKey };
        expect(contractIdForKeys('inflect-agent-harness/4', keys)).toBe('inflect-agent-harness/5');
        expect(contractIdForKeys('scanent-integrations/1', keys)).toBe('scanent-integrations/2');
        expect(contractIdForKeys('scanent-agent-rules/1', keys)).toBe('scanent-agent-rules/2');
        expect(() => contractIdForKeys('inflect-agent-harness/3', keys)).toThrow(ReportRefusedLocally);
        const { mlDsa65: _unused, ...edOnly } = keys;
        expect(contractIdForKeys('inflect-agent-harness/4', edOnly)).toBe('inflect-agent-harness/4');
    });
});

describe('keygen', () => {
    it('--ml-dsa writes both keys in one file, mode 0600, and prints the Ed25519 key on stdout', async () => {
        expect(await main(['keygen', '--out', 'k.pem', '--ml-dsa'], {}, { cwd: dir })).toBe(0);
        const keys = loadSigningKey(readFileSync(join(dir, 'k.pem'), 'utf8'));
        expect(out.join('')).toBe(`${rawPublicKeyHex(keys.publicKey)}\n`);
        expect(err.join('')).toContain(`ML-DSA-65 public key: ${rawPublicKeyHexOf(generatedPublic(keys.mlDsa65))}`);
    });

    it('--add-ml-dsa appends an ML-DSA-65 key and keeps the Ed25519 key byte for byte', async () => {
        const path = join(dir, 'k.pem');
        const { publicKeyHex } = generateSigningKey(path);
        const before = readFileSync(path, 'utf8');
        expect(await main(['keygen', '--add-ml-dsa', 'k.pem'], {}, { cwd: dir })).toBe(0);
        const after = readFileSync(path, 'utf8');
        expect(after.startsWith(before)).toBe(true);
        const keys = loadSigningKey(after);
        expect(rawPublicKeyHex(keys.publicKey)).toBe(publicKeyHex);
        expect(keys.mlDsa65?.asymmetricKeyType).toBe('ml-dsa-65');
        expect(out.join('')).toBe(`${publicKeyHex}\n`);
        expect(err.join('')).toContain('Register the ML-DSA-65 half');
    });

    it('--add-ml-dsa refuses a file that already holds one, or is not a key file, and changes neither', () => {
        const path = join(dir, 'k.pem');
        generateSigningKey(path, { mlDsa: true });
        const held = readFileSync(path, 'utf8');
        expect(() => addMlDsaKey(path)).toThrow(expect.objectContaining({ reason: 'HAS_ML_DSA' }));
        expect(readFileSync(path, 'utf8')).toBe(held);
        const junk = join(dir, 'junk.pem');
        writeFileSync(junk, 'not a key');
        expect(() => addMlDsaKey(junk)).toThrow(KeygenError);
        expect(readFileSync(junk, 'utf8')).toBe('not a key');
        expect(() => addMlDsaKey(join(dir, 'missing.pem'))).toThrow(expect.objectContaining({ reason: 'NOT_WRITTEN', code: 'ENOENT' }));
    });

    it('takes --out or --add-ml-dsa, never both, and --ml-dsa only with --out', async () => {
        expect(await main(['keygen', '--out', 'a.pem', '--add-ml-dsa', 'b.pem'], {}, { cwd: dir })).toBe(2);
        expect(await main(['keygen', '--add-ml-dsa', 'b.pem', '--ml-dsa'], {}, { cwd: dir })).toBe(2);
    });
});

describe('a key file the loader refuses', () => {
    it('refuses two Ed25519 keys, two ML-DSA-65 keys, and an ML-DSA-65 key alone', () => {
        const ed = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
        const ml = generateKeyPairSync('ml-dsa-65').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
        expect(() => loadSigningKey(ed + ed)).toThrow('two Ed25519 keys');
        expect(() => loadSigningKey(ed + ml + ml)).toThrow('two ML-DSA-65 keys');
        expect(() => loadSigningKey(ml)).toThrow('no Ed25519 key');
        expect(loadSigningKey(ml + ed).mlDsa65).toBeDefined();
    });
});

describe('public-key --ml-dsa', () => {
    it('prints the ML-DSA-65 half, and refuses a key file without one', async () => {
        const config = join(dir, 'config.json');
        writeFileSync(config, JSON.stringify(configJson()));
        const edOnly = ENV.SCANNER_SIGNING_KEY;
        expect(await main(['public-key', '--config', config, '--ml-dsa'], { SCANNER_SIGNING_KEY: edOnly })).toBe(4);
        expect(err.join('')).toContain('no ML-DSA-65 key');
        expect(out).toEqual([]);

        const ml = generateKeyPairSync('ml-dsa-65');
        const both = edOnly + ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
        expect(await main(['public-key', '--config', config, '--ml-dsa'], { SCANNER_SIGNING_KEY: both })).toBe(0);
        expect(out.join('')).toBe(`${rawPublicKeyHexOf(ml.publicKey)}\n`);
        out.length = 0;
        // Without the flag it prints the Ed25519 key, as it always has.
        expect(await main(['public-key', '--config', config], { SCANNER_SIGNING_KEY: both })).toBe(0);
        expect(out.join('')).toBe(`${PUBLIC_HEX}\n`);
    });
});

describe('diff', () => {
    it('reads a hybrid report against the key it carries, and against a --trust-key of both halves', () => {
        const path = join(dir, 'key.pem');
        const { publicKeyHex, mlDsaPublicKeyHex } = generateSigningKey(path, { mlDsa: true });
        const raw = signReport(body(), loadSigningKey(readFileSync(path, 'utf8')));
        expect(loadRunSide(raw, 'old', null).agents).not.toBeNull();
        expect(loadRunSide(raw, 'old', `${publicKeyHex}:${mlDsaPublicKeyHex}`).agents).not.toBeNull();
        // Pinned to the Ed25519 half alone, a hybrid report is not that key's.
        expect(() => loadRunSide(raw, 'old', publicKeyHex)).toThrow('UNTRUSTED_SIGNER');
    });
});

function generatedPublic(privateKey: KeyObject | undefined): KeyObject {
    if (!privateKey) throw new Error('no ML-DSA-65 key');
    return createPublicKey(privateKey);
}
