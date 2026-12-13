/**
 * The hybrid signature (docs/design/hybrid-signatures.md): Ed25519 and
 * ML-DSA-65 over the same message, for every signed report kind.
 *
 * Proved here, for each kind:
 *
 *   - a hybrid report under its hybrid id verifies under a key held with both
 *     halves, and says so (`suite`);
 *   - a key held with both halves refuses a report signed with Ed25519 alone
 *     (`DOWNGRADED_SIGNATURE`), even a valid one under an old id;
 *   - a key held with its Ed25519 half alone refuses a hybrid report
 *     (`UNTRUSTED_SIGNER`), as does a key whose ML-DSA-65 half is another;
 *   - an id signed with the other suite is a `SCHEMA` refusal naming the id;
 *   - the old ids under Ed25519 keys verify exactly as before.
 */
import { generateKeyPairSync, type KeyObject } from 'crypto';

import {
    HARNESS_CONTRACT_SUITE,
    HARNESS_CONTRACT_V4,
    HARNESS_CONTRACT_V5,
    HARNESS_CONTRACT_V6,
    HARNESS_CONTRACT_V7,
    HYBRID_SIGNATURE_BYTES,
    ML_DSA_65_PUBLIC_KEY_BYTES,
    SigningKeyFileError,
    carriedSignerKey,
    harnessKeyFingerprint,
    mlDsa65PublicKeyFromHex,
    parseReportSigningKeys,
    parseTrustedSignerKey,
    rawPublicKeyHexOf,
    signReportEnvelope,
    suiteOfSigningKeys,
    verifyAndParseHarnessReport,
    verifySignedEnvelope,
    type ReportSigningKeys,
    type TrustedSignerKey,
} from '../src/harness-contract';
import {
    AGENT_RULES_CONTRACT_SUITE,
    AGENT_RULES_CONTRACT_V1,
    AGENT_RULES_CONTRACT_V2,
    verifyAndParseAgentRulesReport,
} from '../src/agent-rules-contract';
import {
    INTEGRATIONS_CONTRACT_SUITE,
    INTEGRATIONS_CONTRACT_V1,
    INTEGRATIONS_CONTRACT_V2,
    verifyAndParseIntegrationsReport,
} from '../src/integrations-contract';
import {
    PROBES_CONTRACT_SUITE,
    PROBES_CONTRACT_V1,
    PROBES_CONTRACT_V2,
    PROBES_CONTRACT_V3,
    PROBES_CONTRACT_V4,
    verifyAndParseProbesReport,
} from '../src/probes-contract';
import {
    VULNERABILITIES_CONTRACT_SUITE,
    VULNERABILITIES_CONTRACT_V1,
    VULNERABILITIES_CONTRACT_V2,
    verifyAndParseVulnerabilitiesReport,
} from '../src/vulnerabilities-contract';
import { validV4ReportBody, validV6ReportBody } from './helpers/agent-harness-fake-scanner';
import { body as agentRulesBody } from './helpers/agent-rules-bodies';
import { body as integrationsBody } from './helpers/integrations-bodies';
import { body as probesBody, bodyV2 as probesBodyV2 } from './helpers/probes-bodies';
import { body as vulnerabilitiesBody } from './helpers/vulnerabilities-bodies';

interface Signer {
    readonly keys: ReportSigningKeys;
    /** The key as a reader trusts it: both halves, or the Ed25519 half alone. */
    readonly hybrid: TrustedSignerKey;
    readonly ed25519Only: string;
}

function signer(): Signer {
    const ed = generateKeyPairSync('ed25519');
    const ml = generateKeyPairSync('ml-dsa-65');
    const ed25519 = rawPublicKeyHexOf(ed.publicKey);
    return {
        keys: { ed25519: ed.privateKey, mlDsa65: ml.privateKey },
        hybrid: { ed25519, mlDsa65: rawPublicKeyHexOf(ml.publicKey) },
        ed25519Only: ed25519,
    };
}

const edOnly = (s: Signer): ReportSigningKeys => ({ ed25519: s.keys.ed25519 });

/** A body signed with the keys given, serialised as a report. */
function report(body: object, keys: ReportSigningKeys): string {
    const wire = JSON.parse(JSON.stringify(body)) as Record<string, unknown>;
    return JSON.stringify({ ...wire, signature: signReportEnvelope(wire, keys) });
}

type Verify = (raw: string, trusted: readonly TrustedSignerKey[]) => { ok: boolean; reason?: string; issues?: readonly string[]; suite?: string };

interface Kind {
    readonly name: string;
    readonly verify: Verify;
    /** Each hybrid id, with a valid body under it and the Ed25519 id whose body it is. */
    readonly pairs: ReadonlyArray<{ hybridId: string; edId: string; body: (id: string) => object }>;
}

const KINDS: readonly Kind[] = [
    {
        name: 'harness',
        verify: verifyAndParseHarnessReport,
        pairs: [
            { hybridId: HARNESS_CONTRACT_V5, edId: HARNESS_CONTRACT_V4, body: (id) => ({ ...validV4ReportBody(), contract: id }) },
            { hybridId: HARNESS_CONTRACT_V7, edId: HARNESS_CONTRACT_V6, body: (id) => ({ ...validV6ReportBody(), contract: id }) },
        ],
    },
    {
        name: 'integrations',
        verify: verifyAndParseIntegrationsReport,
        pairs: [{ hybridId: INTEGRATIONS_CONTRACT_V2, edId: INTEGRATIONS_CONTRACT_V1, body: (id) => ({ ...integrationsBody(), contract: id }) }],
    },
    {
        name: 'agent rules',
        verify: verifyAndParseAgentRulesReport,
        pairs: [{ hybridId: AGENT_RULES_CONTRACT_V2, edId: AGENT_RULES_CONTRACT_V1, body: (id) => ({ ...agentRulesBody(), contract: id }) }],
    },
    {
        name: 'vulnerabilities',
        verify: verifyAndParseVulnerabilitiesReport,
        pairs: [{ hybridId: VULNERABILITIES_CONTRACT_V2, edId: VULNERABILITIES_CONTRACT_V1, body: (id) => ({ ...vulnerabilitiesBody(), contract: id }) }],
    },
    {
        name: 'probes',
        verify: (raw, trusted) => verifyAndParseProbesReport(raw, trusted),
        pairs: [
            { hybridId: PROBES_CONTRACT_V3, edId: PROBES_CONTRACT_V1, body: (id) => ({ ...probesBody(), contract: id }) },
            { hybridId: PROBES_CONTRACT_V4, edId: PROBES_CONTRACT_V2, body: (id) => ({ ...probesBodyV2(), contract: id }) },
        ],
    },
];

describe('each id names its suite', () => {
    it('maps every hybrid id to the hybrid and every earlier id to Ed25519', () => {
        expect(HARNESS_CONTRACT_SUITE).toEqual({
            'inflect-agent-harness/2': 'ed25519',
            'inflect-agent-harness/3': 'ed25519',
            'inflect-agent-harness/4': 'ed25519',
            'inflect-agent-harness/5': 'ed25519+ml-dsa-65',
            'inflect-agent-harness/6': 'ed25519',
            'inflect-agent-harness/7': 'ed25519+ml-dsa-65',
        });
        expect(INTEGRATIONS_CONTRACT_SUITE).toEqual({ 'scanent-integrations/1': 'ed25519', 'scanent-integrations/2': 'ed25519+ml-dsa-65' });
        expect(AGENT_RULES_CONTRACT_SUITE).toEqual({ 'scanent-agent-rules/1': 'ed25519', 'scanent-agent-rules/2': 'ed25519+ml-dsa-65' });
        expect(VULNERABILITIES_CONTRACT_SUITE).toEqual({
            'scanent-vulnerabilities/1': 'ed25519',
            'scanent-vulnerabilities/2': 'ed25519+ml-dsa-65',
        });
        expect(PROBES_CONTRACT_SUITE).toEqual({
            'scanent-probes/1': 'ed25519',
            'scanent-probes/2': 'ed25519',
            'scanent-probes/3': 'ed25519+ml-dsa-65',
            'scanent-probes/4': 'ed25519+ml-dsa-65',
        });
    });
});

describe.each(KINDS)('a $name report', ({ verify, pairs }) => {
    const s = signer();
    const stranger = signer();

    describe.each(pairs)('$hybridId (the body of $edId)', ({ hybridId, edId, body }) => {
        it('verifies under a key held with both halves, and says it read the hybrid', () => {
            const result = verify(report(body(hybridId), s.keys), [s.hybrid]);
            expect(result).toMatchObject({ ok: true, suite: 'ed25519+ml-dsa-65' });
        });

        it('is refused under a key held with its Ed25519 half alone', () => {
            expect(verify(report(body(hybridId), s.keys), [s.ed25519Only])).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
        });

        it('is refused under a key whose ML-DSA-65 half is another signer’s', () => {
            const crossed = { ed25519: s.ed25519Only, mlDsa65: (stranger.hybrid as { mlDsa65: string }).mlDsa65 };
            expect(verify(report(body(hybridId), s.keys), [crossed])).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
        });

        it('a key held with both halves refuses the same signer’s Ed25519 alone, under either id', () => {
            expect(verify(report(body(edId), edOnly(s)), [s.hybrid])).toEqual({ ok: false, reason: 'DOWNGRADED_SIGNATURE' });
            expect(verify(report(body(hybridId), edOnly(s)), [s.hybrid])).toEqual({ ok: false, reason: 'DOWNGRADED_SIGNATURE' });
        });

        it('the hybrid id signed with Ed25519 alone is a SCHEMA refusal naming the id', () => {
            expect(verify(report(body(hybridId), edOnly(s)), [s.ed25519Only])).toEqual({
                ok: false,
                reason: 'SCHEMA',
                issues: [`contract: ${hybridId} is signed with ed25519+ml-dsa-65, not ed25519`],
            });
        });

        it('the Ed25519 id signed with the hybrid is a SCHEMA refusal naming the id', () => {
            expect(verify(report(body(edId), s.keys), [s.hybrid])).toEqual({
                ok: false,
                reason: 'SCHEMA',
                issues: [`contract: ${edId} is signed with ed25519, not ed25519+ml-dsa-65`],
            });
        });

        it('the Ed25519 id under an Ed25519 key verifies as before', () => {
            expect(verify(report(body(edId), edOnly(s)), [s.ed25519Only])).toMatchObject({ ok: true, suite: 'ed25519' });
        });
    });
});

describe('the hybrid envelope', () => {
    const s = signer();
    const body = { ...validV4ReportBody(), contract: HARNESS_CONTRACT_V5 };
    const raw = report(body, s.keys);
    const envelope = (JSON.parse(raw) as { signature: Record<string, string> }).signature;
    const withSignature = (sig: Record<string, unknown>) => JSON.stringify({ ...body, signature: sig });

    it('carries the Ed25519 half as the key, the raw ML-DSA-65 key, and both signatures at their exact lengths', () => {
        expect(envelope.alg).toBe('ed25519+ml-dsa-65');
        expect(envelope.signerKey).toBe(s.ed25519Only);
        expect(envelope.signerKeyMlDsa).toHaveLength(ML_DSA_65_PUBLIC_KEY_BYTES * 2);
        expect(envelope.sig).toHaveLength(HYBRID_SIGNATURE_BYTES * 2);
        expect(Object.keys(envelope).sort()).toEqual(['alg', 'sig', 'signerKey', 'signerKeyMlDsa']);
    });

    it('verifies only when both halves do', () => {
        const flip = (at: number) => {
            const bytes = Buffer.from(envelope.sig, 'hex');
            bytes[at] ^= 0x01;
            return bytes.toString('hex');
        };
        expect(verifySignedEnvelope(withSignature({ ...envelope, sig: flip(10) }), [s.hybrid])).toEqual({ ok: false, reason: 'BAD_SIGNATURE' });
        expect(verifySignedEnvelope(withSignature({ ...envelope, sig: flip(64 + 100) }), [s.hybrid])).toEqual({ ok: false, reason: 'BAD_SIGNATURE' });
        expect(verifySignedEnvelope(raw, [s.hybrid])).toMatchObject({ ok: true, suite: 'ed25519+ml-dsa-65' });
    });

    it('refuses halves signed over different bodies', () => {
        const other = JSON.parse(report({ ...body, scan: { ...body.scan, id: 'another-scan' } }, s.keys)) as { signature: { sig: string } };
        const mixed = envelope.sig.slice(0, 128) + other.signature.sig.slice(128);
        expect(verifySignedEnvelope(withSignature({ ...envelope, sig: mixed }), [s.hybrid])).toEqual({ ok: false, reason: 'BAD_SIGNATURE' });
    });

    it('is malformed at any other length, in uppercase, or with a member it does not define', () => {
        for (const sig of [
            { ...envelope, sig: envelope.sig.slice(0, 128) },
            { ...envelope, sig: `${envelope.sig}00` },
            { ...envelope, sig: envelope.sig.toUpperCase() },
            { ...envelope, signerKeyMlDsa: envelope.signerKeyMlDsa.slice(2) },
            { ...envelope, signerKeyMlDsa: envelope.signerKeyMlDsa.toUpperCase() },
            { ...envelope, extra: 'x' },
            { ...envelope, alg: 'ml-dsa-65' },
        ]) {
            expect(verifySignedEnvelope(withSignature(sig), [s.hybrid])).toEqual({ ok: false, reason: 'MALFORMED_SIGNATURE' });
        }
    });

    it('is malformed when the ML-DSA-65 key is hex of the right length but no key', () => {
        // 3,904 hex characters that the SPKI decoder accepts or refuses: either way never a key that verifies.
        const zeros = '0'.repeat(ML_DSA_65_PUBLIC_KEY_BYTES * 2);
        const result = verifySignedEnvelope(withSignature({ ...envelope, signerKeyMlDsa: zeros }), [{ ed25519: s.ed25519Only, mlDsa65: zeros }]);
        expect(result.ok).toBe(false);
    });

    it('trusts the ML-DSA-65 half whatever its letter case in the register', () => {
        const held = s.hybrid as { ed25519: string; mlDsa65: string };
        expect(verifySignedEnvelope(raw, [{ ed25519: held.ed25519, mlDsa65: held.mlDsa65.toUpperCase() }])).toMatchObject({ ok: true });
    });

    it('keeps the key’s fingerprint: the Ed25519 half’s, as before', () => {
        expect(harnessKeyFingerprint(envelope.signerKey)).toBe(harnessKeyFingerprint(s.ed25519Only));
    });
});

describe('the signing helpers', () => {
    it('sign with Ed25519 alone, or with the hybrid when an ML-DSA-65 key is given', () => {
        const s = signer();
        expect(suiteOfSigningKeys(edOnly(s))).toBe('ed25519');
        expect(suiteOfSigningKeys(s.keys)).toBe('ed25519+ml-dsa-65');
        expect(signReportEnvelope({ a: 1 }, edOnly(s))).toMatchObject({ alg: 'ed25519', signerKey: s.ed25519Only });
        expect(signReportEnvelope({ a: 1 }, s.keys)).toMatchObject({ alg: 'ed25519+ml-dsa-65', signerKey: s.ed25519Only });
    });

    it('refuse a key in the wrong position or a public key', () => {
        const ed = generateKeyPairSync('ed25519');
        const ml = generateKeyPairSync('ml-dsa-65');
        const sign = (keys: { ed25519: KeyObject; mlDsa65?: KeyObject }) => () => signReportEnvelope({ a: 1 }, keys);
        expect(sign({ ed25519: ml.privateKey })).toThrow(/private Ed25519/);
        expect(sign({ ed25519: ed.publicKey })).toThrow(/private Ed25519/);
        expect(sign({ ed25519: ed.privateKey, mlDsa65: ed.privateKey })).toThrow(/private ML-DSA-65/);
        expect(sign({ ed25519: ed.privateKey, mlDsa65: ml.publicKey })).toThrow(/private ML-DSA-65/);
    });

    it('round-trip a raw ML-DSA-65 public key, and refuse anything else', () => {
        const ml = generateKeyPairSync('ml-dsa-65');
        const hex = rawPublicKeyHexOf(ml.publicKey);
        const back = mlDsa65PublicKeyFromHex(hex);
        expect(back && rawPublicKeyHexOf(back)).toBe(hex);
        expect(mlDsa65PublicKeyFromHex(hex.toUpperCase())).toBeNull();
        expect(mlDsa65PublicKeyFromHex(hex.slice(2))).toBeNull();
        expect(mlDsa65PublicKeyFromHex('')).toBeNull();
        expect(() => rawPublicKeyHexOf(generateKeyPairSync('ed448').publicKey)).toThrow(/Not an Ed25519 or ML-DSA-65 key/);
    });
});

describe('reading keys', () => {
    const pkcs8 = (k: KeyObject) => k.export({ type: 'pkcs8', format: 'pem' }).toString();

    it('reads a key file of one Ed25519 key, with at most one ML-DSA-65 key beside it', () => {
        const ed = generateKeyPairSync('ed25519').privateKey;
        const ml = generateKeyPairSync('ml-dsa-65').privateKey;
        expect(parseReportSigningKeys(pkcs8(ed)).mlDsa65).toBeUndefined();
        expect(parseReportSigningKeys(pkcs8(ed) + pkcs8(ml)).mlDsa65?.asymmetricKeyType).toBe('ml-dsa-65');
        expect(() => parseReportSigningKeys('nothing')).toThrow(SigningKeyFileError);
        expect(() => parseReportSigningKeys(pkcs8(ml))).toThrow('no Ed25519 key');
        const publicBlock = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
        expect(() => parseReportSigningKeys(pkcs8(ed) + publicBlock)).toThrow('not a PKCS#8 private key');
        // An unclosed block, and a block opened inside another, are not read.
        expect(() => parseReportSigningKeys(pkcs8(ed).replace(/-----END PRIVATE KEY-----\n?$/, ''))).toThrow(SigningKeyFileError);
        expect(() => parseReportSigningKeys(`-----BEGIN PRIVATE KEY-----\n${pkcs8(ed)}`)).toThrow(SigningKeyFileError);
        // Linear in the file whatever it holds: 3.4 MB of the shape a backtracking pattern stalls on,
        // which a quadratic reader would not finish inside the test's timeout.
        expect(() => parseReportSigningKeys('-----BEGIN  -----'.repeat(200_000))).toThrow(SigningKeyFileError);
        expect(() => parseReportSigningKeys('-----BEGIN PRIVATE KEY-----\n'.repeat(200_000))).toThrow(SigningKeyFileError);
        // A refusal quotes nothing of the file.
        try {
            parseReportSigningKeys('-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n');
        } catch (e) {
            expect(String((e as Error).message)).not.toContain('c2VjcmV0');
        }
    });

    it('reads a trusted key as the Ed25519 half alone, or as <Ed25519>:<ML-DSA-65 hex>', () => {
        const s = signer();
        const held = s.hybrid as { ed25519: string; mlDsa65: string };
        expect(parseTrustedSignerKey(s.ed25519Only)).toBe(s.ed25519Only);
        expect(parseTrustedSignerKey(`${held.ed25519}:${held.mlDsa65}`)).toEqual(held);
        expect(parseTrustedSignerKey(`${held.ed25519}:${held.mlDsa65.slice(2)}`)).toBeNull();
        expect(parseTrustedSignerKey(`${held.ed25519}:${held.mlDsa65}:x`)).toBeNull();
        expect(parseTrustedSignerKey('not a key')).toBeNull();
    });

    it('reads the key a report carries, as a reader trusting it holds it', () => {
        const s = signer();
        const raw = report({ ...validV4ReportBody(), contract: HARNESS_CONTRACT_V5 }, s.keys);
        const carried = carriedSignerKey(JSON.parse(raw).signature);
        expect(carried).toEqual(s.hybrid);
        expect(verifyAndParseHarnessReport(raw, [carried as TrustedSignerKey])).toMatchObject({ ok: true });
        expect(carriedSignerKey({ alg: 'ed25519', signerKey: s.ed25519Only, sig: 'x' })).toBe(s.ed25519Only);
        expect(carriedSignerKey(null)).toBeNull();
    });
});
