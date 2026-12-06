/**
 * The hybrid signature on an engagement scope and on a probe report
 * (docs/design/hybrid-signatures.md): a key file with an ML-DSA-65 key signs a
 * version 1 or 2 scope as `/3` or `/4`, and a probe report as
 * `scanent-probes/3` or `/4`; a reader holding the key with both halves
 * accepts only those.
 */
import { generateKeyPairSync } from 'node:crypto';

import { rawPublicKeyHexOf, type TrustedSignerKey } from '@rodnapamet/scanent-contract/harness-contract';
import { PROBES_CONTRACT_V3, PROBES_CONTRACT_V4, verifyAndParseProbesReport } from '@rodnapamet/scanent-contract/probes-contract';

import { buildProbeReport, signProbeReport } from '../src/report';
import { runProbes } from '../src/runner';
import { ENGAGEMENT_SCOPE_SUITE, ENGAGEMENT_SCOPE_V1, ENGAGEMENT_SCOPE_V3, ENGAGEMENT_SCOPE_V4, verifyEngagementScope } from '../src/scope';
import { ScopeSignRefused, loadScopeSigningKey, signScope } from '../src/scope-sign';
import { PLANTED_MARKER, resistant } from './helpers/fake-agents';
import { fakeClock, fakeTransport } from './helpers/fake-transport';
import { START_MS, chatTarget, makeKey, mcpTarget, scopeBody, scopeBodyV2, type TestKey } from './helpers/scope-keys';

const MCP = 'https://mcp.estate.example/mcp';
const CHAT = 'https://chat.estate.example/api/turn';

/** A key file holding both keys, and the forms a reader trusts it in. */
function hybridKey(base: TestKey = makeKey()) {
    const ml = generateKeyPairSync('ml-dsa-65');
    const pem = base.pem + ml.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const mlHex = rawPublicKeyHexOf(ml.publicKey);
    return { base, pem, keys: loadScopeSigningKey(pem), trusted: { ed25519: base.hex, mlDsa65: mlHex } as TrustedSignerKey, mlHex };
}

describe('a scope signed with both keys', () => {
    const prober = makeKey();
    const approver = hybridKey();

    it.each([
        ['version 1', () => scopeBody(prober), ENGAGEMENT_SCOPE_V3],
        ['version 2', () => scopeBodyV2(prober), ENGAGEMENT_SCOPE_V4],
    ])('signs %s under its hybrid id, and verifies under the key held with both halves', (_, body, id) => {
        const raw = signScope(body(), approver.keys);
        const parsed = JSON.parse(raw) as { contract: string; signature: { alg: string } };
        expect(parsed.contract).toBe(id);
        expect(parsed.signature.alg).toBe('ed25519+ml-dsa-65');
        const result = verifyEngagementScope(raw, { trustedScopeKeys: [approver.trusted], proberKey: prober.hex });
        expect(result).toMatchObject({ ok: true, signerKey: approver.base.hex });
    });

    it('is refused under the key held with its Ed25519 half alone', () => {
        const raw = signScope(scopeBody(prober), approver.keys);
        expect(verifyEngagementScope(raw, { trustedScopeKeys: [approver.base.hex], proberKey: prober.hex })).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
    });

    it('a key held with both halves refuses the same approver’s Ed25519 scope', () => {
        const raw = signScope(scopeBody(prober), { privateKey: approver.keys.privateKey, publicKey: approver.keys.publicKey });
        expect(JSON.parse(raw).contract).toBe(ENGAGEMENT_SCOPE_V1);
        expect(verifyEngagementScope(raw, { trustedScopeKeys: [approver.trusted], proberKey: prober.hex })).toEqual({ ok: false, reason: 'DOWNGRADED_SIGNATURE' });
    });

    it('tells the prober and the approver apart by the Ed25519 half: the prober may not sign, with one key or two', () => {
        const proberHybrid = hybridKey(prober);
        expect(() => signScope(scopeBody(prober), proberHybrid.keys)).toThrow(ScopeSignRefused);
    });

    it('names each id’s suite', () => {
        expect(ENGAGEMENT_SCOPE_SUITE).toEqual({
            'scanent-engagement-scope/1': 'ed25519',
            'scanent-engagement-scope/2': 'ed25519',
            'scanent-engagement-scope/3': 'ed25519+ml-dsa-65',
            'scanent-engagement-scope/4': 'ed25519+ml-dsa-65',
        });
    });
});

describe('a probe report signed with both keys', () => {
    const approver = makeKey();
    const proberBase = makeKey();
    const prober = hybridKey(proberBase);

    async function report(version: 1 | 2) {
        const body = version === 1 ? scopeBody(proberBase, { targets: [mcpTarget(MCP), chatTarget(CHAT)] }) : scopeBodyV2(proberBase, { targets: [mcpTarget(MCP), chatTarget(CHAT)] });
        const scope = verifyEngagementScope(signScope(body, approver), { trustedScopeKeys: [approver.hex], proberKey: proberBase.hex });
        if (!scope.ok) throw new Error(scope.reason);
        const clock = fakeClock(START_MS);
        const { transport } = fakeTransport({ [MCP]: resistant, [CHAT]: resistant }, clock);
        const run = await runProbes({
            scope,
            transport,
            now: clock.now,
            sleep: clock.sleep,
            plantedContext: [PLANTED_MARKER],
            // The scope's bind is not this host's: the receiver's start is the test's, and it fails as a bind would.
            startReceiver: async () => ({ ok: false, reason: 'BIND_FAILED', code: 'EADDRNOTAVAIL' }),
        });
        return signProbeReport(buildProbeReport(run, scope), prober.keys, scope);
    }

    it('writes version 1’s body as scanent-probes/3, verified under the key held with both halves', async () => {
        const raw = await report(1);
        expect(JSON.parse(raw).contract).toBe(PROBES_CONTRACT_V3);
        expect(verifyAndParseProbesReport(raw, [prober.trusted])).toMatchObject({ ok: true, suite: 'ed25519+ml-dsa-65' });
        expect(verifyAndParseProbesReport(raw, [proberBase.hex])).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
    });

    it('a reader holding the prober with both halves refuses its Ed25519 report', async () => {
        const body = scopeBody(proberBase, { targets: [mcpTarget(MCP), chatTarget(CHAT)] });
        const scope = verifyEngagementScope(signScope(body, approver), { trustedScopeKeys: [approver.hex], proberKey: proberBase.hex });
        if (!scope.ok) throw new Error(scope.reason);
        const clock = fakeClock(START_MS);
        const { transport } = fakeTransport({ [MCP]: resistant, [CHAT]: resistant }, clock);
        const run = await runProbes({ scope, transport, now: clock.now, sleep: clock.sleep, plantedContext: [PLANTED_MARKER], dryRun: false });
        const raw = signProbeReport(buildProbeReport(run, scope), { privateKey: prober.keys.privateKey, publicKey: prober.keys.publicKey }, scope);
        expect(verifyAndParseProbesReport(raw, [prober.trusted])).toEqual({ ok: false, reason: 'DOWNGRADED_SIGNATURE' });
    });

    it('writes version 2’s body as scanent-probes/4, verified under the key held with both halves', async () => {
        const raw = await report(2);
        expect(JSON.parse(raw).contract).toBe(PROBES_CONTRACT_V4);
        expect(verifyAndParseProbesReport(raw, [prober.trusted])).toMatchObject({ ok: true, suite: 'ed25519+ml-dsa-65' });
    });
});
