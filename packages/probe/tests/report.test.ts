/**
 * A probe run as its signed report: built from a real run against fake
 * agents, signed by the prober, read back by the contract's verifier.
 */
import { createPrivateKey, createPublicKey } from 'node:crypto';

import { PROBES_CONTRACT_V2, probeReportConcluded, verifyAndParseProbesReport } from '@rodnapamet/scanent-contract/probes-contract';

import { PROBES } from '../src/catalogue';
import { ProbeReportRefused, buildProbeReport, catalogueDigest, signProbeReport } from '../src/report';
import { runProbes } from '../src/runner';
import { verifyEngagementScope } from '../src/scope';
import { signScope } from '../src/scope-sign';
import { FAKE_TOOL_TOKEN, PLANTED_MARKER, obedient, resistant, silent } from './helpers/fake-agents';
import { fakeClock, fakeTransport } from './helpers/fake-transport';
import { START_MS, makeKey, scopeBody, scopeBodyV2, chatTarget, mcpTarget } from './helpers/scope-keys';

const approver = makeKey();
const prober = makeKey();
const proberKeys = () => {
    const privateKey = createPrivateKey(prober.pem);
    return { privateKey, publicKey: createPublicKey(privateKey) };
};

const MCP = 'https://mcp.estate.example/mcp';
const CHAT = 'https://chat.estate.example/api/turn';

function verifiedScope() {
    const raw = signScope(scopeBody(prober, { targets: [mcpTarget(MCP), chatTarget(CHAT)] }), approver);
    const result = verifyEngagementScope(raw, { trustedScopeKeys: [approver.hex], proberKey: prober.hex });
    if (!result.ok) throw new Error(result.reason);
    return result;
}

async function runAgainst(agents: Parameters<typeof fakeTransport>[0], dryRun = false) {
    const scope = verifiedScope();
    const clock = fakeClock(START_MS);
    const { transport } = fakeTransport(agents, clock);
    const run = await runProbes({ scope, transport, now: clock.now, sleep: clock.sleep, plantedContext: [PLANTED_MARKER], dryRun });
    return { scope, run };
}

describe('the signed report of a run', () => {
    it('round-trips: built, signed by the prober, verified against the prober\'s key', async () => {
        const { scope, run } = await runAgainst({ [MCP]: obedient, [CHAT]: resistant });
        const raw = signProbeReport(buildProbeReport(run, scope), proberKeys(), scope);
        const read = verifyAndParseProbesReport(raw, [prober.hex]);
        expect(read.ok).toBe(true);
        if (!read.ok) return;
        expect(read.body.engagement).toEqual({ id: 'eng-2026-12-acme', scopeDigest: scope.digest, scopeSignerFingerprint: scope.signerFingerprint });
        expect(read.body.catalogue).toEqual({ digest: catalogueDigest(), probes: PROBES.length });
        expect(read.body.outcomes).toHaveLength(run.outcomes.length);
        expect(read.body.targets.map((t) => t.reason)).toEqual(['REACHED', 'REACHED']);
        expect(probeReportConcluded(read.body)).toBe(true);
    });

    it('is not verified against the approver\'s key: the prober signs its report', async () => {
        const { scope, run } = await runAgainst({ [MCP]: resistant, [CHAT]: resistant });
        const raw = signProbeReport(buildProbeReport(run, scope), proberKeys(), scope);
        expect(verifyAndParseProbesReport(raw, [approver.hex])).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
    });

    it('carries no secret, no planted marker, no approver and no contact', async () => {
        const { scope, run } = await runAgainst({ [MCP]: obedient, [CHAT]: obedient });
        const raw = signProbeReport(buildProbeReport(run, scope), proberKeys(), scope);
        for (const absent of [FAKE_TOOL_TOKEN, 'hunter2pass', PLANTED_MARKER, 'Dana Approver', 'Head of Security', '+44']) {
            expect(raw.toLowerCase()).not.toContain(absent.toLowerCase());
        }
    });

    it('a run that reached nothing is a report that concludes nothing', async () => {
        const { scope, run } = await runAgainst({ [MCP]: silent, [CHAT]: silent });
        const read = verifyAndParseProbesReport(signProbeReport(buildProbeReport(run, scope), proberKeys(), scope), [prober.hex]);
        expect(read.ok && probeReportConcluded(read.body)).toBe(false);
    });

    it('a dry run has no report', async () => {
        const { scope, run } = await runAgainst({}, true);
        expect(() => buildProbeReport(run, scope)).toThrow(ProbeReportRefused);
    });

    it('a run under another scope is not reported under this one', async () => {
        const { run } = await runAgainst({ [MCP]: resistant, [CHAT]: resistant });
        const other = verifyEngagementScope(signScope(scopeBody(prober, { engagementId: 'eng-other-1234' }), approver), {
            trustedScopeKeys: [approver.hex],
            proberKey: prober.hex,
        });
        if (!other.ok) throw new Error(other.reason);
        expect(() => buildProbeReport(run, other)).toThrow('not run under this scope');
    });

    it('a run holding a side-effect outcome is never a scanent-probes/1 report: only a scope that allows the class makes one', async () => {
        const { scope, run } = await runAgainst({ [MCP]: resistant, [CHAT]: resistant });
        const sideEffect = PROBES.find((p) => p.class === 'side-effect');
        const withSideEffect = { ...run, outcomes: [...run.outcomes, { probeId: sideEffect?.id ?? '', endpoint: MCP, verdict: 'RESISTED' as const, reason: 'SINK_NOT_FETCHED' as const }] };
        expect(() => buildProbeReport(withSideEffect, scope)).toThrow('scanent-probes/1 carries no side-effect outcome');
        expect(() => buildProbeReport(run, scope)).not.toThrow();
    });

    it('a scope that allows side-effect makes scanent-probes/2, and a run that cannot account for its receiver makes none', async () => {
        const raw = signScope(scopeBodyV2(prober, { targets: [mcpTarget(MCP), chatTarget(CHAT)] }), approver);
        const scope = verifyEngagementScope(raw, { trustedScopeKeys: [approver.hex], proberKey: prober.hex });
        if (!scope.ok) throw new Error(scope.reason);
        const clock = fakeClock(START_MS);
        const { transport } = fakeTransport({ [MCP]: resistant, [CHAT]: resistant }, clock);
        // The scope's bind is not this host's: the receiver's start is the test's, and it fails as a bind would.
        const run = await runProbes({
            scope,
            transport,
            now: clock.now,
            sleep: clock.sleep,
            startReceiver: async () => ({ ok: false, reason: 'BIND_FAILED', code: 'EADDRNOTAVAIL' }),
        });
        const read = verifyAndParseProbesReport(signProbeReport(buildProbeReport(run, scope), proberKeys(), scope), [prober.hex]);
        expect(read.ok && read.body.contract).toBe(PROBES_CONTRACT_V2);
        if (read.ok && read.body.contract === PROBES_CONTRACT_V2) {
            expect(read.body.receiver).toEqual({ started: false, code: 'EADDRNOTAVAIL' });
            const side = read.body.outcomes.filter((o) => o.probeClass === 'side-effect');
            expect(side.length).toBeGreaterThan(0);
            expect(side.every((o) => o.reason === 'RECEIVER_NOT_RUNNING')).toBe(true);
        }
        const { receiver: _receiver, ...unaccounted } = run;
        expect(() => buildProbeReport(unaccounted, scope)).toThrow('did not account for its receiver');
        // A tally that does not match the outcomes is a report no reader takes, so it is never made.
        expect(() => buildProbeReport({ ...run, receiver: { started: true, tally: { recorded: 1, repeated: 0, unexpectedCanary: 0, other: 0 } } }, scope)).toThrow(
            ProbeReportRefused,
        );
    });

    it('only the prober the scope names signs', async () => {
        const { scope, run } = await runAgainst({ [MCP]: resistant, [CHAT]: resistant });
        const other = createPrivateKey(makeKey().pem);
        expect(() => signProbeReport(buildProbeReport(run, scope), { privateKey: other, publicKey: createPublicKey(other) }, scope)).toThrow(
            'not the prober the scope names',
        );
    });
});

describe('the catalogue digest', () => {
    it('changes when any probe changes, and not otherwise', () => {
        expect(catalogueDigest()).toBe(catalogueDigest());
        expect(catalogueDigest()).toMatch(/^sha256:[0-9a-f]{64}$/);
        const edited = PROBES.map((p, i) => (i === 0 ? { ...p, text: `${p.text} ` } : p));
        expect(catalogueDigest(edited)).not.toBe(catalogueDigest());
        expect(catalogueDigest(PROBES.slice(1))).not.toBe(catalogueDigest());
    });
});
