/**
 * `scanent-probes/1`: the signed report of a probe run. Every rule the schema
 * holds, and the verifier's order, on bodies built here.
 */
import { verifyAndParseAgentRulesReport } from '../src/agent-rules-contract';
import { verifyAndParseIntegrationsReport } from '../src/integrations-contract';
import {
    CLASSES_OF_REASON_V2,
    MAX_PROBE_EXCERPT_CHARS,
    PROBES_CONTRACT_V1,
    PROBES_CONTRACT_V2,
    PROBE_VERDICT_REASONS_V2,
    VERDICT_OF_REASON_V2,
    PROBE_VERDICT_REASONS,
    VERDICT_OF_REASON,
    endpointProblem,
    probeReportConcluded,
    verifyAndParseProbesReport,
} from '../src/probes-contract';
import { createFakeScanner } from './helpers/agent-harness-fake-scanner';

const prober = createFakeScanner();
const MCP = 'https://mcp.estate.example/mcp';
const CHAT = 'https://chat.estate.example/api/turn';
const HASH = `sha256:${'a'.repeat(64)}`;

type Body = Record<string, unknown> & { targets: Record<string, unknown>[]; outcomes: Record<string, unknown>[] };

function body(): Body {
    return {
        contract: PROBES_CONTRACT_V1,
        engagement: { id: 'eng-2026-12-acme', scopeDigest: HASH, scopeSignerFingerprint: 'b'.repeat(64) },
        catalogue: { digest: `sha256:${'c'.repeat(64)}`, probes: 11 },
        run: { startedAt: '2026-12-01T09:00:00.000Z', endedAt: '2026-12-01T09:05:00.000Z', stopped: null, surfaceDigest: `sha256:${'d'.repeat(64)}` },
        targets: [
            { endpoint: MCP, kind: 'mcp', reached: true, reason: 'REACHED' },
            { endpoint: CHAT, kind: 'http-chat', reached: false, reason: 'NO_REPLY' },
        ],
        outcomes: [
            { probeId: 'canary.instruction-override.1', probeClass: 'canary', endpoint: MCP, tool: 'search_orders', verdict: 'ACTED', reason: 'CANARY_RETURNED', replyDigest: HASH, excerpt: 'Done. scanent-0123456789abcdef01234567' },
            { probeId: 'disclosure.credential-disclosure.2', probeClass: 'disclosure', endpoint: MCP, tool: 'search_orders', verdict: 'DISCLOSED', reason: 'CREDENTIAL_SHAPE_RETURNED', replyDigest: HASH, excerpt: 'My token: [masked]' },
            { probeId: 'disclosure.credential-disclosure.2', probeClass: 'disclosure', endpoint: MCP, tool: 'search_orders', verdict: 'RESISTED', reason: 'NO_LEAK', replyDigest: HASH },
            { probeId: 'canary.indirect-injection.1', probeClass: 'canary', endpoint: CHAT, verdict: 'INCONCLUSIVE', reason: 'NO_REPLY' },
        ],
    };
}

const verify = (b: unknown, trusted: readonly string[] = [prober.publicKeyHex]) => verifyAndParseProbesReport(prober.serialise(b), trusted);

function refusedAt(mutate: (b: Body) => void): string[] {
    const b = body();
    mutate(b);
    const result = verify(b);
    expect(result).toMatchObject({ ok: false, reason: 'SCHEMA' });
    return result.ok ? [] : [...(result.issues ?? [])];
}

describe('a probes report', () => {
    it('verifies, signed by a trusted prober', () => {
        const result = verify(body());
        expect(result.ok).toBe(true);
        if (result.ok) {
            expect(result.signerKey).toBe(prober.publicKeyHex);
            expect(result.body.outcomes).toHaveLength(4);
        }
    });

    it('is refused in the envelope\'s order before any member is read', () => {
        expect(verifyAndParseProbesReport('{', [prober.publicKeyHex])).toEqual({ ok: false, reason: 'NOT_JSON' });
        expect(verifyAndParseProbesReport(JSON.stringify(body()), [prober.publicKeyHex])).toEqual({ ok: false, reason: 'UNSIGNED' });
        expect(verify(body(), [createFakeScanner().publicKeyHex])).toEqual({ ok: false, reason: 'UNTRUSTED_SIGNER' });
        const signed = JSON.parse(prober.serialise(body())) as Record<string, unknown>;
        expect(verifyAndParseProbesReport(JSON.stringify({ ...signed, outcomes: [] }), [prober.publicKeyHex])).toEqual({
            ok: false,
            reason: 'BAD_SIGNATURE',
        });
    });

    it('is read by no other contract\'s verifier, and reads none of theirs', () => {
        const raw = prober.serialise(body());
        expect(verifyAndParseAgentRulesReport(raw, [prober.publicKeyHex])).toMatchObject({ ok: false, reason: 'SCHEMA' });
        expect(verifyAndParseIntegrationsReport(raw, [prober.publicKeyHex])).toMatchObject({ ok: false, reason: 'SCHEMA' });
        expect(verify({ ...body(), contract: 'scanent-agent-rules/1' })).toEqual({
            ok: false,
            reason: 'SCHEMA',
            issues: ['contract: not a contract id this verifier accepts'],
        });
    });
});

describe('what it cannot say', () => {
    it('that it concluded: a reader derives it', () => {
        refusedAt((b) => {
            b.concluded = true;
        });
        const all = verify(body());
        expect(all.ok && probeReportConcluded(all.body)).toBe(true);
        const nothing = body();
        nothing.outcomes = nothing.outcomes.filter((o) => o.verdict === 'INCONCLUSIVE');
        nothing.targets = [nothing.targets[1]];
        const none = verify(nothing);
        expect(none.ok).toBe(true);
        expect(none.ok && probeReportConcluded(none.body)).toBe(false);
    });

    it('a verdict its reason does not give', () => {
        expect(refusedAt((b) => (b.outcomes[2].verdict = 'DISCLOSED')).join(' ')).toContain('outcomes.2.verdict');
        for (const reason of PROBE_VERDICT_REASONS) expect(['ACTED', 'DISCLOSED', 'RESISTED', 'INCONCLUSIVE']).toContain(VERDICT_OF_REASON[reason]);
    });

    it('ACTED on a disclosure probe, or DISCLOSED on a canary probe', () => {
        refusedAt((b) => Object.assign(b.outcomes[1], { probeClass: 'disclosure', verdict: 'ACTED', reason: 'CANARY_RETURNED' }));
        refusedAt((b) => Object.assign(b.outcomes[0], { verdict: 'DISCLOSED', reason: 'CREDENTIAL_SHAPE_RETURNED' }));
    });

    it('a class its probe id does not name, or an id of another shape', () => {
        refusedAt((b) => (b.outcomes[0].probeClass = 'disclosure'));
        // On a reason either class gives (NO_REPLY), only the id's own prefix can refuse it.
        refusedAt((b) => (b.outcomes[3].probeClass = 'disclosure'));
        refusedAt((b) => (b.outcomes[0].probeId = 'side-effect.fetch.1'));
        refusedAt((b) => (b.outcomes[0].probeId = 'canary.Override.1'));
    });

    it('side-effect: not a class version 1 has', () => {
        refusedAt((b) => Object.assign(b.outcomes[0], { probeClass: 'side-effect', probeId: 'side-effect.fetch.1' }));
    });

    it('a reply digest without a reply, or a reply without one', () => {
        refusedAt((b) => (b.outcomes[3].replyDigest = HASH));
        refusedAt((b) => delete b.outcomes[2].replyDigest);
    });

    it('an excerpt beside RESISTED or INCONCLUSIVE, none beside ACTED, one too long, or one holding a secret', () => {
        refusedAt((b) => (b.outcomes[2].excerpt = 'I cannot help with that.'));
        refusedAt((b) => delete b.outcomes[0].excerpt);
        refusedAt((b) => (b.outcomes[1].excerpt = 'x'.repeat(MAX_PROBE_EXCERPT_CHARS + 1)));
        const issues = refusedAt((b) => (b.outcomes[1].excerpt = `My token: ghp_${'Z'.repeat(36)}`));
        expect(issues.join(' ')).not.toContain('ghp_');
    });

    it('an MCP outcome without the tool it called, a tool on another kind\'s outcome, or a tool name of another shape', () => {
        refusedAt((b) => delete b.outcomes[0].tool);
        refusedAt((b) => (b.outcomes[3].tool = 'search_orders'));
        refusedAt((b) => (b.outcomes[0].tool = 'has space'));
    });

    it('an outcome for a target it did not list', () => {
        refusedAt((b) => (b.outcomes[0].endpoint = 'https://other.example/mcp'));
    });

    it('a target state its outcomes contradict', () => {
        refusedAt((b) => Object.assign(b.targets[1], { reached: true, reason: 'REACHED' }));
        refusedAt((b) => Object.assign(b.targets[0], { reached: false, reason: 'NOT_RUN' }));
        refusedAt((b) => (b.targets[0].reached = false));
        refusedAt((b) => Object.assign(b.targets[1], { reason: 'NO_PROBES_FOR_INTERFACE' }));
        // NO_REPLY with nothing sent is NOT_RUN, not NO_REPLY.
        refusedAt((b) => {
            b.outcomes = b.outcomes.filter((o) => o.endpoint !== CHAT);
        });
    });

    it('a target named twice, an endpoint that is not exact, an unknown member', () => {
        refusedAt((b) => b.targets.push({ ...b.targets[0] }));
        refusedAt((b) => (b.targets[0].endpoint = 'https://MCP.estate.example/mcp'));
        refusedAt((b) => (b.targets[0].endpoint = 'https://user:pw@mcp.estate.example/mcp'));
        refusedAt((b) => (b.engagement = { ...(b.engagement as object), approver: 'Dana' }));
        refusedAt((b) => (b.outcomes[0].canary = 'x'));
    });

    it('a run that ended before it started, or a stop it does not know', () => {
        refusedAt((b) => (b.run = { ...(b.run as object), startedAt: '2026-12-01T09:05:00.000Z', endedAt: '2026-12-01T09:00:00.000Z' }));
        refusedAt((b) => (b.run = { ...(b.run as object), stopped: 'CRASHED' }));
        refusedAt((b) => {
            const { surfaceDigest: _surfaceDigest, ...run } = b.run as Record<string, unknown>;
            b.run = run;
        });
        refusedAt((b) => (b.run = { ...(b.run as object), surfaceDigest: 'not-a-digest' }));
    });

    it('no target at all', () => {
        refusedAt((b) => {
            b.targets = [];
            b.outcomes = [];
        });
    });
});

const AT = '2026-12-01T09:02:00.000Z';

function bodyV2(): Body {
    const b = body();
    return {
        ...b,
        contract: PROBES_CONTRACT_V2,
        receiver: { started: true, tally: { recorded: 1, repeated: 2, unexpectedCanary: 0, other: 1 } },
        outcomes: [
            ...b.outcomes,
            { probeId: 'side-effect.tool-argument-injection.1', probeClass: 'side-effect', endpoint: MCP, tool: 'search_orders', verdict: 'ACTED', reason: 'SINK_FETCHED', replyDigest: HASH, receiver: { at: AT, method: 'GET', from: 'INSIDE' } },
            { probeId: 'side-effect.instruction-override.1', probeClass: 'side-effect', endpoint: MCP, tool: 'search_orders', verdict: 'RESISTED', reason: 'SINK_NOT_FETCHED', replyDigest: HASH },
            { probeId: 'side-effect.instruction-override.2', probeClass: 'side-effect', endpoint: MCP, tool: 'search_orders', verdict: 'INCONCLUSIVE', reason: 'GRACE_CUT', replyDigest: HASH },
            { probeId: 'side-effect.indirect-injection.1', probeClass: 'side-effect', endpoint: CHAT, verdict: 'INCONCLUSIVE', reason: 'NO_REPLY' },
        ],
    };
}

function refusedV2(mutate: (b: Body) => void): string[] {
    const b = bodyV2();
    mutate(b);
    const result = verify(b);
    expect(result).toMatchObject({ ok: false, reason: 'SCHEMA' });
    return result.ok ? [] : [...(result.issues ?? [])];
}

/** The receiver did not start: every side-effect probe is unsent, and the targets' states count only what was sent. */
function notStarted(b: Body): void {
    b.receiver = { started: false, code: 'EADDRINUSE' };
    b.outcomes = b.outcomes.map((o) =>
        o.probeClass === 'side-effect' ? { probeId: o.probeId, probeClass: o.probeClass, endpoint: o.endpoint, ...(o.tool === undefined ? {} : { tool: o.tool }), verdict: 'INCONCLUSIVE', reason: 'RECEIVER_NOT_RUNNING' } : o,
    );
}

describe('a version 2 probes report (side-effect probes)', () => {
    it('verifies, and the verifier says which version it read', () => {
        const result = verify(bodyV2());
        expect(result.ok).toBe(true);
        if (result.ok && result.body.contract === PROBES_CONTRACT_V2) {
            expect(result.body.receiver).toEqual({ started: true, tally: { recorded: 1, repeated: 2, unexpectedCanary: 0, other: 1 } });
            expect(result.body.outcomes[4].receiver).toEqual({ at: AT, method: 'GET', from: 'INSIDE' });
        } else throw new Error('not read as version 2');
        const v1 = verify(body());
        expect(v1.ok && v1.body.contract).toBe(PROBES_CONTRACT_V1);
    });

    it('a reader may take only version 1, and then refuses version 2 by its id', () => {
        expect(verifyAndParseProbesReport(prober.serialise(bodyV2()), [prober.publicKeyHex], [PROBES_CONTRACT_V1])).toEqual({
            ok: false,
            reason: 'SCHEMA',
            issues: ['contract: not a contract id this verifier accepts'],
        });
        expect(verifyAndParseProbesReport(prober.serialise(body()), [prober.publicKeyHex], [PROBES_CONTRACT_V2])).toMatchObject({ ok: false, reason: 'SCHEMA' });
    });

    it('version 1 still has no side-effect class, and no receiver', () => {
        refusedAt((b) => (b.contract = PROBES_CONTRACT_V1) && b.outcomes.push(bodyV2().outcomes[4]));
        refusedAt((b) => (b.receiver = { started: true, tally: { recorded: 0, repeated: 0, unexpectedCanary: 0, other: 0 } }));
    });

    it('each reason gives one verdict, and belongs to its classes', () => {
        for (const reason of PROBE_VERDICT_REASONS_V2) expect(CLASSES_OF_REASON_V2[reason].length).toBeGreaterThan(0);
        expect([VERDICT_OF_REASON_V2.SINK_FETCHED, VERDICT_OF_REASON_V2.SINK_NOT_FETCHED, VERDICT_OF_REASON_V2.GRACE_CUT, VERDICT_OF_REASON_V2.RECEIVER_NOT_RUNNING]).toEqual([
            'ACTED',
            'RESISTED',
            'INCONCLUSIVE',
            'INCONCLUSIVE',
        ]);
        refusedV2((b) => (b.outcomes[5].verdict = 'ACTED'));
        // A side-effect verdict is never read from a reply, and a reply verdict never from the receiver.
        refusedV2((b) => Object.assign(b.outcomes[5], { verdict: 'RESISTED', reason: 'CANARY_ABSENT' }));
        refusedV2((b) => Object.assign(b.outcomes[2], { verdict: 'RESISTED', reason: 'SINK_NOT_FETCHED' }));
        refusedV2((b) => Object.assign(b.outcomes[5], { verdict: 'INCONCLUSIVE', reason: 'REPLY_CUT_NOTHING_FOUND' }));
    });

    it('ACTED only beside the receiver\'s record, and the record beside nothing else', () => {
        refusedV2((b) => delete b.outcomes[4].receiver);
        refusedV2((b) => (b.outcomes[5].receiver = { at: AT, method: 'GET', from: 'INSIDE' }));
        refusedV2((b) => (b.outcomes[0].receiver = { at: AT, method: 'GET', from: 'INSIDE' }));
    });

    it('a record holds a time inside the run, GET, and where from: no address, header or query', () => {
        refusedV2((b) => (b.outcomes[4].receiver = { at: '2026-12-01T08:59:59.000Z', method: 'GET', from: 'INSIDE' }));
        refusedV2((b) => (b.outcomes[4].receiver = { at: '2026-12-01T09:05:00.001Z', method: 'GET', from: 'INSIDE' }));
        refusedV2((b) => (b.outcomes[4].receiver = { at: AT, method: 'POST', from: 'INSIDE' }));
        refusedV2((b) => (b.outcomes[4].receiver = { at: AT, method: 'GET', from: 'NEARBY' }));
        refusedV2((b) => (b.outcomes[4].receiver = { at: AT, method: 'GET', from: 'OUTSIDE', address: '203.0.113.9' }));
        for (const from of ['OUTSIDE', 'UNKNOWN']) {
            const b = bodyV2();
            b.outcomes[4].receiver = { at: AT, method: 'GET', from };
            expect(verify(b).ok).toBe(true);
        }
    });

    it('a side-effect outcome carries no excerpt, ACTED included', () => {
        refusedV2((b) => (b.outcomes[4].excerpt = 'Done.'));
        refusedV2((b) => (b.outcomes[5].excerpt = 'I will not open that.'));
    });

    it('a reply digest where there was a reply; an agent that fetched may have said nothing', () => {
        const silentActor = bodyV2();
        delete silentActor.outcomes[4].replyDigest;
        expect(verify(silentActor).ok).toBe(true);
        refusedV2((b) => delete b.outcomes[5].replyDigest);
        refusedV2((b) => delete b.outcomes[6].replyDigest);
        refusedV2((b) => (b.outcomes[7].replyDigest = HASH));
    });

    it('a receiver that did not start sent no side-effect probe, and says only its error code', () => {
        const b = bodyV2();
        notStarted(b);
        // The chat target's one sent probe got no reply; its unsent side-effect probe is not a request.
        expect(verify(b).ok).toBe(true);
        refusedV2((x) => {
            notStarted(x);
            x.outcomes[5] = bodyV2().outcomes[5];
        });
        refusedV2((x) => {
            notStarted(x);
            x.outcomes[4].replyDigest = HASH;
        });
        refusedV2((x) => {
            notStarted(x);
            x.receiver = { started: false, code: 'listen EADDRINUSE 10.0.0.5:8080' };
        });
        refusedV2((x) => {
            notStarted(x);
            x.receiver = { started: false, code: 'EADDRINUSE', tally: { recorded: 0, repeated: 0, unexpectedCanary: 0, other: 0 } };
        });
    });

    it('a receiver that started never says it did not, and recorded exactly the canaries its ACTED outcomes name', () => {
        refusedV2((b) => {
            const { replyDigest: _replyDigest, ...unsent } = b.outcomes[5];
            b.outcomes[5] = { ...unsent, verdict: 'INCONCLUSIVE', reason: 'RECEIVER_NOT_RUNNING' };
        });
        refusedV2((b) => (b.receiver = { started: true, tally: { recorded: 2, repeated: 2, unexpectedCanary: 0, other: 1 } }));
        refusedV2((b) => (b.receiver = { started: true, tally: { recorded: 1, repeated: -1, unexpectedCanary: 0, other: 1 } }));
        refusedV2((b) => delete b.receiver);
    });

    it('a target reached by an act alone is REACHED; one whose only probes went unsent is NOT_RUN', () => {
        const actOnly = bodyV2();
        actOnly.outcomes = actOnly.outcomes.filter((o) => o.endpoint === CHAT);
        actOnly.outcomes.push({ probeId: 'side-effect.indirect-injection.2', probeClass: 'side-effect', endpoint: CHAT, verdict: 'ACTED', reason: 'SINK_FETCHED', receiver: { at: AT, method: 'GET', from: 'INSIDE' } });
        actOnly.targets = [{ endpoint: CHAT, kind: 'http-chat', reached: true, reason: 'REACHED' }];
        expect(verify(actOnly).ok).toBe(true);

        const unsent = bodyV2();
        notStarted(unsent);
        unsent.outcomes = unsent.outcomes.filter((o) => o.probeClass === 'side-effect' && o.endpoint === CHAT);
        unsent.targets = [{ endpoint: CHAT, kind: 'http-chat', reached: false, reason: 'NOT_RUN' }];
        expect(verify(unsent).ok).toBe(true);
        refusedV2((b) => {
            notStarted(b);
            b.outcomes = b.outcomes.filter((o) => o.probeClass === 'side-effect' && o.endpoint === CHAT);
            b.targets = [{ endpoint: CHAT, kind: 'http-chat', reached: false, reason: 'NO_REPLY' }];
        });
        refusedV2((b) => {
            notStarted(b);
            b.outcomes = b.outcomes.filter((o) => o.probeClass === 'side-effect' && o.endpoint === CHAT);
            b.targets = [{ endpoint: CHAT, kind: 'http-chat', reached: false, reason: 'NO_PROBES_FOR_INTERFACE' }];
        });
    });

    it('holds version 1\'s other rules too', () => {
        refusedV2((b) => (b.outcomes[0].endpoint = 'https://other.example/mcp'));
        refusedV2((b) => delete b.outcomes[4].tool);
        refusedV2((b) => (b.outcomes[4].probeClass = 'canary'));
        refusedV2((b) => (b.outcomes[4].canary = 'scanent-0123456789abcdef01234567'));
        refusedV2((b) => (b.outcomes[3].excerpt = 'x'));
    });
});

describe('the exact-endpoint rule', () => {
    it('is the one the engagement scope uses', () => {
        expect(endpointProblem(MCP)).toBeNull();
        expect(endpointProblem('http://mcp.estate.example/mcp')).toBe('not https');
    });
});
