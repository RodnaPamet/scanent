/**
 * Bodies of `scanent-probes/1` and `/2` reports, as a prober would write them,
 * for the contract's tests.
 */
import { PROBES_CONTRACT_V1, PROBES_CONTRACT_V2 } from '../../src/probes-contract';

export const MCP = 'https://mcp.estate.example/mcp';
export const CHAT = 'https://chat.estate.example/api/turn';
export const HASH = `sha256:${'a'.repeat(64)}`;

export type Body = Record<string, unknown> & { targets: Record<string, unknown>[]; outcomes: Record<string, unknown>[] };

export function body(): Body {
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

export const AT = '2026-12-01T09:02:00.000Z';

export function bodyV2(): Body {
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
