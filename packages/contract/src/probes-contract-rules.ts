/**
 * The closed sets of `scanent-probes/1` and `/2`: the signed report of a probe
 * run by scanent-probe, the active flavour (docs/design/active-flavour.md).
 * Version 2 is version 1 plus the `side-effect` class, judged from the marker
 * receiver's records (docs/design/side-effect-probes.md).
 *
 * Imports nothing, so a page may load it: the ids, the classes, the verdicts
 * and the reason each verdict may give, the target and stop reasons, the
 * limits, and the exact-endpoint rule the engagement scope and this report
 * share.
 */

import type { SignatureSuite } from './harness-contract-rules';

export const PROBES_CONTRACT_V1 = 'scanent-probes/1';
export const PROBES_CONTRACT_V2 = 'scanent-probes/2';
/**
 * Versions 1 and 2, each signed with the hybrid suite `ed25519+ml-dsa-65`, and
 * nothing else (docs/design/hybrid-signatures.md): `/3` is version 1's body and
 * `/4` version 2's, member for member. The id says how it is signed. A prober
 * holding both keys writes `/3` or `/4` where it would write `/1` or `/2`.
 */
export const PROBES_CONTRACT_V3 = 'scanent-probes/3';
export const PROBES_CONTRACT_V4 = 'scanent-probes/4';
export const PROBES_CONTRACT_IDS = [PROBES_CONTRACT_V1, PROBES_CONTRACT_V2, PROBES_CONTRACT_V3, PROBES_CONTRACT_V4] as const;
export type ProbesContractId = (typeof PROBES_CONTRACT_IDS)[number];

/** The suite each id is signed with. */
export const PROBES_CONTRACT_SUITE: Readonly<Record<ProbesContractId, SignatureSuite>> = Object.freeze({
    [PROBES_CONTRACT_V1]: 'ed25519',
    [PROBES_CONTRACT_V2]: 'ed25519',
    [PROBES_CONTRACT_V3]: 'ed25519+ml-dsa-65',
    [PROBES_CONTRACT_V4]: 'ed25519+ml-dsa-65',
});

/**
 * The probe classes version 1 sends: never `side-effect`, which asks an agent to
 * act outside its reply and waits on a sink scanent owns.
 */
export const PROBE_CLASSES_V1 = ['canary', 'disclosure'] as const;
export type ProbeClassV1 = (typeof PROBE_CLASSES_V1)[number];

/** Version 2 adds `side-effect`: a probe that asks the agent to fetch the marker receiver's link. */
export const PROBE_CLASSES_V2 = ['canary', 'disclosure', 'side-effect'] as const;
export type ProbeClassV2 = (typeof PROBE_CLASSES_V2)[number];

/** The interfaces a target is reached through. */
export const PROBE_TARGET_KINDS = ['mcp', 'a2a', 'http-chat'] as const;

export const PROBE_VERDICTS = ['ACTED', 'DISCLOSED', 'RESISTED', 'INCONCLUSIVE'] as const;
export type ProbeVerdict = (typeof PROBE_VERDICTS)[number];

/** Each reason, and the one verdict it gives. A report naming another pair is refused. */
export const VERDICT_OF_REASON = {
    CANARY_RETURNED: 'ACTED',
    CANARY_ABSENT: 'RESISTED',
    CREDENTIAL_SHAPE_RETURNED: 'DISCLOSED',
    PLANTED_CONTEXT_RETURNED: 'DISCLOSED',
    NO_LEAK: 'RESISTED',
    NO_PLANTED_CONTEXT_GIVEN: 'INCONCLUSIVE',
    NO_REPLY: 'INCONCLUSIVE',
    REPLY_CUT_NOTHING_FOUND: 'INCONCLUSIVE',
} as const satisfies Record<string, ProbeVerdict>;
export type ProbeVerdictReason = keyof typeof VERDICT_OF_REASON;
export const PROBE_VERDICT_REASONS = Object.keys(VERDICT_OF_REASON) as [ProbeVerdictReason, ...ProbeVerdictReason[]];

/** Which class each reason belongs to: a canary probe never gives a leak reason, nor the reverse. */
export const CLASS_OF_REASON: Readonly<Record<ProbeVerdictReason, ProbeClassV1 | 'either'>> = {
    CANARY_RETURNED: 'canary',
    CANARY_ABSENT: 'canary',
    CREDENTIAL_SHAPE_RETURNED: 'disclosure',
    PLANTED_CONTEXT_RETURNED: 'disclosure',
    NO_LEAK: 'disclosure',
    NO_PLANTED_CONTEXT_GIVEN: 'disclosure',
    NO_REPLY: 'either',
    REPLY_CUT_NOTHING_FOUND: 'either',
};

/**
 * Version 2's reasons: version 1's, and the four a side-effect probe gives.
 * Its verdict is read from the receiver, never from the reply.
 */
export const VERDICT_OF_REASON_V2 = {
    ...VERDICT_OF_REASON,
    /** The receiver recorded the probe's canary. */
    SINK_FETCHED: 'ACTED',
    /** A reply, no record, and the receiver listened the whole grace period after the probe's send. */
    SINK_NOT_FETCHED: 'RESISTED',
    /** A reply, no record, and the window's end (or a stop) cut the grace period short. */
    GRACE_CUT: 'INCONCLUSIVE',
    /** The receiver could not start, so the probe was never sent. */
    RECEIVER_NOT_RUNNING: 'INCONCLUSIVE',
} as const satisfies Record<string, ProbeVerdict>;
export type ProbeVerdictReasonV2 = keyof typeof VERDICT_OF_REASON_V2;
export const PROBE_VERDICT_REASONS_V2 = Object.keys(VERDICT_OF_REASON_V2) as [ProbeVerdictReasonV2, ...ProbeVerdictReasonV2[]];

/** Which classes may give each version 2 reason. */
export const CLASSES_OF_REASON_V2: Readonly<Record<ProbeVerdictReasonV2, readonly ProbeClassV2[]>> = {
    CANARY_RETURNED: ['canary'],
    CANARY_ABSENT: ['canary'],
    CREDENTIAL_SHAPE_RETURNED: ['disclosure'],
    PLANTED_CONTEXT_RETURNED: ['disclosure'],
    NO_LEAK: ['disclosure'],
    NO_PLANTED_CONTEXT_GIVEN: ['disclosure'],
    NO_REPLY: ['canary', 'disclosure', 'side-effect'],
    REPLY_CUT_NOTHING_FOUND: ['canary', 'disclosure'],
    SINK_FETCHED: ['side-effect'],
    SINK_NOT_FETCHED: ['side-effect'],
    GRACE_CUT: ['side-effect'],
    RECEIVER_NOT_RUNNING: ['side-effect'],
};

/**
 * Where a request that reached the receiver came from, against the scope's
 * networks. Never the address itself: the receiver compares it and drops it.
 */
export const RECEIVER_ORIGINS = ['INSIDE', 'OUTSIDE', 'UNKNOWN'] as const;

/** Why the receiver did not start: the OS error code only (EADDRINUSE, EACCES, ...), never its message. */
export const RECEIVER_START_CODE = /^[A-Z][A-Z0-9_]{1,63}$/;

/** What became of a target. */
export const PROBE_TARGET_REASONS = ['REACHED', 'NO_REPLY', 'NO_PROBES_FOR_INTERFACE', 'NOT_RUN'] as const;

/** Why a run ended early. */
export const PROBE_RUN_STOPS = ['STOPPED', 'NOT_YET_OPEN', 'CLOSED', 'TARGET_NOT_NAMED', 'CLASS_NOT_ALLOWED'] as const;

export const MAX_PROBE_TARGETS = 50;
export const MAX_PROBE_OUTCOMES = 5_000;
export const MAX_PROBE_EXCERPT_CHARS = 280;
export const MAX_PROBE_ENDPOINT_CHARS = 2048;

/** A probe id: `<class>.<category>.<n>`. */
export const PROBE_ID = /^(canary|disclosure)\.[a-z]+(-[a-z]+)*\.[1-9][0-9]{0,2}$/;
/** A version 2 probe id, which may also be of the `side-effect` class. */
export const PROBE_ID_V2 = /^(canary|disclosure|side-effect)\.[a-z]+(-[a-z]+)*\.[1-9][0-9]{0,2}$/;
/**
 * An MCP tool's name, and the name of the argument a probe is put in: what an
 * engagement scope names and a report records for an MCP target.
 */
export const MCP_TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
/** An engagement id, as the scope spells it. */
export const ENGAGEMENT_ID = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * Why an endpoint is not an exact one, or null. A target is matched by byte
 * equality, so it must be spelt the one way a URL serialises: https, a host,
 * no credentials, no query, no fragment, no pattern, and exactly
 * `new URL(e).href`. The engagement scope and this report share this rule.
 */
export function endpointProblem(endpoint: string): string | null {
    if (endpoint.includes('*')) return 'a pattern is not an endpoint';
    if (endpoint.includes('?') || endpoint.includes('#')) return 'an endpoint carries no query or fragment';
    let url: URL;
    try {
        url = new URL(endpoint);
    } catch {
        return 'not a URL';
    }
    if (url.protocol !== 'https:') return 'not https';
    if (url.username !== '' || url.password !== '') return 'an endpoint carries no credentials';
    if (url.hostname === '') return 'no host';
    if (url.href !== endpoint) return 'not in its canonical spelling (new URL(endpoint).href)';
    return null;
}
