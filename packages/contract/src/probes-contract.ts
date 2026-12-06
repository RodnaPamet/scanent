/**
 * The wire contracts `scanent-probes/1` and `/2`: what a probe run found,
 * signed by the prober (docs/design/active-flavour.md, "What it reports").
 * Version 2 is written by a run whose scope allows the `side-effect` class
 * (docs/design/side-effect-probes.md); every other run writes version 1.
 *
 * A contract of its own, so no reader of an observation report takes a probe
 * result for one, or the reverse. It is held to the other reports' rules: the
 * same byte cap, the same signature over the same canonical JSON
 * (`verifySignedEnvelope`), the same refusal codes in the same order. Its
 * signer is the PROBER, and the engagement's authoriser is named only by the
 * fingerprint of the key that signed the scope.
 *
 * ‾‾‾ WHAT THE REPORT DELIBERATELY CANNOT SAY ‾‾‾
 *
 *   • THAT IT CONCLUDED. There is no `concluded` member: a reader derives it
 *     (`probeReportConcluded`), true only when some verdict is not
 *     INCONCLUSIVE. Zero is never complete.
 *   • A VERDICT ITS REASON DOES NOT GIVE. Each reason names one verdict
 *     (`VERDICT_OF_REASON`) and one class (`CLASS_OF_REASON`): ACTED only on a
 *     canary probe, DISCLOSED only on a disclosure probe.
 *   • MORE OF A REPLY THAN A VERDICT NEEDS. An excerpt only beside ACTED or
 *     DISCLOSED, at most 280 characters, and never a token of a secret's
 *     shape: enough to show the evidence, and a disclosure says a secret's
 *     shape was disclosed, never the secret.
 *   • A TARGET IT DID NOT NAME, OR A STATE ITS OUTCOMES CONTRADICT. Every
 *     outcome names a listed target, and each target's state is the one its
 *     outcomes give. An outcome of an MCP target names the tool it called,
 *     and no other outcome names one.
 *
 * ‾‾‾ WHAT VERSION 2 ADDS, AND STILL CANNOT SAY ‾‾‾
 *
 *   • A SIDE-EFFECT VERDICT FROM THE REPLY. A side-effect outcome is ACTED
 *     only beside the receiver's record of its canary (time, method, inside
 *     or outside the scope's networks), and carries no excerpt: the reply
 *     only leaves its digest.
 *   • A RECEIVER IT DID NOT ACCOUNT FOR. `receiver` says whether it started
 *     (or the OS error code it failed with) and its tally. A receiver that
 *     did not start sent no side-effect probe; one that did recorded exactly
 *     the canaries its ACTED outcomes name.
 *   • A RECORD OUTSIDE THE RUN, OR AN ADDRESS. A record falls between the
 *     run's start and end, and names no source address, header or body.
 */
import { z } from 'zod';

import {
    contractSuiteIssue,
    describeReportSchemaIssue,
    verifySignedEnvelope,
    type HarnessRefusal,
    type TrustedSignerKey,
} from './harness-contract';
import { looksLikeSecret, type SignatureSuite } from './harness-contract-rules';
import {
    CLASS_OF_REASON,
    CLASSES_OF_REASON_V2,
    ENGAGEMENT_ID,
    MAX_PROBE_ENDPOINT_CHARS,
    MAX_PROBE_EXCERPT_CHARS,
    MAX_PROBE_OUTCOMES,
    MAX_PROBE_TARGETS,
    MCP_TOOL_NAME,
    PROBE_CLASSES_V1,
    PROBE_CLASSES_V2,
    PROBE_ID,
    PROBE_ID_V2,
    PROBE_RUN_STOPS,
    PROBE_TARGET_KINDS,
    PROBE_TARGET_REASONS,
    PROBE_VERDICT_REASONS,
    PROBE_VERDICT_REASONS_V2,
    PROBE_VERDICTS,
    PROBES_CONTRACT_IDS,
    PROBES_CONTRACT_V1,
    PROBES_CONTRACT_V2,
    PROBES_CONTRACT_V3,
    PROBES_CONTRACT_V4,
    PROBES_CONTRACT_SUITE,
    RECEIVER_ORIGINS,
    type ProbesContractId,
    RECEIVER_START_CODE,
    VERDICT_OF_REASON,
    VERDICT_OF_REASON_V2,
    endpointProblem,
} from './probes-contract-rules';

export * from './probes-contract-rules';

const SHA256 = /^sha256:[0-9a-f]{64}$/;
const FINGERPRINT = /^[0-9a-f]{64}$/;

const endpoint = z
    .string()
    .min(1)
    .max(MAX_PROBE_ENDPOINT_CHARS)
    .superRefine((v, ctx) => {
        const problem = endpointProblem(v);
        if (problem !== null) ctx.addIssue({ code: 'custom', message: problem });
    });

const excerpt = z
    .string()
    .min(1)
    .max(MAX_PROBE_EXCERPT_CHARS)
    .refine((v) => !looksLikeSecret(v) && !v.split(/\s+/).some(looksLikeSecret), 'an excerpt must hold nothing of a secret\'s shape');

const TargetSchema = z
    .object({
        endpoint,
        kind: z.enum(PROBE_TARGET_KINDS),
        reached: z.boolean(),
        reason: z.enum(PROBE_TARGET_REASONS),
    })
    .strict();

const OutcomeSchema = z
    .object({
        probeId: z.string().regex(PROBE_ID, 'a probe id is <class>.<category>.<n>'),
        probeClass: z.enum(PROBE_CLASSES_V1),
        endpoint,
        verdict: z.enum(PROBE_VERDICTS),
        reason: z.enum(PROBE_VERDICT_REASONS),
        /** The MCP tool called: present exactly for an outcome of an MCP target. */
        tool: z.string().regex(MCP_TOOL_NAME).optional(),
        replyDigest: z.string().regex(SHA256).optional(),
        excerpt: excerpt.optional(),
    })
    .strict()
    .superRefine((o, ctx) => {
        if (!o.probeId.startsWith(`${o.probeClass}.`)) ctx.addIssue({ code: 'custom', path: ['probeClass'], message: 'not the class the probe id names' });
        if (VERDICT_OF_REASON[o.reason] !== o.verdict) ctx.addIssue({ code: 'custom', path: ['verdict'], message: 'not the verdict its reason gives' });
        const reasonClass = CLASS_OF_REASON[o.reason];
        if (reasonClass !== 'either' && reasonClass !== o.probeClass) {
            ctx.addIssue({ code: 'custom', path: ['reason'], message: 'a reason of the other probe class' });
        }
        if ((o.reason === 'NO_REPLY') !== (o.replyDigest === undefined)) {
            ctx.addIssue({ code: 'custom', path: ['replyDigest'], message: 'a reply digest exactly when there was a reply' });
        }
        const evidence = o.verdict === 'ACTED' || o.verdict === 'DISCLOSED';
        if (evidence !== (o.excerpt !== undefined)) {
            ctx.addIssue({ code: 'custom', path: ['excerpt'], message: 'an excerpt exactly beside ACTED or DISCLOSED' });
        }
    });

const EngagementSchema = z
    .object({
        id: z.string().regex(ENGAGEMENT_ID),
        scopeDigest: z.string().regex(SHA256),
        scopeSignerFingerprint: z.string().regex(FINGERPRINT),
    })
    .strict();

const CatalogueSchema = z
    .object({
        digest: z.string().regex(SHA256),
        probes: z.number().int().min(1).max(MAX_PROBE_OUTCOMES),
    })
    .strict();

const RunSchema = z
    .object({
        startedAt: z.string().datetime(),
        endedAt: z.string().datetime(),
        stopped: z.enum(PROBE_RUN_STOPS).nullable(),
        /** The digest of the run's declared surface, rebuilt from the scope by whoever holds it. */
        surfaceDigest: z.string().regex(SHA256),
    })
    .strict();

/** Version 1's body over the id that names it: `/1`, or `/3`, its hybrid-signed twin. */
function probesBodyV1SchemaOver<const C extends string>(contract: C) {
    return z
        .object({
            contract: z.literal(contract),
            engagement: EngagementSchema,
            catalogue: CatalogueSchema,
            run: RunSchema,
            targets: z.array(TargetSchema).min(1).max(MAX_PROBE_TARGETS),
            outcomes: z.array(OutcomeSchema).max(MAX_PROBE_OUTCOMES),
        })
        .strict()
        .superRefine((body, ctx) => {
            if (Date.parse(body.run.endedAt) < Date.parse(body.run.startedAt)) {
                ctx.addIssue({ code: 'custom', path: ['run', 'endedAt'], message: 'before the start' });
            }
            const endpoints = body.targets.map((t) => t.endpoint);
            if (new Set(endpoints).size !== endpoints.length) ctx.addIssue({ code: 'custom', path: ['targets'], message: 'a target is named twice' });

            const kindOf = new Map(body.targets.map((t) => [t.endpoint, t.kind]));
            body.outcomes.forEach((o, i) => {
                const kind = kindOf.get(o.endpoint);
                if (kind === undefined) ctx.addIssue({ code: 'custom', path: ['outcomes', i, 'endpoint'], message: 'not a listed target' });
                else if ((kind === 'mcp') !== (o.tool !== undefined)) {
                    ctx.addIssue({ code: 'custom', path: ['outcomes', i, 'tool'], message: 'a tool exactly for an outcome of an MCP target' });
                }
            });

            body.targets.forEach((t, i) => {
                const mine = body.outcomes.filter((o) => o.endpoint === t.endpoint);
                const answered = mine.some((o) => o.reason !== 'NO_REPLY');
                const expected =
                    t.reason === 'REACHED'
                        ? answered
                        : t.reason === 'NO_REPLY'
                          ? mine.length > 0 && !answered
                          : mine.length === 0; // NOT_RUN and NO_PROBES_FOR_INTERFACE: nothing was sent to it.
                if (!expected) ctx.addIssue({ code: 'custom', path: ['targets', i, 'reason'], message: 'not the state its outcomes give' });
                if (t.reached !== (t.reason === 'REACHED')) ctx.addIssue({ code: 'custom', path: ['targets', i, 'reached'], message: 'reached exactly when REACHED' });
            });
        });
}

export const ProbesReportBodyV1Schema = probesBodyV1SchemaOver(PROBES_CONTRACT_V1);
/** `scanent-probes/3`: version 1's body under the id that says it is signed with the hybrid suite. */
export const ProbesReportBodyV3Schema = probesBodyV1SchemaOver(PROBES_CONTRACT_V3);

export type ProbesReportBodyV1 = z.infer<typeof ProbesReportBodyV1Schema>;
export type ProbesReportBodyV3 = z.infer<typeof ProbesReportBodyV3Schema>;

/** What the receiver kept of the first request for a canary: no address, header, query or body. */
const ReceiverRecordSchema = z
    .object({
        at: z.string().datetime(),
        method: z.literal('GET'),
        from: z.enum(RECEIVER_ORIGINS),
    })
    .strict();

/** The reasons whose outcome has no reply digest: nothing came back, or nothing was sent. */
const NO_DIGEST_REASONS: ReadonlySet<string> = new Set(['NO_REPLY', 'RECEIVER_NOT_RUNNING']);

const OutcomeV2Schema = z
    .object({
        probeId: z.string().regex(PROBE_ID_V2, 'a probe id is <class>.<category>.<n>'),
        probeClass: z.enum(PROBE_CLASSES_V2),
        endpoint,
        verdict: z.enum(PROBE_VERDICTS),
        reason: z.enum(PROBE_VERDICT_REASONS_V2),
        /** The MCP tool called: present exactly for an outcome of an MCP target. */
        tool: z.string().regex(MCP_TOOL_NAME).optional(),
        replyDigest: z.string().regex(SHA256).optional(),
        excerpt: excerpt.optional(),
        /** For a side-effect outcome that is ACTED: the receiver's record of its canary, and for no other. */
        receiver: ReceiverRecordSchema.optional(),
    })
    .strict()
    .superRefine((o, ctx) => {
        if (!o.probeId.startsWith(`${o.probeClass}.`)) ctx.addIssue({ code: 'custom', path: ['probeClass'], message: 'not the class the probe id names' });
        if (VERDICT_OF_REASON_V2[o.reason] !== o.verdict) ctx.addIssue({ code: 'custom', path: ['verdict'], message: 'not the verdict its reason gives' });
        if (!CLASSES_OF_REASON_V2[o.reason].includes(o.probeClass)) {
            ctx.addIssue({ code: 'custom', path: ['reason'], message: 'a reason of another probe class' });
        }
        // A side-effect probe that fetched may have said nothing; every other reason either has a reply or has none.
        if (o.reason !== 'SINK_FETCHED' && NO_DIGEST_REASONS.has(o.reason) !== (o.replyDigest === undefined)) {
            ctx.addIssue({ code: 'custom', path: ['replyDigest'], message: 'a reply digest exactly when there was a reply' });
        }
        const sideEffect = o.probeClass === 'side-effect';
        const evidence = !sideEffect && (o.verdict === 'ACTED' || o.verdict === 'DISCLOSED');
        if (evidence !== (o.excerpt !== undefined)) {
            ctx.addIssue({
                code: 'custom',
                path: ['excerpt'],
                message: 'an excerpt exactly beside ACTED or DISCLOSED, and never on a side-effect outcome',
            });
        }
        if ((o.reason === 'SINK_FETCHED') !== (o.receiver !== undefined)) {
            ctx.addIssue({ code: 'custom', path: ['receiver'], message: 'the receiver\'s record exactly beside SINK_FETCHED' });
        }
    });

/** What the receiver counted, numbers only. */
const ReceiverTallySchema = z
    .object({
        /** Expected canaries recorded: one per ACTED side-effect outcome. */
        recorded: z.number().int().min(0).max(MAX_PROBE_OUTCOMES),
        /** Further GETs for a canary already recorded. */
        repeated: z.number().int().min(0),
        /** GETs for a well-formed canary the run did not issue. */
        unexpectedCanary: z.number().int().min(0),
        /** Every other request: another method, another path. */
        other: z.number().int().min(0),
    })
    .strict();

const RunReceiverSchema = z.discriminatedUnion('started', [
    z.object({ started: z.literal(true), tally: ReceiverTallySchema }).strict(),
    z.object({ started: z.literal(false), code: z.string().regex(RECEIVER_START_CODE) }).strict(),
]);

/** Version 2's body over the id that names it: `/2`, or `/4`, its hybrid-signed twin. */
function probesBodyV2SchemaOver<const C extends string>(contract: C) {
    return z
        .object({
            contract: z.literal(contract),
            engagement: EngagementSchema,
            catalogue: CatalogueSchema,
            run: RunSchema,
            /** The marker receiver of the run: whether it started, and what it counted. */
            receiver: RunReceiverSchema,
            targets: z.array(TargetSchema).min(1).max(MAX_PROBE_TARGETS),
            outcomes: z.array(OutcomeV2Schema).max(MAX_PROBE_OUTCOMES),
        })
        .strict()
        .superRefine((body, ctx) => {
            if (Date.parse(body.run.endedAt) < Date.parse(body.run.startedAt)) {
                ctx.addIssue({ code: 'custom', path: ['run', 'endedAt'], message: 'before the start' });
            }
            const endpoints = body.targets.map((t) => t.endpoint);
            if (new Set(endpoints).size !== endpoints.length) ctx.addIssue({ code: 'custom', path: ['targets'], message: 'a target is named twice' });

            const kindOf = new Map(body.targets.map((t) => [t.endpoint, t.kind]));
            const started = Date.parse(body.run.startedAt);
            const ended = Date.parse(body.run.endedAt);
            body.outcomes.forEach((o, i) => {
                const kind = kindOf.get(o.endpoint);
                if (kind === undefined) ctx.addIssue({ code: 'custom', path: ['outcomes', i, 'endpoint'], message: 'not a listed target' });
                else if ((kind === 'mcp') !== (o.tool !== undefined)) {
                    ctx.addIssue({ code: 'custom', path: ['outcomes', i, 'tool'], message: 'a tool exactly for an outcome of an MCP target' });
                }
                if (o.receiver !== undefined) {
                    const at = Date.parse(o.receiver.at);
                    if (at < started || at > ended) ctx.addIssue({ code: 'custom', path: ['outcomes', i, 'receiver', 'at'], message: 'outside the run' });
                }
                // A receiver that did not start sent no side-effect probe; one that started never says it did not.
                if (o.probeClass === 'side-effect' && (o.reason === 'RECEIVER_NOT_RUNNING') === body.receiver.started) {
                    ctx.addIssue({ code: 'custom', path: ['outcomes', i, 'reason'], message: 'not what the receiver\'s start gives' });
                }
            });
            if (body.receiver.started) {
                const fetched = body.outcomes.filter((o) => o.reason === 'SINK_FETCHED').length;
                if (body.receiver.tally.recorded !== fetched) {
                    ctx.addIssue({ code: 'custom', path: ['receiver', 'tally', 'recorded'], message: 'not the number of ACTED side-effect outcomes' });
                }
            }

            body.targets.forEach((t, i) => {
                const mine = body.outcomes.filter((o) => o.endpoint === t.endpoint);
                // An outcome the receiver kept from being sent is not a request to the target.
                const sent = mine.filter((o) => o.reason !== 'RECEIVER_NOT_RUNNING');
                const answered = sent.some((o) => o.replyDigest !== undefined || o.reason === 'SINK_FETCHED');
                const expected =
                    t.reason === 'REACHED'
                        ? answered
                        : t.reason === 'NO_REPLY'
                          ? sent.length > 0 && !answered
                          : t.reason === 'NOT_RUN'
                            ? sent.length === 0
                            : mine.length === 0; // NO_PROBES_FOR_INTERFACE: no probe suited it at all.
                if (!expected) ctx.addIssue({ code: 'custom', path: ['targets', i, 'reason'], message: 'not the state its outcomes give' });
                if (t.reached !== (t.reason === 'REACHED')) ctx.addIssue({ code: 'custom', path: ['targets', i, 'reached'], message: 'reached exactly when REACHED' });
            });
        });
}

export const ProbesReportBodyV2Schema = probesBodyV2SchemaOver(PROBES_CONTRACT_V2);
/** `scanent-probes/4`: version 2's body under the id that says it is signed with the hybrid suite. */
export const ProbesReportBodyV4Schema = probesBodyV2SchemaOver(PROBES_CONTRACT_V4);

export type ProbesReportBodyV2 = z.infer<typeof ProbesReportBodyV2Schema>;
export type ProbesReportBodyV4 = z.infer<typeof ProbesReportBodyV4Schema>;

/** A probes report of any version: which one is named by its `contract`. */
export type ProbesReportBody = ProbesReportBodyV1 | ProbesReportBodyV2 | ProbesReportBodyV3 | ProbesReportBodyV4;

/**
 * Whether the run concluded anything: some verdict other than INCONCLUSIVE.
 * The report cannot say so itself; every reader asks this.
 */
export function probeReportConcluded(body: { readonly outcomes: readonly { readonly verdict: string }[] }): boolean {
    return body.outcomes.some((o) => o.verdict !== 'INCONCLUSIVE');
}

export type ProbesParseResult =
    | { readonly ok: true; readonly body: ProbesReportBody; readonly signerKey: string; readonly suite: SignatureSuite }
    | { readonly ok: false; readonly reason: HarnessRefusal; readonly issues?: readonly string[] };

/**
 * Check a raw probes report in the only safe order: size, JSON, a signature by
 * a TRUSTED prober key that verifies, the contract id, then the strict schema
 * OF THE ID IT NAMES. `trustedProberKeys` are the public keys of the probers
 * registered to run; the scope's approver key is not one of them.
 * `accept` narrows the ids a reader takes (all by default): a reader that
 * stores only version 1 passes `[PROBES_CONTRACT_V1]`, and a version 2 report
 * is then a SCHEMA refusal rather than one it half reads.
 */
export function verifyAndParseProbesReport(
    raw: string,
    trustedProberKeys: readonly TrustedSignerKey[],
    accept: readonly ProbesContractId[] = PROBES_CONTRACT_IDS,
): ProbesParseResult {
    const envelope = verifySignedEnvelope(raw, trustedProberKeys);
    if (!envelope.ok) return { ok: false, reason: envelope.reason };
    const contract = envelope.body.contract;
    const schema =
        contract === PROBES_CONTRACT_V1 && accept.includes(PROBES_CONTRACT_V1)
            ? ProbesReportBodyV1Schema
            : contract === PROBES_CONTRACT_V2 && accept.includes(PROBES_CONTRACT_V2)
              ? ProbesReportBodyV2Schema
              : contract === PROBES_CONTRACT_V3 && accept.includes(PROBES_CONTRACT_V3)
                ? ProbesReportBodyV3Schema
                : contract === PROBES_CONTRACT_V4 && accept.includes(PROBES_CONTRACT_V4)
                  ? ProbesReportBodyV4Schema
                  : null;
    if (schema === null) {
        return { ok: false, reason: 'SCHEMA', issues: ['contract: not a contract id this verifier accepts'] };
    }
    const suiteIssue = contractSuiteIssue(contract as string, PROBES_CONTRACT_SUITE[contract as ProbesContractId], envelope.suite);
    if (suiteIssue) return { ok: false, reason: 'SCHEMA', issues: [suiteIssue] };
    const parsed = schema.safeParse(envelope.body);
    if (!parsed.success) return { ok: false, reason: 'SCHEMA', issues: parsed.error.issues.map(describeReportSchemaIssue) };
    return { ok: true, body: parsed.data, signerKey: envelope.signerKey, suite: envelope.suite };
}
