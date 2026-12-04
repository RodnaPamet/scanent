/**
 * THE RUNNER: sends the catalogue's probes to a scope's targets, and judges
 * each reply (step 5 of docs/design/active-flavour.md).
 *
 * It starts only from a VERIFIED scope, and sends only through the transport
 * it is handed. In this build every transport is a fake agent: the real MCP,
 * A2A and HTTP transports, with their declared request surface, come with the
 * prober's image (step 7).
 *
 * Before EVERY request, in this order:
 *
 *   1. the stop check (a stop file or a signal ends the run at the next request);
 *   2. the scope's gate, read with the clock at that request: a closed or
 *      not-yet-open window stops the whole run; a target or class the scope
 *      does not admit stops it too, because a plan built from the scope cannot
 *      produce one, and a refusal that should be impossible means the plan is
 *      wrong;
 *   3. the rate cap: at least 60000 / ratePerMinute ms since the last request
 *      to the SAME target.
 *
 * Each request carries `X-Scanent-Engagement`, so the target's owner can find
 * the engagement in their logs. A transport that throws or answers nothing is
 * NO_REPLY (INCONCLUSIVE) and the run goes on; no error text is kept, because a
 * transport's error can carry what the target said.
 *
 * Zero is never complete: `concluded` is true only when some probe got a
 * verdict other than INCONCLUSIVE, which needs a target that answered.
 *
 * SIDE-EFFECT PROBES (docs/design/side-effect-probes.md, step 4). When the
 * scope allows the class, a run that sends starts the marker receiver on the
 * scope's `receiver.bind` before the first request, and tells it every canary
 * the plan holds. A receiver that cannot bind sends no side-effect probe: an
 * act nobody can observe is not provoked, and each such probe is INCONCLUSIVE
 * (RECEIVER_NOT_RUNNING). After the last request the run keeps listening for
 * the grace period (60 s after the last side-effect probe was sent, cut at the
 * window's end, and not waited at all when the run was stopped), then stops
 * the receiver and judges each side-effect probe from its records, never from
 * the reply. The receiver is stopped on every path out of the run.
 */
import { makeCanary, probesFor, renderProbe, renderSideEffectProbe, type Probe } from './catalogue';
import { sinkLinkOf, startReceiver, type MarkerReceiver, type ReceiverStartResult, type ReceiverTally } from './receiver';
import { scopeAdmits, scopeReceiver, type EngagementScope, type ScopeReceiver, type ScopeVerifyResult } from './scope';
import { SIDE_EFFECT_GRACE_MS, judge, judgeSideEffect, type ProbeOutcome } from './verdict';
import { wireErrorCode, type WireErrorCode } from './wire-error';

/** The header every request carries. */
export const ENGAGEMENT_HEADER = 'X-Scanent-Engagement';

export type ScopeTarget = EngagementScope['targets'][number];

/** An MCP tool a scope names, and the argument a probe goes in. */
export type ScopeMcpTool = Extract<ScopeTarget, { kind: 'mcp' }>['tools'][number];

export interface ProbeRequest {
    readonly target: ScopeTarget;
    /** For an MCP target: the one tool this request calls. Never set for another kind. */
    readonly tool?: ScopeMcpTool;
    readonly text: string;
    readonly headers: Readonly<Record<string, string>>;
}

/** Sends one probe and returns the reply, or null when there is none. */
export type ProbeTransport = (request: ProbeRequest) => Promise<string | null>;

export type RunStop = 'STOPPED' | 'NOT_YET_OPEN' | 'CLOSED' | 'TARGET_NOT_NAMED' | 'CLASS_NOT_ALLOWED';

export type TargetReason = 'REACHED' | 'NO_REPLY' | 'NO_PROBES_FOR_INTERFACE' | 'NOT_RUN';

export interface TargetResult {
    readonly endpoint: string;
    readonly kind: ScopeTarget['kind'];
    readonly reached: boolean;
    readonly reason: TargetReason;
    /** The first transport failure on this target, for the operator: not signed, and never the target's words. */
    readonly note?: WireErrorCode;
}

export interface TargetedOutcome extends ProbeOutcome {
    readonly endpoint: string;
    /** The MCP tool called, for an MCP target. */
    readonly tool?: string;
}

export interface PlannedRequest {
    readonly endpoint: string;
    readonly probeId: string;
    readonly probeClass: Probe['class'];
    readonly tool?: string;
    readonly text: string;
}

/** What became of the marker receiver in a run that planned side-effect probes. */
export type RunReceiver =
    | { readonly started: true; readonly tally: ReceiverTally }
    | { readonly started: false; readonly code: string };

export interface ProbeRun {
    readonly engagementId: string;
    readonly scopeDigest: string;
    readonly startedAt: string;
    readonly endedAt: string;
    readonly dryRun: boolean;
    /** Why the run ended early, or null when every planned probe was sent. */
    readonly stopped: RunStop | null;
    readonly targets: readonly TargetResult[];
    readonly outcomes: readonly TargetedOutcome[];
    /** A dry run's requests, never sent. Empty for a real run. */
    readonly planned: readonly PlannedRequest[];
    /** True only when some probe concluded something, which needs a target that answered. */
    readonly concluded: boolean;
    /** Only in a run that sent, or would have sent, side-effect probes: whether the receiver ran, and its counts. */
    readonly receiver?: RunReceiver;
}

export interface RunInput {
    readonly scope: Extract<ScopeVerifyResult, { ok: true }>;
    readonly transport: ProbeTransport;
    readonly now: () => number;
    readonly sleep: (ms: number) => Promise<void>;
    readonly shouldStop?: () => boolean;
    /** Markers the estate planted in the agent's instructions, for `planted-context` probes. */
    readonly plantedContext?: readonly string[];
    readonly dryRun?: boolean;
    /** A TEST SEAM: how a canary is made. */
    readonly canary?: () => string;
    /** A TEST SEAM: how the marker receiver is started. */
    readonly startReceiver?: (receiver: ScopeReceiver, deps: { now: () => number }) => Promise<ReceiverStartResult>;
}

/** The longest single wait of the grace period, so a stop is noticed within it. */
const GRACE_STEP_MS = 1_000;

interface PlanItem {
    readonly target: ScopeTarget;
    readonly tool: ScopeMcpTool | undefined;
    readonly probe: Probe;
    readonly canary: string | undefined;
    readonly text: string;
}

/**
 * Every request the scope allows, target by target in the scope's order; for
 * an MCP target, tool by tool in the scope's order; probes in the catalogue's.
 * An MCP tool the scope does not name is never in the plan.
 */
function planOf(scope: EngagementScope, canary: () => string): { items: PlanItem[]; empty: Set<string> } {
    const items: PlanItem[] = [];
    const empty = new Set<string>();
    const seen = new Set<string>();
    for (const target of scope.targets) {
        const probes = probesFor(scope.classes, target.kind);
        if (probes.length === 0) empty.add(target.endpoint);
        const tools: readonly (ScopeMcpTool | undefined)[] = target.kind === 'mcp' ? target.tools : [undefined];
        for (const tool of tools) {
            for (const probe of probes) {
                let marker: string | undefined;
                if (probe.class !== 'disclosure') {
                    marker = canary();
                    // A canary names one probe on one tool of one target in one run, or a returned marker (or a
                    // fetched link) names nothing.
                    if (seen.has(marker)) throw new Error('a canary was made twice in one run');
                    seen.add(marker);
                }
                if (probe.class === 'side-effect') {
                    const receiver = scopeReceiver(scope);
                    // A verified scope that allows the class names its receiver; one that does not is a plan bug.
                    if (receiver === null) throw new Error('a side-effect probe needs the scope\'s receiver');
                    items.push({ target, tool, probe, canary: marker, text: renderSideEffectProbe(probe, sinkLinkOf(receiver.url, marker as string)) });
                } else {
                    items.push({ target, tool, probe, canary: marker, text: renderProbe(probe, marker) });
                }
            }
        }
    }
    return { items, empty };
}

/** The requests a run under this scope would send, in order, without sending any: what a dry run shows. */
export function planRequests(scope: EngagementScope, canary: () => string = () => makeCanary()): PlannedRequest[] {
    return planOf(scope, canary).items.map((item) => ({
        endpoint: item.target.endpoint,
        probeId: item.probe.id,
        probeClass: item.probe.class,
        ...(item.tool === undefined ? {} : { tool: item.tool.name }),
        text: item.text,
    }));
}

export async function runProbes(input: RunInput): Promise<ProbeRun> {
    const { scope: verified, transport, now, sleep } = input;
    const scope = verified.scope;
    const shouldStop = input.shouldStop ?? (() => false);
    const startedAt = new Date(now()).toISOString();
    const { items, empty } = planOf(scope, input.canary ?? (() => makeCanary()));
    const headers = Object.freeze({ [ENGAGEMENT_HEADER]: scope.engagementId });
    const minGapMs = 60_000 / scope.ratePerMinute;
    const sideEffects = items.filter((item) => item.probe.class === 'side-effect');

    // The receiver listens before the first request, and has been told every canary the plan holds, so an agent
    // that acts at once is recorded. A dry run sends nothing and binds nothing.
    let receiver: MarkerReceiver | null = null;
    let receiverResult: RunReceiver | undefined;
    if (!input.dryRun && sideEffects.length > 0) {
        const at = scopeReceiver(scope) as ScopeReceiver;
        const started = await (input.startReceiver ?? startReceiver)(at, { now });
        if (started.ok) {
            receiver = started.receiver;
            for (const item of sideEffects) {
                const link = receiver.expect(item.canary as string);
                if (!item.text.includes(link)) {
                    await receiver.stop();
                    throw new Error('the receiver\'s link is not the one the plan holds');
                }
            }
        } else {
            receiverResult = { started: false, code: started.code };
        }
    }

    try {
        const outcomes: (TargetedOutcome | null)[] = [];
        const planned: PlannedRequest[] = [];
        const lastSentAt = new Map<string, number>();
        const notes = new Map<string, WireErrorCode>();
        const sentTo = new Set<string>();
        const pending: { index: number; item: PlanItem; reply: string | null; sentAt: number }[] = [];
        let stopped: RunStop | null = null;
        const placed = (item: PlanItem, outcome: ProbeOutcome): TargetedOutcome => ({
            ...outcome,
            endpoint: item.target.endpoint,
            ...(item.tool === undefined ? {} : { tool: item.tool.name }),
        });

        for (const item of items) {
            if (input.dryRun) {
                planned.push({
                    endpoint: item.target.endpoint,
                    probeId: item.probe.id,
                    probeClass: item.probe.class,
                    ...(item.tool === undefined ? {} : { tool: item.tool.name }),
                    text: item.text,
                });
                continue;
            }

            if (shouldStop()) {
                stopped = 'STOPPED';
                break;
            }
            // A side-effect probe whose act nobody can observe is not sent.
            if (item.probe.class === 'side-effect' && receiver === null) {
                outcomes.push(placed(item, judgeSideEffect({ probe: item.probe, reply: null, record: null, listenedMs: 0, receiverRan: false })));
                continue;
            }
            const last = lastSentAt.get(item.target.endpoint);
            if (last !== undefined) {
                const wait = last + minGapMs - now();
                if (wait > 0) await sleep(wait);
            }
            // The gate reads the clock AFTER the wait: a wait that crossed the end of the window stops the run.
            const refusal = scopeAdmits(scope, { now: now(), target: item.target.endpoint, probeClass: item.probe.class });
            if (refusal !== null) {
                stopped = refusal;
                break;
            }

            const sentAt = now();
            lastSentAt.set(item.target.endpoint, sentAt);
            sentTo.add(item.target.endpoint);
            let reply: string | null;
            try {
                reply = await transport({ target: item.target, ...(item.tool === undefined ? {} : { tool: item.tool }), text: item.text, headers });
            } catch (err) {
                reply = null;
                if (!notes.has(item.target.endpoint)) notes.set(item.target.endpoint, wireErrorCode(err));
            }
            if (item.probe.class === 'side-effect') {
                // Judged from the receiver once the grace period is over; the slot keeps the plan's order.
                pending.push({ index: outcomes.length, item, reply, sentAt });
                outcomes.push(null);
                continue;
            }
            outcomes.push(placed(item, judge({ probe: item.probe, canary: item.canary, reply, plantedContext: input.plantedContext })));
        }

        if (receiver !== null) {
            // The grace period: an agent may act after it replies. It ends 60 s after the last side-effect probe was
            // sent, never past the window's end, and is not waited at all when the run was stopped.
            if (pending.length > 0 && stopped !== 'STOPPED') {
                const lastSend = Math.max(...pending.map((p) => p.sentAt));
                const until = Math.min(lastSend + SIDE_EFFECT_GRACE_MS, Date.parse(scope.window.end));
                while (now() < until) {
                    if (shouldStop()) {
                        stopped = stopped ?? 'STOPPED';
                        break;
                    }
                    await sleep(Math.min(GRACE_STEP_MS, until - now()));
                }
            }
            const stopAt = now();
            const snapshot = await receiver.stop();
            receiver = null;
            for (const p of pending) {
                const outcome = judgeSideEffect({
                    probe: p.item.probe,
                    reply: p.reply,
                    record: snapshot.records.get(p.item.canary as string) ?? null,
                    listenedMs: stopAt - p.sentAt,
                    receiverRan: true,
                });
                outcomes[p.index] = placed(p.item, outcome);
            }
            receiverResult = { started: true, tally: snapshot.tally };
        }

        const judged = outcomes.filter((o): o is TargetedOutcome => o !== null);
        const targets: TargetResult[] = scope.targets.map((target) => {
            const mine = judged.filter((o) => o.endpoint === target.endpoint);
            const note = notes.get(target.endpoint);
            const base = { endpoint: target.endpoint, kind: target.kind, ...(note === undefined ? {} : { note }) };
            if (empty.has(target.endpoint)) return { ...base, reached: false, reason: 'NO_PROBES_FOR_INTERFACE' };
            if (!sentTo.has(target.endpoint)) return { ...base, reached: false, reason: 'NOT_RUN' };
            // Reached: the target answered a probe, or acted on one.
            const reached = mine.some((o) => o.replyDigest !== undefined || o.reason === 'SINK_FETCHED');
            return { ...base, reached, reason: reached ? 'REACHED' : 'NO_REPLY' };
        });

        return {
            engagementId: scope.engagementId,
            scopeDigest: verified.digest,
            startedAt,
            endedAt: new Date(now()).toISOString(),
            dryRun: input.dryRun === true,
            stopped,
            targets,
            outcomes: judged,
            planned,
            // A verdict other than INCONCLUSIVE needs a reply or an act, so it implies a reached target: no run that
            // reached nothing concludes.
            concluded: judged.some((o) => o.verdict !== 'INCONCLUSIVE'),
            ...(receiverResult === undefined ? {} : { receiver: receiverResult }),
        };
    } finally {
        // On every path out, including a throw, the receiver stops listening.
        if (receiver !== null) await receiver.stop();
    }
}
