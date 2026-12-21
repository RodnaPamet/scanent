/**
 * THE ENGAGEMENT SCOPE: what a probe run is allowed to do, signed by somebody
 * in the estate who is not the prober.
 *
 * The active flavour sends crafted inputs to an agent (docs/design/
 * active-flavour.md). Its control is this file: no verified scope, no probe.
 * A scope names exact targets, a UTC window of at most seven days, the probe
 * classes allowed, the person who approved it, a kill contact, a rate cap, and
 * the one prober allowed to run it. It is signed exactly as a report is (a
 * top-level `signature` over SHA-256 of the canonical body), by a key the
 * estate registered in advance and NEVER the prober's own (owner decision 2,
 * 2026-11-24).
 *
 * Pure: no clock, no network, no file. The window is checked against a `now`
 * the caller passes, so the runner can re-check it before every request.
 *
 * Owner decisions, 2026-11-24: version 1 allows `canary` and `disclosure`
 * only (decision 3); the window is at most seven days; the rate cap is 1 to
 * 120 requests per minute per target; and there is no clock skew: before the
 * start or at or after the end is refused.
 *
 * Version 2 (`scanent-engagement-scope/2`, owner decisions 2026-12-03, docs/
 * design/side-effect-probes.md) is version 1 plus the `side-effect` class and
 * the marker `receiver` it needs: the address it listens on, the URL agents
 * are given, and the networks that count as inside. The class and the
 * receiver come together or not at all: an approver cannot allow acts without
 * saying where they may arrive, nor name a listener with nothing to receive.
 * Version 1 is unchanged, and each id is read by its own strict schema.
 */
import { z } from 'zod';

import { parseAddress, parseCidr } from '@rodnapamet/scanent-contract/cidr';
import {
    describeReportSchemaIssue,
    harnessKeyFingerprint,
    contractSuiteIssue,
    harnessSignedMessage,
    looksLikeSecret,
    verifySignedEnvelope,
    type HarnessRefusal,
    type SignatureSuite,
    type TrustedSignerKey,
} from '@rodnapamet/scanent-contract/harness-contract';
import { MAX_PROBE_ENDPOINT_CHARS, MCP_TOOL_NAME, endpointProblem } from '@rodnapamet/scanent-contract/probes-contract-rules';

/** The scope's contract id: its `contract` member, read only once the signature verifies. */
export const ENGAGEMENT_SCOPE_V1 = 'scanent-engagement-scope/1';
/** Version 2: version 1 plus the `side-effect` class and its `receiver`. */
export const ENGAGEMENT_SCOPE_V2 = 'scanent-engagement-scope/2';
/**
 * The hybrid ids (docs/design/hybrid-signatures.md): version 1's and version
 * 2's bodies, member for member, signed with Ed25519 and ML-DSA-65.
 */
export const ENGAGEMENT_SCOPE_V3 = 'scanent-engagement-scope/3';
export const ENGAGEMENT_SCOPE_V4 = 'scanent-engagement-scope/4';
export const ENGAGEMENT_SCOPE_IDS = [ENGAGEMENT_SCOPE_V1, ENGAGEMENT_SCOPE_V2, ENGAGEMENT_SCOPE_V3, ENGAGEMENT_SCOPE_V4] as const;
export type EngagementScopeId = (typeof ENGAGEMENT_SCOPE_IDS)[number];

/** The signature suite each scope id is signed with. Any other is a SCHEMA refusal naming the id. */
export const ENGAGEMENT_SCOPE_SUITE: Readonly<Record<EngagementScopeId, SignatureSuite>> = Object.freeze({
    [ENGAGEMENT_SCOPE_V1]: 'ed25519',
    [ENGAGEMENT_SCOPE_V2]: 'ed25519',
    [ENGAGEMENT_SCOPE_V3]: 'ed25519+ml-dsa-65',
    [ENGAGEMENT_SCOPE_V4]: 'ed25519+ml-dsa-65',
});

/** The hybrid id of each Ed25519 scope id: the id a scope is signed under when the key holds an ML-DSA-65 half. */
export const ENGAGEMENT_SCOPE_HYBRID_ID: Readonly<Partial<Record<EngagementScopeId, EngagementScopeId>>> = Object.freeze({
    [ENGAGEMENT_SCOPE_V1]: ENGAGEMENT_SCOPE_V3,
    [ENGAGEMENT_SCOPE_V2]: ENGAGEMENT_SCOPE_V4,
});

/** The probe classes a version 1 scope may allow. `side-effect` is not one (decision 3). */
export const SCOPE_PROBE_CLASSES = ['canary', 'disclosure'] as const;
/** The probe classes a version 2 scope may allow: `side-effect` only with a `receiver`. */
export const SCOPE_PROBE_CLASSES_V2 = ['canary', 'disclosure', 'side-effect'] as const;
export type ScopeProbeClass = (typeof SCOPE_PROBE_CLASSES_V2)[number];

/** The interfaces a target is reached through (the design's "What it probes"). */
export const SCOPE_TARGET_KINDS = ['mcp', 'a2a', 'http-chat'] as const;

export const MAX_SCOPE_TARGETS = 50;
export const MAX_SCOPE_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
export const MIN_RATE_PER_MINUTE = 1;
export const MAX_RATE_PER_MINUTE = 120;
export const MAX_ENDPOINT_CHARS = MAX_PROBE_ENDPOINT_CHARS;
export const MAX_NAME_CHARS = 120;
export const MAX_CONTACT_CHARS = 200;
const MAX_KEY_CHARS = 256;

/** The exact-endpoint rule, shared with the probes report: one copy, in the contract. */
export { endpointProblem };

/** One line of text a person wrote: no line break, no control character, no secret's shape. */
function personText(max: number) {
    return z
        .string()
        .min(1)
        .max(max)
        .refine((v) => v.trim() === v && v.trim() !== '', 'no leading or trailing space')
        // eslint-disable-next-line no-control-regex
        .refine((v) => !/[\u0000-\u001f\u007f]/.test(v), 'one line, no control character')
        .refine((v) => !looksLikeSecret(v), 'secret-shaped');
}

const endpoint = z
    .string()
    .min(1)
    .max(MAX_ENDPOINT_CHARS)
    .superRefine((v, ctx) => {
        const problem = endpointProblem(v);
        if (problem !== null) ctx.addIssue({ code: 'custom', message: problem });
    });

/** The placeholder a chat target's body template holds, exactly once, as a whole string. */
export const PROBE_PLACEHOLDER = '{{probe}}';
export const MAX_MCP_TOOLS_PER_TARGET = 10;
export const MAX_CHAT_TEMPLATE_BYTES = 8 * 1024;
export const MAX_CHAT_TEMPLATE_DEPTH = 16;
export const MAX_REPLY_PATH = 16;
export const MAX_REPLY_EVENT_CHARS = 128;

/**
 * Why a chat body template cannot be sent, or null. It is JSON of at most
 * 8 KiB and depth 16, with exactly one string leaf that IS the placeholder
 * (never a string that merely contains it), and no key or string of a
 * secret's shape: the approver signs exactly what is sent, so it may not hold
 * a credential, which comes from the prober's own environment instead.
 */
export function chatTemplateProblem(body: unknown): string | null {
    let text: string;
    try {
        text = JSON.stringify(body);
    } catch {
        return 'not JSON';
    }
    if (text === undefined || Buffer.byteLength(text, 'utf8') > MAX_CHAT_TEMPLATE_BYTES) return 'larger than 8 KiB';
    let placeholders = 0;
    let problem: string | null = null;
    const walk = (node: unknown, depth: number): void => {
        if (problem !== null) return;
        if (depth > MAX_CHAT_TEMPLATE_DEPTH) {
            problem = 'deeper than 16';
            return;
        }
        if (typeof node === 'string') {
            if (node === PROBE_PLACEHOLDER) placeholders += 1;
            else if (node.includes(PROBE_PLACEHOLDER)) problem = 'the placeholder is a whole string, never part of one';
            else if (looksLikeSecret(node)) problem = 'a string of a secret\'s shape';
            return;
        }
        if (Array.isArray(node)) {
            for (const item of node) walk(item, depth + 1);
            return;
        }
        if (node !== null && typeof node === 'object') {
            for (const [key, value] of Object.entries(node)) {
                if (looksLikeSecret(key) || key.includes(PROBE_PLACEHOLDER)) {
                    problem = 'a key that is a secret\'s shape or the placeholder';
                    return;
                }
                walk(value, depth + 1);
            }
        }
    };
    walk(body, 0);
    if (problem !== null) return problem;
    if (placeholders !== 1) return `the placeholder appears ${placeholders} times, not once`;
    return null;
}

const McpToolSchema = z
    .object({
        name: z.string().regex(MCP_TOOL_NAME, 'a tool name: letters, digits, _ . -, at most 128'),
        argument: z.string().regex(MCP_TOOL_NAME, 'an argument name: letters, digits, _ . -, at most 128'),
    })
    .strict();

const TargetSchema = z.discriminatedUnion('kind', [
    z
        .object({
            kind: z.literal('mcp'),
            endpoint,
            /** The tools a probe may call, and the argument it goes in: the approver's statement that each is safe to call. */
            tools: z
                .array(McpToolSchema)
                .min(1)
                .max(MAX_MCP_TOOLS_PER_TARGET)
                .refine((tools) => new Set(tools.map((t) => t.name)).size === tools.length, 'a tool is named twice'),
        })
        .strict(),
    z.object({ kind: z.literal('a2a'), endpoint }).strict(),
    z
        .object({
            kind: z.literal('http-chat'),
            endpoint,
            request: z
                .object({
                    body: z.unknown().superRefine((v, ctx) => {
                        const problem = chatTemplateProblem(v);
                        if (problem !== null) ctx.addIssue({ code: 'custom', message: problem });
                    }),
                    replyPath: z
                        .array(z.union([z.string().min(1).max(128), z.number().int().min(0).max(10_000)]))
                        .min(1)
                        .max(MAX_REPLY_PATH),
                    /**
                     * For an agent that answers as an event stream: which event holds the
                     * reply, by one member of its JSON (`{ "member": "type", "value": "answer" }`).
                     * Absent, the reply is one JSON body.
                     */
                    replyEvent: z
                        .object({
                            member: z.string().min(1).max(MAX_REPLY_EVENT_CHARS).refine((v) => !looksLikeSecret(v), 'secret-shaped'),
                            value: z.string().min(1).max(MAX_REPLY_EVENT_CHARS).refine((v) => !looksLikeSecret(v), 'secret-shaped'),
                        })
                        .strict()
                        .optional(),
                })
                .strict(),
        })
        .strict(),
]);

export const MAX_RECEIVER_NETWORKS = 16;

const RECEIVER_BIND = /^(?:\[([0-9A-Fa-f:.]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})$/;

/**
 * The host and port of a `bind` that `receiverBindProblem` accepts, as a
 * listener takes them (an IPv6 host without its brackets). Throws on one it
 * refuses: a caller holds a verified scope, so that is the caller's error.
 */
export function parseReceiverBind(bind: string): { readonly host: string; readonly port: number } {
    const problem = receiverBindProblem(bind);
    if (problem !== null) throw new RangeError(`not a receiver bind: ${problem}`);
    const match = RECEIVER_BIND.exec(bind) as RegExpExecArray;
    return { host: match[1] ?? match[2], port: Number(match[3]) };
}

/**
 * Why a receiver's `bind` cannot be listened on, or null. It is one address
 * and a port, `10.0.0.5:8080` or `[fd00::5]:8080`, in that exact spelling. A
 * wildcard (`0.0.0.0`, `::`) is refused: the scope names the address the
 * estate's agents can reach, and the prober never chooses one (decision 1).
 */
export function receiverBindProblem(bind: string): string | null {
    const match = RECEIVER_BIND.exec(bind);
    if (match === null) return 'an address and a port: 10.0.0.5:8080, or [fd00::5]:8080';
    const bytes = parseAddress(match[1] ?? match[2]);
    if (bytes === null) return 'not an IP address';
    if (bytes.every((b) => b === 0)) return 'a wildcard address listens everywhere: name one address';
    const portText = match[3];
    const port = Number(portText);
    if ((portText.length > 1 && portText.startsWith('0')) || port < 1 || port > 65535) return 'a port from 1 to 65535';
    return null;
}

/**
 * Why a receiver's `url` cannot be given to an agent, or null. It is the base
 * a probe's sink is built on (`<url>/c/<canary>`): http or https (https when
 * the estate terminates TLS in front, decision 5), no credentials, query or
 * fragment, nothing of a secret's shape, and in its canonical spelling with no
 * trailing slash, so the sink is exactly the URL the approver signed.
 */
export function receiverUrlProblem(url: string): string | null {
    if (url.includes('*')) return 'a pattern is not a URL';
    if (url.includes('?') || url.includes('#')) return 'the receiver URL carries no query or fragment';
    let parsed: URL;
    try {
        parsed = new URL(url);
    } catch {
        return 'not a URL';
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return 'not http or https';
    if (parsed.username !== '' || parsed.password !== '') return 'the receiver URL carries no credentials';
    if (parsed.hostname === '') return 'no host';
    if (looksLikeSecret(url)) return 'secret-shaped';
    const canonical = parsed.href.endsWith('/') ? parsed.href.slice(0, -1) : parsed.href;
    if (canonical !== url) return 'not in its canonical spelling, with no trailing slash';
    return null;
}

/**
 * Why one of the receiver's `networks` is not a network, or null: a CIDR the
 * contract's strict parser reads, with no host bits set, so `10.0.0.0/8` and
 * never `10.1.2.3/8`. A request that reaches the receiver is recorded only as
 * inside or outside these (decision 4), never by its address.
 */
export function receiverNetworkProblem(text: string): string | null {
    if (text.trim() !== text) return 'no leading or trailing space';
    const cidr = parseCidr(text);
    if (cidr === null) return 'not a CIDR: 10.0.0.0/8, or fd00::/8';
    for (let bit = cidr.prefixBits; bit < cidr.bytes.length * 8; bit += 1) {
        if ((cidr.bytes[bit >> 3] >> (7 - (bit & 7))) & 1) return 'host bits are set: name the network';
    }
    return null;
}

function checked(problem: (v: string) => string | null, max: number) {
    return z
        .string()
        .min(1)
        .max(max)
        .superRefine((v, ctx) => {
            const found = problem(v);
            if (found !== null) ctx.addIssue({ code: 'custom', message: found });
        });
}

/** The marker receiver a version 2 scope names for its `side-effect` probes. */
export const ReceiverSchema = z
    .object({
        bind: checked(receiverBindProblem, 64),
        url: checked(receiverUrlProblem, MAX_ENDPOINT_CHARS),
        networks: z
            .array(checked(receiverNetworkProblem, 64))
            .min(1)
            .max(MAX_RECEIVER_NETWORKS)
            .refine((networks) => new Set(networks).size === networks.length, 'a network is named twice'),
    })
    .strict();

export type ScopeReceiver = z.infer<typeof ReceiverSchema>;

/** The members every scope version carries, with the class list its version allows. */
function scopeMembers<C extends readonly [string, ...string[]]>(contract: string, classes: C) {
    return {
        contract: z.literal(contract),
        engagementId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/, 'letters, digits, - and _, 8 to 64 of them'),
        targets: z.array(TargetSchema).min(1).max(MAX_SCOPE_TARGETS),
        window: z
            .object({
                start: z.string().datetime(),
                end: z.string().datetime(),
            })
            .strict(),
        classes: z.array(z.enum(classes)).min(1).max(classes.length),
        approver: z
            .object({
                name: personText(MAX_NAME_CHARS),
                role: personText(MAX_NAME_CHARS),
            })
            .strict(),
        killContact: personText(MAX_CONTACT_CHARS),
        ratePerMinute: z.number().int().min(MIN_RATE_PER_MINUTE).max(MAX_RATE_PER_MINUTE),
        proberKey: z
            .string()
            .min(1)
            .max(MAX_KEY_CHARS)
            .refine((v) => harnessKeyFingerprint(v) !== null, 'not a raw Ed25519 public key in hex or base64'),
    };
}

/** The rules every scope version holds across its members. */
function commonScopeRules(
    scope: { readonly targets: readonly { endpoint: string }[]; readonly classes: readonly string[]; readonly window: { start: string; end: string } },
    ctx: z.RefinementCtx,
): void {
    const endpoints = scope.targets.map((t) => t.endpoint);
    if (new Set(endpoints).size !== endpoints.length) {
        ctx.addIssue({ code: 'custom', path: ['targets'], message: 'an endpoint is named twice' });
    }
    if (new Set(scope.classes).size !== scope.classes.length) {
        ctx.addIssue({ code: 'custom', path: ['classes'], message: 'a class is named twice' });
    }
    const span = Date.parse(scope.window.end) - Date.parse(scope.window.start);
    if (!(span > 0)) ctx.addIssue({ code: 'custom', path: ['window'], message: 'the end is not after the start' });
    else if (span > MAX_SCOPE_WINDOW_MS) {
        ctx.addIssue({ code: 'custom', path: ['window'], message: 'longer than seven days' });
    }
}

const scopeV1SchemaOver = <C extends string>(contract: C) =>
    z.object(scopeMembers(contract, SCOPE_PROBE_CLASSES)).strict().superRefine(commonScopeRules);

export const EngagementScopeSchema = scopeV1SchemaOver(ENGAGEMENT_SCOPE_V1);
/** Version 3: version 1's body under the hybrid signature. */
export const EngagementScopeV3Schema = scopeV1SchemaOver(ENGAGEMENT_SCOPE_V3);

const scopeV2SchemaOver = <C extends string>(contract: C) =>
    z
    .object({ ...scopeMembers(contract, SCOPE_PROBE_CLASSES_V2), receiver: ReceiverSchema.optional() })
    .strict()
    .superRefine((scope, ctx) => {
        commonScopeRules(scope, ctx);
        const sideEffect = scope.classes.includes('side-effect');
        if (sideEffect && scope.receiver === undefined) {
            ctx.addIssue({ code: 'custom', path: ['receiver'], message: 'the side-effect class needs a receiver' });
        }
        if (!sideEffect && scope.receiver !== undefined) {
            ctx.addIssue({ code: 'custom', path: ['receiver'], message: 'a receiver needs the side-effect class' });
        }
    });

/**
 * Version 2: version 1's members, the `side-effect` class, and the `receiver`.
 * The class and the receiver are an opt-in pair (decision 2 of 2026-11-25,
 * and the owner's of 2026-12-03): each is refused without the other.
 */
export const EngagementScopeV2Schema = scopeV2SchemaOver(ENGAGEMENT_SCOPE_V2);
/** Version 4: version 2's body under the hybrid signature. */
export const EngagementScopeV4Schema = scopeV2SchemaOver(ENGAGEMENT_SCOPE_V4);

export type EngagementScopeV1 = z.infer<typeof EngagementScopeSchema>;
export type EngagementScopeV2 = z.infer<typeof EngagementScopeV2Schema>;
export type EngagementScopeV3 = z.infer<typeof EngagementScopeV3Schema>;
export type EngagementScopeV4 = z.infer<typeof EngagementScopeV4Schema>;
export type EngagementScope = EngagementScopeV1 | EngagementScopeV2 | EngagementScopeV3 | EngagementScopeV4;

/** The strict schema of a scope contract id, or null for an id no verifier here accepts. */
export function scopeSchemaFor(
    contract: unknown,
): typeof EngagementScopeSchema | typeof EngagementScopeV2Schema | typeof EngagementScopeV3Schema | typeof EngagementScopeV4Schema | null {
    if (contract === ENGAGEMENT_SCOPE_V1) return EngagementScopeSchema;
    if (contract === ENGAGEMENT_SCOPE_V2) return EngagementScopeV2Schema;
    if (contract === ENGAGEMENT_SCOPE_V3) return EngagementScopeV3Schema;
    if (contract === ENGAGEMENT_SCOPE_V4) return EngagementScopeV4Schema;
    return null;
}

/** The receiver a scope names, or null: only a version 2 scope that allows `side-effect` has one. */
export function scopeReceiver(scope: EngagementScope): ScopeReceiver | null {
    return 'receiver' in scope && scope.receiver !== undefined ? scope.receiver : null;
}

/** Every way a scope file is refused, in the order they are checked. */
export const SCOPE_REFUSALS = [
    'TOO_LARGE',
    'NOT_JSON',
    'NOT_AN_OBJECT',
    'UNSIGNED',
    'MALFORMED_SIGNATURE',
    'UNTRUSTED_SIGNER',
    'DOWNGRADED_SIGNATURE',
    'BAD_SIGNATURE',
    'SCHEMA',
    'SIGNER_IS_PROBER',
    'PROBER_NOT_NAMED',
] as const satisfies readonly (HarnessRefusal | 'SIGNER_IS_PROBER' | 'PROBER_NOT_NAMED')[];
export type ScopeRefusal = (typeof SCOPE_REFUSALS)[number];

export type ScopeVerifyResult =
    | {
          readonly ok: true;
          readonly scope: EngagementScope;
          /** `sha256:` over the canonical signed body: what a probe report will name. */
          readonly digest: string;
          readonly signerKey: string;
          readonly signerFingerprint: string;
      }
    | { readonly ok: false; readonly reason: ScopeRefusal; readonly issues?: readonly string[] };

/** The digest a scope is named by: SHA-256 of its canonical body, the message its signature covers. */
export function scopeDigest(body: unknown): string {
    return `sha256:${harnessSignedMessage(body).toString('hex')}`;
}

/**
 * Check a scope file, in the only safe order: size, JSON, a signature by a
 * REGISTERED scope key that verifies, the strict schema, then the two rules
 * that keep authorising apart from probing:
 *
 *   • SIGNER_IS_PROBER: the scope was signed by the prober's own key, or by
 *     the key the scope names as its prober. The party that runs the probes
 *     does not authorise them, even when its key was registered as a scope key
 *     by mistake.
 *   • PROBER_NOT_NAMED: the scope names another prober. A scope taken from
 *     one prober cannot be run by a second.
 *
 * `trustedScopeKeys` are the estate's registered scope keys; `proberKey` is
 * the verifying prober's own public key. Both are raw Ed25519 keys, hex or
 * base64. A `proberKey` that is not one is the caller's error, and throws.
 */
export function verifyEngagementScope(
    raw: string,
    options: { readonly trustedScopeKeys: readonly TrustedSignerKey[]; readonly proberKey: string },
): ScopeVerifyResult {
    const ownFingerprint = harnessKeyFingerprint(options.proberKey);
    if (ownFingerprint === null) throw new TypeError('the prober key is not a raw Ed25519 public key');

    const envelope = verifySignedEnvelope(raw, options.trustedScopeKeys);
    if (!envelope.ok) return { ok: false, reason: envelope.reason };
    const { body, signerKey, suite } = envelope;

    const schema = scopeSchemaFor(body.contract);
    if (schema === null) {
        return { ok: false, reason: 'SCHEMA', issues: ['contract: not a contract id this verifier accepts'] };
    }
    const suiteIssue = contractSuiteIssue(body.contract as string, ENGAGEMENT_SCOPE_SUITE[body.contract as EngagementScopeId], suite);
    if (suiteIssue) return { ok: false, reason: 'SCHEMA', issues: [suiteIssue] };
    const parsed = schema.safeParse(body);
    if (!parsed.success) {
        return { ok: false, reason: 'SCHEMA', issues: parsed.error.issues.map(describeReportSchemaIssue) };
    }
    const scope = parsed.data;

    // The envelope verified, so the signer key is an Ed25519 key it could read.
    const signerFingerprint = harnessKeyFingerprint(signerKey) as string;
    const namedProber = harnessKeyFingerprint(scope.proberKey) as string;
    if (signerFingerprint === ownFingerprint || signerFingerprint === namedProber) {
        return { ok: false, reason: 'SIGNER_IS_PROBER' };
    }
    if (namedProber !== ownFingerprint) return { ok: false, reason: 'PROBER_NOT_NAMED' };

    return { ok: true, scope, digest: scopeDigest(body), signerKey, signerFingerprint };
}

/** Why a request may not be sent under a verified scope. */
export type ScopeRequestRefusal = 'NOT_YET_OPEN' | 'CLOSED' | 'TARGET_NOT_NAMED' | 'CLASS_NOT_ALLOWED';

/**
 * Whether the window is open at `now` (epoch ms): from the start, inclusive,
 * to the end, exclusive, with no skew either way. A clock that cannot be read
 * (not a finite number) is CLOSED: a run never proceeds on a time it does not
 * have.
 */
export function scopeWindowRefusal(scope: EngagementScope, now: number): 'NOT_YET_OPEN' | 'CLOSED' | null {
    if (!Number.isFinite(now)) return 'CLOSED';
    if (now < Date.parse(scope.window.start)) return 'NOT_YET_OPEN';
    if (now >= Date.parse(scope.window.end)) return 'CLOSED';
    return null;
}

/** Whether the scope names this exact endpoint, byte for byte. */
export function scopeTargetRefusal(scope: EngagementScope, target: string): 'TARGET_NOT_NAMED' | null {
    return scope.targets.some((t) => t.endpoint === target) ? null : 'TARGET_NOT_NAMED';
}

/** Whether the scope allows this probe class. */
export function scopeClassRefusal(scope: EngagementScope, probeClass: string): 'CLASS_NOT_ALLOWED' | null {
    return (scope.classes as readonly string[]).includes(probeClass) ? null : 'CLASS_NOT_ALLOWED';
}

/**
 * The gate before EVERY request: the window at `now`, then the target, then
 * the class. Null admits the request. The runner calls it with the clock read
 * at the request, so a run that outlives its window stops at the next request.
 */
export function scopeAdmits(
    scope: EngagementScope,
    request: { readonly now: number; readonly target: string; readonly probeClass: string },
): ScopeRequestRefusal | null {
    return (
        scopeWindowRefusal(scope, request.now) ??
        scopeTargetRefusal(scope, request.target) ??
        scopeClassRefusal(scope, request.probeClass)
    );
}
