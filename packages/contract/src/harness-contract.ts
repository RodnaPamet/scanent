/**
 * The wire contracts `inflect-agent-harness/2` and `/3`, and
 * the refusal of the retired `/1`.
 *
 * ONE SOURCE OF TRUTH, three readers. `docs/contract.md` is what a
 * scanner is built against, `tests/helpers/agent-harness-fake-scanner.ts` is the
 * executable reference, and these schemas are what the ingest enforces. The suite
 * validates the fake scanner's output against these schemas, and holds the
 * document's limits and lists to these constants, so the three cannot drift
 * apart silently.
 *
 * ‾‾‾ TWO IDS, AND A RETIRED ONE ‾‾‾
 *
 * `/6` is `/4` plus the `agent365` and `entra-agent-id` source kinds, and `/7`
 * is `/6` signed with the hybrid suite, as `/5` is `/4` (harness-contract-rules.ts).
 *
 * `/3` is `/2` plus the `gcp-sa` source kind, and nothing else: one more
 * member of a closed list, which is why
 * it is a new id. Each report is held to the schema of the id it names, so a
 * `/2` report that names `gcp-sa` is refused, as a `/2` verifier would refuse
 * it. The reference scanner speaks `/3`; `/2` stays accepted.
 *
 * `/2` is `/1` plus the `code` source kind, the `UNPARSEABLE` reason, the
 * `unboundCredentials[]` member, and per agent an optional call count on each
 * tool and optional `models[]` endpoints. `/1` was
 * accepted beside it while a `/1` scanner could exist, and was retired at the
 * scanner container's release: a report that
 * names it is a `SCHEMA` refusal, and the ingest writes nothing. Scans already
 * stored from `/1` reports still read, because `/2`'s kinds and reasons
 * contain `/1`'s.
 *
 * ‾‾‾ THE REPORT ARRIVES FROM OUTSIDE ‾‾‾
 *
 * The scanner runs in the CLIENT's environment. Even when it is our code, the
 * bytes cross a network from a machine we do not operate, so every dimension
 * that can grow has a stated maximum and every object is strict: an unknown key
 * is a refusal, not an omission. A field this contract does not define is one
 * the ingest would silently drop, and a scanner relying on it would be reporting
 * something nobody reads.
 *
 * ‾‾‾ VERIFY, THEN PARSE ‾‾‾
 *
 * `verifyAndParseHarnessReport` checks the byte cap, then that the body is JSON,
 * then the SIGNATURE, and only then the schema. Nothing about the report's
 * content is trusted, or even interpreted, before a trusted key has vouched for
 * it — the contract id included: which schema applies is read only after the
 * signature verified. The signed message is SHA-256 over the canonical JSON of
 * the report with its `signature` member removed: the construction
 * `receipt-verification.ts` already uses for mediator receipts, through the
 * same `canonicalJson`.
 *
 * ‾‾‾ WHAT THE REPORT DELIBERATELY CANNOT SAY ‾‾‾
 *
 *   • A LEVEL. The report carries per-criterion verdicts; the ingest derives the
 *     level with `scoreHarness`. A scanner that could state its own conclusion
 *     would be trusted for the one number the product exists to compute.
 *   • A CREDENTIAL. Only a reference — a scheme-prefixed locator such as
 *     `kv://prod/agents/sales-bot` — is accepted, and a value with the shape of
 *     a secret is refused even inside one. That holds for an unbound
 *     credential exactly as for an agent's.
 *   • COMPLETENESS IT DID NOT ESTABLISH. Each source says COMPLETE or
 *     INCOMPLETE; INCOMPLETE must name a reason and COMPLETE may not carry one.
 *     Whether the scan as a whole was complete is derived, never declared.
 *   • A FINDING THE INGEST ACTS ON. `findings[]` is the scanner's own view and
 *     is not acted on. `/2`'s `unboundCredentials[]` is an observation, and the
 *     planner decides whether it is an ORPHAN_CREDENTIAL.
 *
 * PURE apart from `node:crypto`: no database, no clock, no network.
 */
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from 'crypto';
import { z } from 'zod';

import { canonicalJson } from './canonical-json';
import { ed25519PublicKeyFromMaterial } from './receipt-verification';

import {
    HARNESS_CONTRACT_V1,
    HARNESS_CONTRACT_V2,
    HARNESS_CONTRACT_V3,
    HARNESS_CONTRACT_V4,
    HARNESS_CONTRACT_V5,
    HARNESS_CONTRACT_V6,
    HARNESS_CONTRACT_V7,
    HARNESS_CONTRACT_SUITE,
    isScanComplete,
    looksLikeSecret,
    PAYMENT_CLIENT_LIBRARIES,
    PAYMENT_PROTOCOLS,
    SOURCE_KINDS,
    SOURCE_KINDS_V2,
    SOURCE_KINDS_V3,
    SOURCE_KINDS_V6,
    type HarnessContractId,
    type SignatureSuite,
} from './harness-contract-rules';
import {
    ALL_HARNESS_CRITERIA,
    HARNESS_CRITERIA,
    HARNESS_LEVELS,
    isHarnessCriterionId,
    shortfallBarFor,
    type CriterionVerdict,
    type HarnessCriterionId,
} from './harness-ladder';

/**
 * What a ladder is, as far as a result depends on it: the rungs in order, which
 * criterion sits on which rung (and in what order, which `blockingNextRung`
 * follows), and the report-only bar for each reach. Display names are not part
 * of it: renaming a rung changes no level.
 */
export function ladderVersionOf(ladder: {
    readonly levels: readonly string[];
    readonly criteria: Readonly<Record<string, readonly string[]>>;
    readonly bars: Readonly<Record<'read-only' | 'write-or-external' | 'unknown', string>>;
}): string {
    const material = { levels: ladder.levels, criteria: ladder.criteria, bars: ladder.bars };
    return `sha256:${createHash('sha256').update(canonicalJson(material), 'utf8').digest('hex')}`;
}

/**
 * THE LADDER'S VERSION: a hash of the ladder this module was built with. Two
 * results are comparable level for level only when they carry the same one.
 * Derived, never typed in: a change to the ladder changes it, and the test that
 * pins its value makes that change a reviewed diff in two places.
 *
 * It is NOT a member of any signed report body. Every accepted schema is
 * strict, so a body carrying it would be refused by every existing verifier; a
 * report that names its ladder is a new contract id.
 */
export const LADDER_VERSION: string = ladderVersionOf({
    levels: HARNESS_LEVELS,
    criteria: HARNESS_CRITERIA,
    bars: {
        'read-only': shortfallBarFor('read-only'),
        'write-or-external': shortfallBarFor('write-or-external'),
        unknown: shortfallBarFor('unknown'),
    },
});
/**
 * Two view types the stored-row readers below return. The originating
 * application declares them in its read model; these are structurally
 * identical local declarations, so the contract depends on nothing outside
 * this package.
 */

/** One stored source of a scan, as the contract re-validates it. */
export interface StoredSource {
    readonly kind: string;
    readonly status: 'COMPLETE' | 'INCOMPLETE';
    readonly rows: number;
    readonly reason: string | null;
}

/** One model endpoint an agent calls, as `/2` reports it: a reference and a model id. */
export interface HarnessModelEndpointView {
    readonly endpoint: string;
    readonly model: string | null;
}

/**
 * The model endpoints a scan item holds, in three states that never collapse
 * into one another: NOT_REPORTED (the scan said nothing), REPORTED (what the
 * scanner reported, possibly empty) and UNREADABLE (the stored value failed
 * re-validation).
 */
export type HarnessAgentModels =
    | { readonly state: 'NOT_REPORTED' }
    | { readonly state: 'UNREADABLE' }
    | { readonly state: 'REPORTED'; readonly endpoints: readonly HarnessModelEndpointView[] };

export {
    containsCardNumber,
    HARNESS_CONTRACT_IDS,
    HARNESS_CONTRACT_V1,
    HARNESS_CONTRACT_V2,
    HARNESS_CONTRACT_V3,
    HARNESS_CONTRACT_V4,
    HARNESS_CONTRACT_V5,
    HARNESS_CONTRACT_V6,
    HARNESS_CONTRACT_V7,
    HARNESS_CONTRACT_SUITE,
    isScanComplete,
    looksLikeSecret,
    PAYMENT_CLIENT_LIBRARIES,
    PAYMENT_PROTOCOLS,
    SIGNATURE_SUITES,
    SOURCE_KINDS,
    SOURCE_KINDS_ADDED_IN_V6,
    SOURCE_KINDS_V2,
    SOURCE_KINDS_V3,
    SOURCE_KINDS_V6,
    type HarnessContractId,
    type SignatureSuite,
    type PaymentClientLibrary,
    type PaymentProtocol,
} from './harness-contract-rules';

// ─── Bounds. Stated here and enforced at the ingest's transport too. ───

/** The whole report, in bytes, before it is parsed. */
export const MAX_REPORT_BYTES = 5 * 1024 * 1024;
export const MAX_SOURCES = 50;
export const MAX_AGENTS = 5_000;
export const MAX_CREDENTIALS_PER_AGENT = 100;
export const MAX_TOOLS_PER_AGENT = 500;
export const MAX_SKILLS_PER_AGENT = 100;
export const MAX_FINDINGS = 20_000;
/** `/2`: credentials seen bound to no agent, across every source. */
export const MAX_UNBOUND_CREDENTIALS = 10_000;
/** `/2`: model endpoints per agent. */
export const MAX_MODELS_PER_AGENT = 50;
/** `/2`: a tool's call count, and the window it is counted over. */
export const MAX_TOOL_CALLS = 1_000_000_000;
/** `/4`: payment capabilities per agent — one per (library, call site), so a handful in practice. */
export const MAX_PAYMENT_CAPABILITIES_PER_AGENT = 50;
export const MAX_WINDOW_DAYS = 366;
/** Identifiers, names and references. */
export const MAX_ID_CHARS = 256;
/** An evidence pointer: a path, a query, a resource locator. */
export const MAX_EVIDENCE_CHARS = 512;


/**
 * Why a source could not be read completely. The last, `UNPARSEABLE` (a
 * definition the scanner read but could not resolve), is the one `/2` added.
 */
export const INCOMPLETE_REASONS_V2 = [
    'BYTE_CAP',
    'TIME_BOX',
    'AUTH_FAILED',
    'UNREACHABLE',
    'PAGINATION_TORN',
    'RATE_LIMITED',
    'UNPARSEABLE',
] as const;

/** Every reason an accepted report, or a stored scan, can carry. */
export const INCOMPLETE_REASONS = INCOMPLETE_REASONS_V2;

export const FINDING_CODES = [
    'SHADOW_AGENT',
    'UNPINNED_WRITE_TOOL',
    'ORPHAN_CREDENTIAL',
    'INCOMPLETE_SOURCE',
] as const;

const SHA256_HEX = /^sha256:[0-9a-f]{64}$/;

/**
 * A credential REFERENCE: `scheme://locator`, no whitespace. A raw value has no
 * scheme and fails here before the secret-shape check below ever runs.
 */
const REFERENCE = /^[a-z][a-z0-9+.-]{1,31}:\/\/\S{1,480}$/;


const id = z.string().min(1).max(MAX_ID_CHARS);

const credentialRef = z
    .string()
    .regex(REFERENCE, 'a credential must be a scheme://locator reference, never a value')
    .refine((v) => !looksLikeSecret(v), 'a credential reference must not contain a secret-shaped value');

type Members = readonly [string, ...string[]];

/** One source, over one id's kinds and reasons. */
function sourceSchemaOver<const K extends Members, const R extends Members>(kinds: K, reasons: R) {
    return z
        .object({
            kind: z.enum(kinds),
            status: z.enum(['COMPLETE', 'INCOMPLETE']),
            reason: z.enum(reasons).optional(),
            rows: z.number().int().min(0),
        })
        .strict()
        .superRefine((s, ctx) => {
            if (s.status === 'INCOMPLETE' && s.reason === undefined) {
                ctx.addIssue({ code: 'custom', message: 'an INCOMPLETE source must name its reason', path: ['reason'] });
            }
            if (s.status === 'COMPLETE' && s.reason !== undefined) {
                ctx.addIssue({ code: 'custom', message: 'a COMPLETE source cannot carry an incompleteness reason', path: ['reason'] });
            }
        });
}

/**
 * A stored source, re-read against every kind and reason an accepted id can
 * carry. Not a wire schema: a report is held to the schema of its own id.
 */
export const HarnessSourceSchema = sourceSchemaOver(SOURCE_KINDS, INCOMPLETE_REASONS);

const OwnerSchema = z
    .object({
        kind: z.enum(['user', 'group']),
        id,
        /** Where the scanner read it, e.g. `entra-owner-tag`. */
        source: id,
    })
    .strict();

const CredentialSchema = z
    .object({
        ref: credentialRef,
        ageDays: z.number().int().min(0).nullable(),
        expires: z.boolean().nullable(),
        boundToAgent: z.boolean(),
        /** Whether a named person bounds what the credential can reach. */
        grant: z.enum(['delegated', 'app-only', 'unknown']),
    })
    .strict();

const toolMembers = {
    server: z.string().url().max(MAX_EVIDENCE_CHARS),
    name: id,
    manifestHash: z.string().regex(SHA256_HEX).nullable(),
    pinned: z.boolean(),
    /** As the server declares it. Unknown counts as a write. */
    readOnlyHint: z.boolean().nullable(),
};

/**
 * A tool: `/1`'s members, plus `/2`'s optional call count over a window. A
 * count is a number of calls and nothing of what was
 * called with — no input, no output, no prompt. It means something only beside
 * its window, so the two come together or not at all.
 */
const ToolSchemaV2 = z
    .object({
        ...toolMembers,
        /** Calls of this tool by this agent over the last `windowDays`. */
        calls: z.number().int().min(0).max(MAX_TOOL_CALLS).optional(),
        windowDays: z.number().int().min(1).max(MAX_WINDOW_DAYS).optional(),
    })
    .strict()
    .superRefine((t, ctx) => {
        if ((t.calls === undefined) !== (t.windowDays === undefined)) {
            ctx.addIssue({ code: 'custom', message: 'a call count and its window come together or not at all', path: ['calls'] });
        }
    });

/**
 * An endpoint as `/2` reports it: a `scheme://locator` (`https://api.openai.com/v1`,
 * `env://AZURE_OPENAI_ENDPOINT`) or a bare host, never a credential. A URL that
 * carries any userinfo is refused, not only one whose password has a known
 * shape: a reference to an endpoint has no business naming an account.
 */
const HOST = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?$/;
const endpointRef = z
    .string()
    .min(1)
    .max(MAX_EVIDENCE_CHARS)
    .refine((v) => REFERENCE.test(v) || HOST.test(v), 'an endpoint is a scheme://locator or a host')
    .refine((v) => !/^[a-z][a-z0-9+.-]*:\/\/[^/?#\\]*@/i.test(v), 'an endpoint reference must not carry userinfo')
    .refine((v) => !looksLikeSecret(v), 'an endpoint reference must not contain a secret-shaped value');

/**
 * `/2`: a model endpoint the agent calls. A
 * reference and a model id — never a prompt, an input or an output.
 */
const ModelEndpointSchema = z
    .object({
        endpoint: endpointRef,
        /** The model's id at that endpoint, when the scanner knows it. */
        model: id.nullable(),
    })
    .strict();

/**
 * `/4`: one place an agent's code calls a recognised payment client library.
 * Closed lists for the protocol and the library, and the
 * `code://` locator of the call — never an amount, an address, a key or a
 * token: what the call would pay, and with what, is out of the contract's
 * sight, and a value there would be refused as secret-shaped anyway.
 *
 * NOT MET ONLY, like every fact code yields: it shows the agent CAN pay, never
 * that a control over the payment works.
 */
const PaymentCapabilitySchema = z
    .object({
        protocol: z.enum(PAYMENT_PROTOCOLS),
        library: z.enum(PAYMENT_CLIENT_LIBRARIES),
        at: credentialRef.refine((v) => v.startsWith('code://'), 'a payment capability is located by a code:// locator'),
    })
    .strict();

const SkillSchema = z
    .object({
        name: id,
        license: id.nullable(),
        declared: z.boolean(),
    })
    .strict();

export const HarnessVerdictSchema = z
    .object({
        criterion: z.custom<HarnessCriterionId>(
            (v) => typeof v === 'string' && isHarnessCriterionId(v),
            'not a criterion the harness ladder defines',
        ),
        met: z.boolean(),
        evidence: z.string().min(1).max(MAX_EVIDENCE_CHARS).nullable(),
    })
    .strict();

/** The members every id's agent carries, over that id's kinds and tool. */
function agentMembersOver<const K extends Members, T extends z.ZodType>(kinds: K, tool: T) {
    return {
        discoveredId: id,
        discoveredVia: z.array(z.enum(kinds)).min(1).max(kinds.length),
        registeredAgentId: id.nullable(),
        owner: OwnerSchema.nullable(),
        credentials: z.array(CredentialSchema).max(MAX_CREDENTIALS_PER_AGENT),
        tools: z.array(tool).max(MAX_TOOLS_PER_AGENT),
        skills: z.array(SkillSchema).max(MAX_SKILLS_PER_AGENT),
        verdicts: z.array(HarnessVerdictSchema).max(ALL_HARNESS_CRITERIA.length * 2),
    };
}

/** `/2`'s agent: `/1`'s members over `/2`'s kinds and tool, and the optional `models[]`. */
const AgentSchemaV2 = z
    .object({
        ...agentMembersOver(SOURCE_KINDS_V2, ToolSchemaV2),
        models: z.array(ModelEndpointSchema).max(MAX_MODELS_PER_AGENT).optional(),
    })
    .strict();

/** `/3`'s agent: `/2`'s, over `/3`'s kinds. */
const AgentSchemaV3 = z
    .object({
        ...agentMembersOver(SOURCE_KINDS_V3, ToolSchemaV2),
        models: z.array(ModelEndpointSchema).max(MAX_MODELS_PER_AGENT).optional(),
    })
    .strict();

/**
 * `/4`'s agent: `/3`'s, and the optional `paymentCapabilities[]`. THREE STATES,
 * as `models[]` has: absent is NOT REPORTED (no source read this agent's code);
 * `[]` is a code read that saw no payment client called in the agent's own
 * file — what that reader saw, never evidence the agent cannot pay, so the
 * planner closes nothing on it; entries are what it saw. Each (library,
 * locator) once.
 */
function paymentAgentSchemaOver<K extends readonly [string, ...string[]]>(kinds: K) {
    return z
    .object({
        ...agentMembersOver(kinds, ToolSchemaV2),
        models: z.array(ModelEndpointSchema).max(MAX_MODELS_PER_AGENT).optional(),
        paymentCapabilities: z
            .array(PaymentCapabilitySchema)
            .max(MAX_PAYMENT_CAPABILITIES_PER_AGENT)
            .optional()
            .refine(
                (caps) => caps === undefined || new Set(caps.map((c) => `${c.library}\u0000${c.at}`)).size === caps.length,
                'each payment capability appears once',
            ),
    })
    .strict()
    .superRefine((a, ctx) => {
        // Only a code read can state the fact, so only an agent a code read
        // reported may carry the member at all, even empty.
        if (a.paymentCapabilities !== undefined && !a.discoveredVia.includes('code')) {
            ctx.addIssue({
                code: 'custom',
                message: 'payment capabilities are reported only for an agent discovered via code',
                path: ['paymentCapabilities'],
            });
        }
    });
}

const AgentSchemaV4 = paymentAgentSchemaOver(SOURCE_KINDS_V3);

/** `/6`'s agent: `/4`'s, over `/6`'s kinds. */
const AgentSchemaV6 = paymentAgentSchemaOver(SOURCE_KINDS_V6);

const FindingSchema = z
    .object({
        code: z.enum(FINDING_CODES),
        discoveredId: id.nullable(),
        severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
        /** A pointer, never prose: what to look at, not what it says. */
        evidence: z.string().min(1).max(MAX_EVIDENCE_CHARS).nullable(),
    })
    .strict();

const ScanSchema = z
    .object({
        id,
        asOf: z.string().datetime(),
        scanner: z
            .object({
                agentId: id,
                version: id,
                manifestHash: z.string().regex(SHA256_HEX),
            })
            .strict(),
    })
    .strict();

/** The members every id carries, over that id's kinds, reasons and agent. */
function bodyMembersOver<const C extends string, const K extends Members, const R extends Members, A extends z.ZodType>(
    contract: C,
    kinds: K,
    reasons: R,
    agent: A,
) {
    return {
        contract: z.literal(contract),
        scan: ScanSchema,
        population: z.object({ sources: z.array(sourceSchemaOver(kinds, reasons)).min(1).max(MAX_SOURCES) }).strict(),
        agents: z.array(agent).max(MAX_AGENTS),
        findings: z.array(FindingSchema).max(MAX_FINDINGS),
    };
}

/** The cross-member rules every id holds: one agent per `discoveredId`, one entry per source kind. */
function checkReportInvariants(
    r: {
        readonly agents: readonly { readonly discoveredId: string }[];
        readonly population: { readonly sources: readonly { readonly kind: string }[] };
    },
    ctx: z.RefinementCtx,
): void {
    const seen = new Set<string>();
    r.agents.forEach((a, i) => {
        if (seen.has(a.discoveredId)) {
            ctx.addIssue({
                code: 'custom',
                message: 'discoveredId must be unique within a report',
                path: ['agents', i, 'discoveredId'],
            });
        }
        seen.add(a.discoveredId);
    });
    const kinds = r.population.sources.map((s) => s.kind);
    if (new Set(kinds).size !== kinds.length) {
        ctx.addIssue({ code: 'custom', message: 'each source kind appears once', path: ['population', 'sources'] });
    }
}

/**
 * `/2`: a credential the scanner saw bound to NO discovered agent, by
 * reference, with the source kind that saw it. The ingest derives
 * ORPHAN_CREDENTIAL from these; the scanner does not raise it.
 */
function unboundCredentialSchemaOver<const K extends Members>(kinds: K) {
    return z
        .object({
            ref: credentialRef,
            sourceKind: z.enum(kinds),
        })
        .strict();
}

/**
 * The `/2` rules on `unboundCredentials[]`. Each one refuses a report that
 * contradicts itself, because a report that does is no ground for a finding:
 *
 *   • each (source, reference) pair once;
 *   • the source that saw it is one the report lists — a credential seen by a
 *     source the scanner did not report reading is a claim with no read behind it;
 *   • it is held by no agent in the same report — "bound to no agent" and
 *     "this agent's credential" cannot both be true.
 */
function checkUnboundCredentials(
    r: {
        readonly agents: readonly { readonly credentials: readonly { readonly ref: string }[] }[];
        readonly population: { readonly sources: readonly { readonly kind: string }[] };
        readonly unboundCredentials: readonly { readonly ref: string; readonly sourceKind: string }[];
    },
    ctx: z.RefinementCtx,
): void {
    const listed = new Set(r.population.sources.map((s) => s.kind));
    const held = new Set(r.agents.flatMap((a) => a.credentials.map((c) => c.ref)));
    const seen = new Set<string>();
    r.unboundCredentials.forEach((u, i) => {
        const key = `${u.sourceKind}\u0000${u.ref}`;
        if (seen.has(key)) {
            ctx.addIssue({ code: 'custom', message: 'each unbound credential appears once per source', path: ['unboundCredentials', i] });
        }
        seen.add(key);
        if (!listed.has(u.sourceKind)) {
            ctx.addIssue({
                code: 'custom',
                message: 'an unbound credential must name a source the report lists',
                path: ['unboundCredentials', i, 'sourceKind'],
            });
        }
        if (held.has(u.ref)) {
            ctx.addIssue({
                code: 'custom',
                message: 'a credential an agent in this report holds is not unbound',
                path: ['unboundCredentials', i, 'ref'],
            });
        }
    });
}

/** `inflect-agent-harness/2`, everything the signature covers: `/1`'s members over `/2`'s lists, and `unboundCredentials[]`. */
export const HarnessReportBodyV2Schema = z
    .object({
        ...bodyMembersOver(HARNESS_CONTRACT_V2, SOURCE_KINDS_V2, INCOMPLETE_REASONS_V2, AgentSchemaV2),
        unboundCredentials: z.array(unboundCredentialSchemaOver(SOURCE_KINDS_V2)).max(MAX_UNBOUND_CREDENTIALS),
    })
    .strict()
    .superRefine((r, ctx) => {
        checkReportInvariants(r, ctx);
        checkUnboundCredentials(r, ctx);
    });

/** `inflect-agent-harness/3`: `/2`'s members and rules over `/3`'s kinds. `/2`'s reasons are `/3`'s. */
export const HarnessReportBodyV3Schema = z
    .object({
        ...bodyMembersOver(HARNESS_CONTRACT_V3, SOURCE_KINDS_V3, INCOMPLETE_REASONS_V2, AgentSchemaV3),
        unboundCredentials: z.array(unboundCredentialSchemaOver(SOURCE_KINDS_V3)).max(MAX_UNBOUND_CREDENTIALS),
    })
    .strict()
    .superRefine((r, ctx) => {
        checkReportInvariants(r, ctx);
        checkUnboundCredentials(r, ctx);
    });

/** `inflect-agent-harness/4`: `/3`'s members and rules, and `/4`'s agent. */
export const HarnessReportBodyV4Schema = z
    .object({
        ...bodyMembersOver(HARNESS_CONTRACT_V4, SOURCE_KINDS_V3, INCOMPLETE_REASONS_V2, AgentSchemaV4),
        unboundCredentials: z.array(unboundCredentialSchemaOver(SOURCE_KINDS_V3)).max(MAX_UNBOUND_CREDENTIALS),
    })
    .strict()
    .superRefine((r, ctx) => {
        checkReportInvariants(r, ctx);
        checkUnboundCredentials(r, ctx);
    });

/**
 * `inflect-agent-harness/5`: `/4`'s body, member for member, under its own id.
 * The id is what says the report is signed with the hybrid suite.
 */
export const HarnessReportBodyV5Schema = z
    .object({
        ...bodyMembersOver(HARNESS_CONTRACT_V5, SOURCE_KINDS_V3, INCOMPLETE_REASONS_V2, AgentSchemaV4),
        unboundCredentials: z.array(unboundCredentialSchemaOver(SOURCE_KINDS_V3)).max(MAX_UNBOUND_CREDENTIALS),
    })
    .strict()
    .superRefine((r, ctx) => {
        checkReportInvariants(r, ctx);
        checkUnboundCredentials(r, ctx);
    });

/** `inflect-agent-harness/6`: `/4`'s members and rules over `/6`'s kinds. */
export const HarnessReportBodyV6Schema = z
    .object({
        ...bodyMembersOver(HARNESS_CONTRACT_V6, SOURCE_KINDS_V6, INCOMPLETE_REASONS_V2, AgentSchemaV6),
        unboundCredentials: z.array(unboundCredentialSchemaOver(SOURCE_KINDS_V6)).max(MAX_UNBOUND_CREDENTIALS),
    })
    .strict()
    .superRefine((r, ctx) => {
        checkReportInvariants(r, ctx);
        checkUnboundCredentials(r, ctx);
    });

/**
 * `inflect-agent-harness/7`: `/6`'s body, member for member, under its own id.
 * The id is what says the report is signed with the hybrid suite.
 */
export const HarnessReportBodyV7Schema = z
    .object({
        ...bodyMembersOver(HARNESS_CONTRACT_V7, SOURCE_KINDS_V6, INCOMPLETE_REASONS_V2, AgentSchemaV6),
        unboundCredentials: z.array(unboundCredentialSchemaOver(SOURCE_KINDS_V6)).max(MAX_UNBOUND_CREDENTIALS),
    })
    .strict()
    .superRefine((r, ctx) => {
        checkReportInvariants(r, ctx);
        checkUnboundCredentials(r, ctx);
    });

export const HarnessSignatureSchema = z
    .object({
        alg: z.literal('ed25519'),
        /** The scanner's raw 32-byte public key, hex or base64. */
        signerKey: z.string().min(1).max(MAX_ID_CHARS),
        /** Hex or base64 Ed25519 signature over `harnessSignedMessage(body)`. */
        sig: z.string().min(1).max(MAX_ID_CHARS),
    })
    .strict();

// ─── The hybrid suite: Ed25519 and ML-DSA-65 over the same message ───

/** ML-DSA-65 sizes (FIPS 204, table 2), in bytes. */
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
const ED25519_SIGNATURE_BYTES = 64;
/** A hybrid signature: the Ed25519 signature, then the ML-DSA-65 one. */
export const HYBRID_SIGNATURE_BYTES = ED25519_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES;

/** DER prefix of a SubjectPublicKeyInfo wrapping a raw ML-DSA-65 public key (OID 2.16.840.1.101.3.4.3.18). */
const ML_DSA_65_SPKI_PREFIX = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const LOWER_HEX = /^[0-9a-f]+$/;

/**
 * The hybrid signature. Strict like the Ed25519 one, and with no choice of
 * spelling where it adds nothing: the ML-DSA-65 key and the signature are
 * lowercase hex of exactly their length. `signerKey` is the Ed25519 half,
 * spelled as in an Ed25519 signature, so a key's fingerprint is the same under
 * either suite.
 */
export const HybridSignatureSchema = z
    .object({
        alg: z.literal('ed25519+ml-dsa-65'),
        /** The scanner's raw 32-byte Ed25519 public key, hex or base64. */
        signerKey: z.string().min(1).max(MAX_ID_CHARS),
        /** The scanner's raw ML-DSA-65 public key, lowercase hex. */
        signerKeyMlDsa: z.string().length(ML_DSA_65_PUBLIC_KEY_BYTES * 2).regex(LOWER_HEX),
        /** The Ed25519 signature then the ML-DSA-65 signature over `harnessSignedMessage(body)`, lowercase hex. */
        sig: z.string().length(HYBRID_SIGNATURE_BYTES * 2).regex(LOWER_HEX),
    })
    .strict();

/** Either signature a report can carry; `alg` says which. */
const EnvelopeSignatureSchema = z.discriminatedUnion('alg', [HarnessSignatureSchema, HybridSignatureSchema]);

/** A raw ML-DSA-65 public key (lowercase hex) as a KeyObject, or null. */
export function mlDsa65PublicKeyFromHex(material: string): KeyObject | null {
    const t = material.trim();
    if (t.length !== ML_DSA_65_PUBLIC_KEY_BYTES * 2 || !LOWER_HEX.test(t)) return null;
    try {
        const key = createPublicKey({
            key: Buffer.concat([ML_DSA_65_SPKI_PREFIX, Buffer.from(t, 'hex')]),
            format: 'der',
            type: 'spki',
        });
        return key.asymmetricKeyType === 'ml-dsa-65' ? key : null;
    } catch {
        return null;
    }
}

/** The raw public key of an Ed25519 or ML-DSA-65 key, lowercase hex: what a register is given. */
export function rawPublicKeyHexOf(key: KeyObject): string {
    const spki = key.export({ type: 'spki', format: 'der' });
    if (key.asymmetricKeyType === 'ml-dsa-65') {
        if (!spki.subarray(0, ML_DSA_65_SPKI_PREFIX.length).equals(ML_DSA_65_SPKI_PREFIX)) {
            throw new Error('Unexpected ML-DSA-65 public key encoding');
        }
        return spki.subarray(ML_DSA_65_SPKI_PREFIX.length).toString('hex');
    }
    if (key.asymmetricKeyType === 'ed25519') return spki.subarray(spki.length - 32).toString('hex');
    throw new Error(`Not an Ed25519 or ML-DSA-65 key: ${key.asymmetricKeyType ?? 'unknown'}`);
}

/**
 * The keys a report is signed with. With `mlDsa65`, the report is signed with
 * the hybrid suite and must name an id whose suite is the hybrid.
 */
export interface ReportSigningKeys {
    readonly ed25519: KeyObject;
    readonly mlDsa65?: KeyObject;
}

/** The suite a set of signing keys signs with. */
export function suiteOfSigningKeys(keys: ReportSigningKeys): SignatureSuite {
    return keys.mlDsa65 ? 'ed25519+ml-dsa-65' : 'ed25519';
}

/**
 * Sign a body (the report without its `signature` member) with the keys given:
 * Ed25519 alone, or the hybrid when an ML-DSA-65 key is present. Every signer in
 * this repository goes through here, so the two suites are built in one place.
 */
export function signReportEnvelope(body: unknown, keys: ReportSigningKeys): HarnessSignature | HybridSignature {
    if (keys.ed25519.type !== 'private' || keys.ed25519.asymmetricKeyType !== 'ed25519') {
        throw new Error('The report signing key must be a private Ed25519 key');
    }
    const message = harnessSignedMessage(body);
    const edPublic = createPublicKey(keys.ed25519);
    const edSig = cryptoSign(null, message, keys.ed25519);
    if (!keys.mlDsa65) {
        return { alg: 'ed25519', signerKey: rawPublicKeyHexOf(edPublic), sig: edSig.toString('hex') };
    }
    if (keys.mlDsa65.type !== 'private' || keys.mlDsa65.asymmetricKeyType !== 'ml-dsa-65') {
        throw new Error('The second report signing key must be a private ML-DSA-65 key');
    }
    const mlSig = cryptoSign(null, message, keys.mlDsa65);
    if (edSig.length !== ED25519_SIGNATURE_BYTES || mlSig.length !== ML_DSA_65_SIGNATURE_BYTES) {
        throw new Error('A signature had an unexpected length');
    }
    return {
        alg: 'ed25519+ml-dsa-65',
        signerKey: rawPublicKeyHexOf(edPublic),
        signerKeyMlDsa: rawPublicKeyHexOf(createPublicKey(keys.mlDsa65)),
        sig: Buffer.concat([edSig, mlSig]).toString('hex'),
    };
}

/**
 * A key a reader trusts. A string is an Ed25519 key alone, as every reader
 * passed before the hybrid suite. A record with `mlDsa65` is a HYBRID key: it
 * accepts only reports signed with both halves, and a report signed with its
 * Ed25519 half alone is refused (`DOWNGRADED_SIGNATURE`), never accepted on the
 * weaker half.
 */
export type TrustedSignerKey =
    | string
    | { readonly ed25519: string; readonly mlDsa65?: string | null };

function trustedHalves(k: TrustedSignerKey): { ed25519: string; mlDsa65: string | null } {
    return typeof k === 'string' ? { ed25519: k, mlDsa65: null } : { ed25519: k.ed25519, mlDsa65: k.mlDsa65 ?? null };
}

/** Why a signing key file was not read. Fixed sentences: nothing of the file is ever quoted. */
export class SigningKeyFileError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'SigningKeyFileError';
    }
}

/**
 * The PEM blocks of a file, read a line at a time: linear in the file's length
 * whatever it holds (a backtracking pattern over a file the operator supplies
 * is a denial of service). A BEGIN line inside a block, an END line that does
 * not close the open block, or a block left open makes the file unreadable.
 */
function pemBlocks(pem: string): { label: string; text: string }[] | null {
    const blocks: { label: string; text: string }[] = [];
    let open: { label: string; lines: string[] } | null = null;
    for (const raw of pem.split('\n')) {
        const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
        const begin = /^-----BEGIN ([A-Z0-9 ]{1,64})-----$/.exec(line);
        const end = /^-----END ([A-Z0-9 ]{1,64})-----$/.exec(line);
        if (begin) {
            if (open) return null;
            open = { label: begin[1], lines: [line] };
        } else if (end) {
            if (!open || end[1] !== open.label) return null;
            open.lines.push(line);
            blocks.push({ label: open.label, text: `${open.lines.join('\n')}\n` });
            open = null;
        } else if (open) {
            open.lines.push(line);
        }
    }
    return open ? null : blocks;
}

/**
 * The keys in a signing key file: exactly one Ed25519 private key, and at most
 * one ML-DSA-65 private key, each a PKCS#8 PEM block. A file with the second
 * block signs with the hybrid suite. Anything else in a block (another
 * algorithm, a public key, a second key of either kind) is refused, so a file
 * is never read as fewer keys than it holds.
 */
export function parseReportSigningKeys(pem: string): ReportSigningKeys {
    const blocks = pemBlocks(pem);
    if (blocks === null || blocks.length === 0) throw new SigningKeyFileError('the signing key is not a private key in PEM');
    let ed25519: KeyObject | undefined;
    let mlDsa65: KeyObject | undefined;
    for (const { label, text: block } of blocks) {
        if (label !== 'PRIVATE KEY') throw new SigningKeyFileError('the signing key file holds a block that is not a PKCS#8 private key');
        let key: KeyObject;
        try {
            key = createPrivateKey(block);
        } catch {
            throw new SigningKeyFileError('the signing key file holds a block that is not a private key');
        }
        if (key.asymmetricKeyType === 'ed25519') {
            if (ed25519) throw new SigningKeyFileError('the signing key file holds two Ed25519 keys');
            ed25519 = key;
        } else if (key.asymmetricKeyType === 'ml-dsa-65') {
            if (mlDsa65) throw new SigningKeyFileError('the signing key file holds two ML-DSA-65 keys');
            mlDsa65 = key;
        } else {
            throw new SigningKeyFileError('the signing key must be Ed25519, with an optional ML-DSA-65 key beside it');
        }
    }
    if (!ed25519) throw new SigningKeyFileError('the signing key file holds no Ed25519 key');
    return mlDsa65 ? { ed25519, mlDsa65 } : { ed25519 };
}

/**
 * A trusted key as a command line spells it: the Ed25519 half alone (hex or
 * base64), or `<Ed25519>:<ML-DSA-65 hex>` for a key held with both halves.
 * Null when either half is not a public key of its algorithm.
 */
export function parseTrustedSignerKey(text: string): TrustedSignerKey | null {
    const parts = text.trim().split(':');
    if (parts.length > 2) return null;
    const [ed25519, mlDsa65] = parts;
    if (harnessKeyFingerprint(ed25519) === null) return null;
    if (mlDsa65 === undefined) return ed25519;
    return mlDsa65PublicKeyFromHex(mlDsa65) ? { ed25519, mlDsa65 } : null;
}

/**
 * The key a report's own signature names, as a reader trusting it would hold
 * it: what a local reader of its own reports (`scanent diff` with no key)
 * trusts. Null when the signature carries no key. Trusting what a report says
 * of itself proves only that it was not altered after it was signed.
 */
export function carriedSignerKey(signature: unknown): TrustedSignerKey | null {
    if (signature === null || typeof signature !== 'object') return null;
    const { signerKey, signerKeyMlDsa } = signature as { signerKey?: unknown; signerKeyMlDsa?: unknown };
    if (typeof signerKey !== 'string') return null;
    return typeof signerKeyMlDsa === 'string' ? { ed25519: signerKey, mlDsa65: signerKeyMlDsa } : signerKey;
}

/**
 * The refusal issue for a body whose id names one suite and whose signature is
 * another, or null when they agree. Each verifier asks it once the envelope
 * has passed and the id is known, so an old id signed with the hybrid and a
 * hybrid id signed with Ed25519 alone are each a `SCHEMA` refusal naming the id.
 */
export function contractSuiteIssue(contract: string, expected: SignatureSuite, signedWith: SignatureSuite): string | null {
    return expected === signedWith ? null : `contract: ${contract} is signed with ${expected}, not ${signedWith}`;
}

export type HybridSignature = z.infer<typeof HybridSignatureSchema>;

export type HarnessReportBodyV2 = z.infer<typeof HarnessReportBodyV2Schema>;
export type HarnessReportBodyV3 = z.infer<typeof HarnessReportBodyV3Schema>;
export type HarnessReportBodyV4 = z.infer<typeof HarnessReportBodyV4Schema>;
export type HarnessReportBodyV5 = z.infer<typeof HarnessReportBodyV5Schema>;
export type HarnessReportBodyV6 = z.infer<typeof HarnessReportBodyV6Schema>;
export type HarnessReportBodyV7 = z.infer<typeof HarnessReportBodyV7Schema>;
/** A verified report, of any id the verifier accepts. */
export type HarnessReportBody =
    | HarnessReportBodyV2
    | HarnessReportBodyV3
    | HarnessReportBodyV4
    | HarnessReportBodyV5
    | HarnessReportBodyV6
    | HarnessReportBodyV7;
export type HarnessReportAgentV2 = HarnessReportBodyV2['agents'][number];
export type HarnessReportAgentV3 = HarnessReportBodyV3['agents'][number];
export type HarnessReportAgentV4 = HarnessReportBodyV4['agents'][number];
export type HarnessReportAgentV5 = HarnessReportBodyV5['agents'][number];
export type HarnessReportAgentV6 = HarnessReportBodyV6['agents'][number];
export type HarnessReportAgentV7 = HarnessReportBodyV7['agents'][number];
export type HarnessReportAgent =
    | HarnessReportAgentV2
    | HarnessReportAgentV3
    | HarnessReportAgentV4
    | HarnessReportAgentV5
    | HarnessReportAgentV6
    | HarnessReportAgentV7;
/** One `/4` payment capability, as reported. */
export type HarnessPaymentCapability = NonNullable<HarnessReportAgentV4['paymentCapabilities']>[number];
export type HarnessUnboundCredential = HarnessReportBody['unboundCredentials'][number];
export type HarnessModelEndpoint = NonNullable<HarnessReportAgentV3['models']>[number];
export type HarnessSignature = z.infer<typeof HarnessSignatureSchema>;

/** The strict schema for each accepted id. A Map, so no prototype key can name one. */
const BODY_SCHEMA_BY_ID: ReadonlyMap<HarnessContractId, z.ZodType<HarnessReportBody>> = new Map<
    HarnessContractId,
    z.ZodType<HarnessReportBody>
>([
    [HARNESS_CONTRACT_V2, HarnessReportBodyV2Schema],
    [HARNESS_CONTRACT_V3, HarnessReportBodyV3Schema],
    [HARNESS_CONTRACT_V4, HarnessReportBodyV4Schema],
    [HARNESS_CONTRACT_V5, HarnessReportBodyV5Schema],
    [HARNESS_CONTRACT_V6, HarnessReportBodyV6Schema],
    [HARNESS_CONTRACT_V7, HarnessReportBodyV7Schema],
]);

/** The schema for the id a body names, or null when it names none this verifier accepts. */
function bodySchemaFor(body: Record<string, unknown>): z.ZodType<HarnessReportBody> | null {
    const contract = body.contract;
    if (typeof contract !== 'string') return null;
    return BODY_SCHEMA_BY_ID.get(contract as HarnessContractId) ?? null;
}

/** The bytes a scanner signs: SHA-256 over the canonical JSON of the body. */
export function harnessSignedMessage(body: unknown): Buffer {
    return createHash('sha256').update(canonicalJson(body), 'utf8').digest();
}


// ─── Reading back what the ingest stored ───
//
// `sourcesJson` and `verdictsJson` are written by the ingest from a body that
// passed the strict schema, so on the happy path re-parsing them is a no-op. It
// is done anyway because a JSON column is not a type: a row edited by hand, or
// written by an older build, must read as UNREADABLE — and every reader treats
// unreadable as the unfavourable answer (an incomplete scan, an unmet
// criterion) rather than trusting a shape it did not check.

/**
 * A scan's stored sources, re-validated against the contract (strict, each kind
 * once, at least one). The row does not record which id the report spoke, and
 * rows from `/1` reports remain after its retirement, so it is read against
 * `/2`'s kinds and reasons, which contain `/1`'s: either id's scan reads back
 * as written. `null` is "could not
 * be read" — never an empty list, because zero sources would read as a scan
 * that looked nowhere and found it clean.
 */
export function parseStoredHarnessSources(json: unknown): StoredSource[] | null {
    const parsed = z.array(HarnessSourceSchema).min(1).max(MAX_SOURCES).safeParse(json);
    if (!parsed.success) return null;
    const kinds = parsed.data.map((s) => s.kind);
    if (new Set(kinds).size !== kinds.length) return null;
    return parsed.data.map((s) => ({ kind: s.kind, status: s.status, rows: s.rows, reason: s.reason ?? null }));
}

/** One scan item's stored verdicts, re-validated. `null` is "could not be read". */
export function parseStoredHarnessVerdicts(json: unknown): CriterionVerdict[] | null {
    const parsed = z.array(HarnessVerdictSchema).max(ALL_HARNESS_CRITERIA.length * 2).safeParse(json);
    return parsed.success ? parsed.data : null;
}

/**
 * One tool as a scan item stores it: identifiers, a hash, two flags and, from a
 * `/2` report, a call count with its window — never a description.
 */
export type StoredHarnessTool = z.infer<typeof ToolSchemaV2>;

/**
 * One scan item's stored tools, re-validated against `/2`'s tool, which every
 * `/1` tool also is. `null` is "could not be read", never "no tools".
 */
export function parseStoredHarnessTools(json: unknown): StoredHarnessTool[] | null {
    const parsed = z.array(ToolSchemaV2).max(MAX_TOOLS_PER_AGENT).safeParse(json);
    return parsed.success ? parsed.data : null;
}

/**
 * One scan item's stored model endpoints, re-validated against `/2`'s
 * strict model schema: the endpoint's reference shape, no userinfo, no
 * secret's shape, no member the contract does not define, and at most
 * `MAX_MODELS_PER_AGENT`.
 *
 * `null` — the column's NULL — is NOT_REPORTED: the ingest writes NULL for an
 * agent reported without `models`, and wrote it for every agent of a `/1`
 * scan while that id was accepted. A value that does not
 * re-validate is UNREADABLE, never NOT_REPORTED and never an empty list: an
 * edited row must not read as "this agent calls no model".
 */
export function parseStoredHarnessModels(json: unknown): HarnessAgentModels {
    if (json === null || json === undefined) return { state: 'NOT_REPORTED' };
    const parsed = z.array(ModelEndpointSchema).max(MAX_MODELS_PER_AGENT).safeParse(json);
    if (!parsed.success) return { state: 'UNREADABLE' };
    return { state: 'REPORTED', endpoints: parsed.data.map((m) => ({ endpoint: m.endpoint, model: m.model })) };
}

/** Why a report was refused, in the order the checks run. Stable codes: the ingest records them. */
export const HARNESS_REFUSALS = [
    'TOO_LARGE',
    'NOT_JSON',
    'NOT_AN_OBJECT',
    'UNSIGNED',
    'MALFORMED_SIGNATURE',
    'UNTRUSTED_SIGNER',
    'DOWNGRADED_SIGNATURE',
    'BAD_SIGNATURE',
    'SCHEMA',
] as const;
export type HarnessRefusal = (typeof HARNESS_REFUSALS)[number];

export type HarnessParseResult =
    | { ok: true; body: HarnessReportBody; signerKey: string; suite: SignatureSuite; complete: boolean }
    | { ok: false; reason: HarnessRefusal; issues?: string[] };

function decodeSignature(sig: string): Buffer | null {
    const t = sig.trim();
    if (/^[0-9a-fA-F]{128}$/.test(t)) return Buffer.from(t, 'hex');
    if (/^[A-Za-z0-9+/]{86}={0,2}$/.test(t)) {
        const b = Buffer.from(t, 'base64');
        return b.length === 64 ? b : null;
    }
    return null;
}

function sameKeyMaterial(a: string, b: string): boolean {
    const ka = ed25519PublicKeyFromMaterial(a);
    const kb = ed25519PublicKeyFromMaterial(b);
    if (!ka || !kb) return false;
    return ka.export({ type: 'spki', format: 'der' }).equals(kb.export({ type: 'spki', format: 'der' }));
}

/**
 * A key's identity independent of its spelling: SHA-256 over its SPKI DER, the
 * same form `sameKeyMaterial` compares. Hex and base64 spellings of one key
 * share a fingerprint, so a tenant cannot register one key twice. Null when the
 * material is not an Ed25519 public key.
 */
export function harnessKeyFingerprint(material: string): string | null {
    const key = ed25519PublicKeyFromMaterial(material);
    if (!key) return null;
    return createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex');
}

/**
 * One schema issue as refusal text that carries nothing of the body.
 *
 * The refusal reaches the caller and, through the API wrapper, the error log
 * and the trace span, so it must not repeat what the report contained. Zod's
 * message for an unknown key NAMES the key, and a key is body content the
 * signer chose: a secret-shaped name would be logged verbatim. Unknown keys are
 * therefore counted, never named; any other message that still matches a
 * secret shape falls back to the issue code.
 */
function describeSchemaIssue(issue: z.core.$ZodIssue): string {
    const path = issue.path.join('.') || '(root)';
    if (issue.code === 'unrecognized_keys') {
        const n = issue.keys.length;
        return `${path}: ${n} unrecognized key${n === 1 ? '' : 's'}`;
    }
    return looksLikeSecret(issue.message) ? `${path}: ${issue.code}` : `${path}: ${issue.message}`;
}

/** What the envelope checks leave: a body a trusted key signed, not yet held to any schema. */
export type SignedEnvelopeResult =
    | {
          readonly ok: true;
          readonly body: Record<string, unknown>;
          /** The Ed25519 half: a key's identity under either suite (`harnessKeyFingerprint`). */
          readonly signerKey: string;
          /** The suite the report was signed with. */
          readonly suite: SignatureSuite;
      }
    | { readonly ok: false; readonly reason: Exclude<HarnessRefusal, 'SCHEMA'> };

/**
 * The checks every report of this repository passes before any schema is
 * read, whatever its contract: size, JSON, an object, a signature of the
 * three members, a TRUSTED signer, and a signature that verifies over the
 * canonical JSON of the body. Shared by every verifier, so a report of another
 * scanner is held to exactly the same order (`verifyAndParseIntegrationsReport`).
 */
export function verifySignedEnvelope(raw: string, trustedSignerKeys: readonly TrustedSignerKey[]): SignedEnvelopeResult {
    if (Buffer.byteLength(raw, 'utf8') > MAX_REPORT_BYTES) return { ok: false, reason: 'TOO_LARGE' };

    let parsed: unknown;
    try {
        parsed = JSON.parse(raw);
    } catch {
        return { ok: false, reason: 'NOT_JSON' };
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { ok: false, reason: 'NOT_AN_OBJECT' };
    }

    const { signature, ...body } = parsed as Record<string, unknown>;
    if (signature === undefined) return { ok: false, reason: 'UNSIGNED' };
    const sigParse = EnvelopeSignatureSchema.safeParse(signature);
    if (!sigParse.success) return { ok: false, reason: 'MALFORMED_SIGNATURE' };
    const envelope = sigParse.data;
    const { signerKey } = envelope;

    // Trust is decided by the Ed25519 half, which is a key's identity; the
    // registered form of that key then decides which suite it accepts.
    const trusted = trustedSignerKeys.map(trustedHalves).find((k) => sameKeyMaterial(k.ed25519, signerKey));
    if (!trusted) return { ok: false, reason: 'UNTRUSTED_SIGNER' };
    if (trusted.mlDsa65 !== null && envelope.alg !== 'ed25519+ml-dsa-65') {
        return { ok: false, reason: 'DOWNGRADED_SIGNATURE' };
    }
    if (envelope.alg === 'ed25519+ml-dsa-65' && (trusted.mlDsa65 === null || trusted.mlDsa65.trim().toLowerCase() !== envelope.signerKeyMlDsa)) {
        // A second half the reader does not hold vouches for nothing.
        return { ok: false, reason: 'UNTRUSTED_SIGNER' };
    }

    const key = ed25519PublicKeyFromMaterial(signerKey);
    const message = harnessSignedMessage(body);
    if (envelope.alg === 'ed25519') {
        const sigBytes = decodeSignature(envelope.sig);
        if (!key || !sigBytes) return { ok: false, reason: 'MALFORMED_SIGNATURE' };
        return verifiesUnder(message, key, sigBytes)
            ? { ok: true, body, signerKey, suite: 'ed25519' }
            : { ok: false, reason: 'BAD_SIGNATURE' };
    }

    const mlKey = mlDsa65PublicKeyFromHex(envelope.signerKeyMlDsa);
    if (!key || !mlKey) return { ok: false, reason: 'MALFORMED_SIGNATURE' };
    const sigBytes = Buffer.from(envelope.sig, 'hex');
    const valid =
        verifiesUnder(message, key, sigBytes.subarray(0, ED25519_SIGNATURE_BYTES)) &&
        verifiesUnder(message, mlKey, sigBytes.subarray(ED25519_SIGNATURE_BYTES));
    return valid ? { ok: true, body, signerKey, suite: 'ed25519+ml-dsa-65' } : { ok: false, reason: 'BAD_SIGNATURE' };
}

function verifiesUnder(message: Buffer, key: KeyObject, sig: Buffer): boolean {
    try {
        return cryptoVerify(null, message, key, sig);
    } catch {
        return false;
    }
}

/**
 * One schema issue as refusal text that carries nothing of the body: the
 * harness verifier's own rule, for a verifier of another contract.
 */
export function describeReportSchemaIssue(issue: z.core.$ZodIssue): string {
    return describeSchemaIssue(issue);
}

/**
 * Check a raw report against the contract, in the only safe order: size, JSON,
 * signature by a TRUSTED key, then the strict schema OF THE ID THE REPORT
 * NAMES. `trustedSignerKeys` are the public keys of scanners registered for
 * this tenant; a report signed by any other key is refused even if its
 * signature is mathematically valid. A report naming the retired `/1` passes
 * the first three steps like any other, and is refused at the fourth.
 */
export function verifyAndParseHarnessReport(
    raw: string,
    trustedSignerKeys: readonly TrustedSignerKey[],
): HarnessParseResult {
    const envelope = verifySignedEnvelope(raw, trustedSignerKeys);
    if (!envelope.ok) return { ok: false, reason: envelope.reason };
    const { body, signerKey, suite } = envelope;

    // Which schema applies is itself body content, so it is read only now. An
    // id this verifier does not accept is a SCHEMA refusal that names the
    // member, never the value the signer put there. The retired `/1` is named,
    // because the name is this module's constant rather than the signer's text,
    // and it tells the operator what to do: upgrade the scanner.
    const bodySchema = bodySchemaFor(body);
    if (bodySchema === null) {
        const issue = body.contract === HARNESS_CONTRACT_V1
            ? `contract: ${HARNESS_CONTRACT_V1} is retired; the scanner must speak ${HARNESS_CONTRACT_V4}`
            : 'contract: not a contract id this verifier accepts';
        return { ok: false, reason: 'SCHEMA', issues: [issue] };
    }
    const suiteIssue = contractSuiteIssue(
        body.contract as string,
        HARNESS_CONTRACT_SUITE[body.contract as HarnessContractId],
        suite,
    );
    if (suiteIssue) return { ok: false, reason: 'SCHEMA', issues: [suiteIssue] };
    const schema = bodySchema.safeParse(body);
    if (!schema.success) {
        return { ok: false, reason: 'SCHEMA', issues: schema.error.issues.map(describeSchemaIssue) };
    }
    return { ok: true, body: schema.data, signerKey, suite, complete: isScanComplete(schema.data) };
}
