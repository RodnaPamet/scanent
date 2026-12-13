/**
 * THE AGENT 365 SOURCE — `agent365`.
 *
 * The agents one Microsoft 365 tenant's Agent 365 catalogue lists, read from
 * Microsoft Graph's Copilot package catalogue. Listed without an element-type
 * filter, the catalogue returns only the titles that contain an agent, which
 * is what this source wants. Microsoft's own catalogue calls each one an
 * agent, which is why being found here is a sign of a model
 * (`LISTED_AS_AN_AGENT`): the catalogue is Microsoft's record, not a guess.
 *
 * WHAT IS REPORTED FOR EACH PACKAGE:
 *
 *   • `discoveredId` `entra:sp:<agentIdentityId>` when the package runs as an
 *     Entra agent identity: the id the `entra-agent-id` source reports that
 *     identity under, so the package and its identity are ONE agent, found
 *     through both. A package with no agent identity is
 *     `m365:package:<packageId>`;
 *   • no credential, no owner and no verdict: a catalogue entry names an agent
 *     and the identity it runs as, and nothing a criterion can be met by.
 *     Unanswered counts as no. The catalogue's `owners` member is never read;
 *   • its `displayName` as the LOCAL-ONLY `observedName`, and an
 *     `observedSummary` built from its type, publisher, whether it is blocked
 *     and whom it is deployed to. Neither reaches the signed report or the
 *     log.
 *
 * A blocked package is still reported: it exists, an administrator can
 * unblock it, and its summary says it is blocked.
 *
 * NO LICENCE, NO READ. Graph answers a tenant without a Microsoft Agent 365
 * licence, or an app without `CopilotPackages.Read.All`, with a refusal. The
 * source is then INCOMPLETE (`AUTH_FAILED`), and its detail says which two
 * things to check. The `entra-agent-id` source has its own completeness, so a
 * tenant without the licence still gets a complete read of its agent
 * identities.
 *
 * READ-ONLY. One Graph listing by GET, `/v1.0/copilot/admin/catalog/packages`,
 * paged by `@odata.nextLink`, after the client-credentials exchange for a
 * Graph token. The identity it reads with needs `CopilotPackages.Read.All` and
 * nothing more.
 */
import { MAX_AGENTS } from '@rodnapamet/scanent-contract/harness-contract';

import {
    isJsonObject,
    isPlainId,
    ProbeLog,
    readPages,
    sourceResult,
    SourceReadError,
    type HarnessSource,
    type Observation,
    type ProbeStep,
    type SourceContext,
    type SourceRead,
    withObservedName,
    withObservedSummary,
} from '../source';
import { AZURE_LOGIN_ORIGIN } from './azure-key-vault';
import { GRAPH_ORIGIN, GRAPH_SCOPE, graphGuid, graphWriteObservation, parseGraphPage } from './entra';

/** The one listing this source reads. `scanner-surface.ts` declares it for the manifest hash. */
export const AGENT365_READ_PATH = '/v1.0/copilot/admin/catalog/packages';

/** The one application permission the source needs. */
export const AGENT365_REQUIRED_ROLE = 'CopilotPackages.Read.All';

/** What a refusal of the catalogue read most likely means, for the operator. Names no value. */
export const AGENT365_REFUSED =
    'Graph refused the Agent 365 catalogue read: the tenant may have no Microsoft Agent 365 licence, or the app may not hold CopilotPackages.Read.All with admin consent';

export interface Agent365SourceOptions {
    /** The directory's id, a GUID. */
    readonly directoryId: string;
    readonly clientId: string;
    /** Resolved from the environment by the caller. */
    readonly clientSecret: string;
}

interface GraphPackage {
    id?: unknown;
    displayName?: unknown;
    type?: unknown;
    publisher?: unknown;
    isBlocked?: unknown;
    availableTo?: unknown;
    deployedTo?: unknown;
    agentIdentityId?: unknown;
}

const PACKAGE_TYPE_WORDS: Readonly<Record<string, string>> = Object.freeze({
    microsoft: "Microsoft's own agent",
    external: "another publisher's agent",
    shared: 'an agent shared by a person in this tenant',
    custom: 'an agent built for this tenant',
});

const WHOM_WORDS: Readonly<Record<string, string>> = Object.freeze({
    all: 'everybody',
    some: 'some people',
    none: 'nobody',
});

/** One line for `inventory-starter.csv`, from what the catalogue entry carried. PURE. */
export function agent365PackageSummary(pkg: {
    readonly type: unknown;
    readonly publisher: unknown;
    readonly isBlocked: unknown;
    readonly deployedTo: unknown;
    readonly identity: boolean;
}): string {
    const what = typeof pkg.type === 'string' && Object.hasOwn(PACKAGE_TYPE_WORDS, pkg.type) ? PACKAGE_TYPE_WORDS[pkg.type] : 'an agent';
    const by = typeof pkg.publisher === 'string' && pkg.publisher.trim() !== '' ? `, published by ${pkg.publisher.trim()}` : '';
    const deployed =
        typeof pkg.deployedTo === 'string' && Object.hasOwn(WHOM_WORDS, pkg.deployedTo) ? ` Deployed to ${WHOM_WORDS[pkg.deployedTo]}.` : '';
    const blocked = pkg.isBlocked === true ? ' Blocked by an administrator.' : '';
    const runsAs = pkg.identity ? ' It runs as an Entra agent identity.' : ' It names no Entra agent identity.';
    return `Agent 365 catalogue: ${what}${by}.${deployed}${blocked}${runsAs}`;
}

export function agent365Source(opts: Agent365SourceOptions): HarnessSource {
    const directoryId = opts.directoryId.toLowerCase();
    const token = (ctx: SourceContext) =>
        ctx.tokens.clientCredentials({
            tokenUrl: `${AZURE_LOGIN_ORIGIN}/${directoryId}/oauth2/v2.0/token`,
            origin: AZURE_LOGIN_ORIGIN,
            clientId: opts.clientId,
            clientSecret: opts.clientSecret,
            scope: GRAPH_SCOPE,
        });

    return {
        kind: 'agent365',
        product: 'agent365',
        async read(ctx: SourceContext): Promise<SourceRead> {
            const observations: Observation[] = [];
            const seen = new Set<string>();
            let rows = 0;
            try {
                const headers = { Authorization: `Bearer ${await token(ctx)}` };
                const pages = readPages(ctx.http, `${GRAPH_ORIGIN}${AGENT365_READ_PATH}`, { origin: GRAPH_ORIGIN, headers, parse: parseGraphPage });
                for await (const page of pages) {
                    for (const item of page as GraphPackage[]) {
                        rows += 1;
                        const packageId = item?.id;
                        if (!isPlainId(packageId)) throw new SourceReadError('PAGINATION_TORN', 'a catalogue package had no usable id');
                        const identity = graphGuid(item.agentIdentityId);
                        const discoveredId = identity !== null ? `entra:sp:${identity}` : `m365:package:${packageId}`;
                        // Two packages that run as one identity are one agent.
                        if (seen.has(discoveredId)) continue;
                        seen.add(discoveredId);
                        if (observations.length >= MAX_AGENTS) {
                            throw new SourceReadError('BYTE_CAP', 'more catalogue agents than one report may carry');
                        }
                        observations.push({
                            discoveredId,
                            ...withObservedName(item.displayName),
                            ...withObservedSummary(
                                agent365PackageSummary({
                                    type: item.type,
                                    publisher: item.publisher,
                                    isBlocked: item.isBlocked,
                                    deployedTo: item.deployedTo,
                                    identity: identity !== null,
                                }),
                            ),
                            owner: null,
                            credentials: [],
                            verdicts: [],
                        });
                    }
                }
                return sourceResult('agent365', rows, observations, null);
            } catch (err) {
                return sourceResult('agent365', rows, observations, refusedWithHint(err));
            }
        },
        async preflight(ctx: SourceContext): Promise<readonly ProbeStep[]> {
            const log = new ProbeLog();
            await ProbeLog.run(async () => {
                const issued = await log.exchange('token', new URL(AZURE_LOGIN_ORIGIN).hostname, () => token(ctx));
                const headers = { Authorization: `Bearer ${issued}` };
                await log.listing(
                    'Agent 365 catalogue',
                    new URL(GRAPH_ORIGIN).hostname,
                    async () => {
                        try {
                            return await ctx.http.getJson(`${GRAPH_ORIGIN}${AGENT365_READ_PATH}`, { origin: GRAPH_ORIGIN, headers });
                        } catch (err) {
                            throw refusedWithHint(err);
                        }
                    },
                    (body) => isJsonObject(body) && Array.isArray(body.value),
                );
                log.write(graphWriteObservation(issued, [AGENT365_REQUIRED_ROLE]));
            });
            return log.steps;
        },
    };
}

/** A refused catalogue read, said in the words an operator acts on. Any other error is returned unchanged. */
function refusedWithHint(err: unknown): unknown {
    if (err instanceof SourceReadError && err.reason === 'AUTH_FAILED' && err.status !== 401) {
        return new SourceReadError('AUTH_FAILED', AGENT365_REFUSED, err.status);
    }
    return err;
}
