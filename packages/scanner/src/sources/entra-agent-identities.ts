/**
 * THE ENTRA AGENT IDENTITIES SOURCE — `entra-agent-id`.
 *
 * The agent identities of one Entra directory, read from Microsoft Graph: the
 * service principals Entra creates for agents (type `ServiceIdentity`), each
 * made from an agent identity blueprint. A directory that holds one says, in
 * its own record, that an agent runs as it. That is why being found here is a
 * sign of a model (`LISTED_AS_AN_AGENT`).
 *
 * WHAT IS REPORTED FOR EACH ENABLED IDENTITY:
 *
 *   • `discoveredId` `entra:sp:<objectId>`, the form the `entra-sp` source and
 *     the register use for a service principal, so an identity a register row
 *     is linked to, or an Agent 365 package runs as, is one agent. The
 *     `entra-sp` source keeps only managed identities and applications, never
 *     a `ServiceIdentity`, so the two never report the same principal;
 *   • no credential: an agent identity holds none of its own and signs in
 *     through its blueprint, whose credentials are the blueprint's;
 *   • no owner and no verdict: the read carries neither a person nor anything
 *     a criterion can be met by. Unanswered counts as no;
 *   • its `displayName` as the LOCAL-ONLY `observedName`, and a one-line
 *     `observedSummary`. Neither reaches the signed report or the log.
 *
 * A disabled identity cannot sign in, and is counted in `rows` and reported as
 * nothing, as `entra-sp` does with a disabled principal.
 *
 * NO LINK FROM A NAME. Inflect names the identities it creates
 * `Inflect: <name> (<id>)`. That is text an administrator can write, and
 * linking to the register is the register's own record (`inflect-register`), so
 * such an identity is reported like any other.
 *
 * READ-ONLY. One Graph listing by GET, `/beta/servicePrincipals/microsoft.graph.agentIdentity`
 * (the cast to agent identities exists only on beta, so Microsoft may change
 * it), after the client-credentials exchange for a Graph token. The identity
 * it reads with needs `AgentIdentity.Read.All` and nothing more.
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
export const ENTRA_AGENT_IDENTITY_READ_PATH = '/beta/servicePrincipals/microsoft.graph.agentIdentity';

/** The one application permission the source needs. */
export const ENTRA_AGENT_IDENTITY_REQUIRED_ROLE = 'AgentIdentity.Read.All';

/** Graph's largest page for this listing. */
const PAGE_SIZE = '100';

export interface EntraAgentIdentitySourceOptions {
    /** The directory's id, a GUID. */
    readonly directoryId: string;
    readonly clientId: string;
    /** Resolved from the environment by the caller. */
    readonly clientSecret: string;
}

interface GraphAgentIdentity {
    id?: unknown;
    displayName?: unknown;
    agentIdentityBlueprintId?: unknown;
    createdByAppId?: unknown;
    accountEnabled?: unknown;
}

/** One line for `inventory-starter.csv`, from what the read carried. PURE. */
export function agentIdentitySummary(hasBlueprint: boolean): string {
    const made = hasBlueprint ? 'made from an agent identity blueprint' : 'whose blueprint the directory did not name';
    return `Entra agent identity, ${made}: an AI agent signs in as it. It holds no secret of its own; its permissions are not read.`;
}

export function entraAgentIdentitySource(opts: EntraAgentIdentitySourceOptions): HarnessSource {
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
        kind: 'entra-agent-id',
        product: 'entra-agent-id',
        async read(ctx: SourceContext): Promise<SourceRead> {
            const observations: Observation[] = [];
            const seen = new Set<string>();
            let rows = 0;
            try {
                const headers = { Authorization: `Bearer ${await token(ctx)}` };
                const first =
                    `${GRAPH_ORIGIN}${ENTRA_AGENT_IDENTITY_READ_PATH}` +
                    `?$select=${encodeURIComponent('id,displayName,agentIdentityBlueprintId,createdByAppId,accountEnabled')}&$top=${PAGE_SIZE}`;
                for await (const page of readPages(ctx.http, first, { origin: GRAPH_ORIGIN, headers, parse: parseGraphPage })) {
                    for (const item of page as GraphAgentIdentity[]) {
                        rows += 1;
                        const id = graphGuid(item?.id);
                        if (id === null || !isPlainId(id)) {
                            throw new SourceReadError('PAGINATION_TORN', 'an agent identity had no usable id');
                        }
                        if (item.accountEnabled === false) continue;
                        // A listing that names one identity twice says nothing new the second time.
                        if (seen.has(id)) continue;
                        seen.add(id);
                        if (observations.length >= MAX_AGENTS) {
                            throw new SourceReadError('BYTE_CAP', 'more agent identities than one report may carry');
                        }
                        observations.push({
                            discoveredId: `entra:sp:${id}`,
                            ...withObservedName(item.displayName),
                            ...withObservedSummary(agentIdentitySummary(graphGuid(item.agentIdentityBlueprintId) !== null)),
                            owner: null,
                            credentials: [],
                            verdicts: [],
                        });
                    }
                }
                return sourceResult('entra-agent-id', rows, observations, null);
            } catch (err) {
                return sourceResult('entra-agent-id', rows, observations, err);
            }
        },
        async preflight(ctx: SourceContext): Promise<readonly ProbeStep[]> {
            const log = new ProbeLog();
            await ProbeLog.run(async () => {
                const issued = await log.exchange('token', new URL(AZURE_LOGIN_ORIGIN).hostname, () => token(ctx));
                const headers = { Authorization: `Bearer ${issued}` };
                await log.listing(
                    'agent identities',
                    new URL(GRAPH_ORIGIN).hostname,
                    () => ctx.http.getJson(`${GRAPH_ORIGIN}${ENTRA_AGENT_IDENTITY_READ_PATH}?$top=1&$select=id`, { origin: GRAPH_ORIGIN, headers }),
                    (body) => isJsonObject(body) && Array.isArray(body.value),
                );
                log.write(graphWriteObservation(issued, [ENTRA_AGENT_IDENTITY_REQUIRED_ROLE]));
            });
            return log.steps;
        },
    };
}
