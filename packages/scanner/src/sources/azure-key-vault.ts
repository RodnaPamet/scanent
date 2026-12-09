/**
 * THE AZURE KEY VAULT SOURCE — the `vault` kind (Azure Key Vault, and no
 * other vault product for now).
 *
 * A vault holds the credentials agents run with. This lists them — secrets and
 * certificates, by name and metadata — and reports each one that is TAGGED
 * with the principal it belongs to as a credential of that principal:
 *
 *     tag `inflect-principal` = `entra:sp:<objectId>` | `okta:app:<id>` | …
 *     tag `owner`             = the accountable person, as the estate names them
 *
 * The tag value is the principal's `discoveredId` in the source that finds it,
 * so a vault credential lands on the same agent the identity source reported
 * and the agent is `discoveredVia` both. A tagged credential whose principal no
 * other source saw is still reported: a credential bound to an agent that
 * nothing else can see is what a shadow agent looks like from the vault.
 * Untagged items are counted in `rows` and reported as nothing — which of a
 * vault's secrets belong to agents is the estate's own statement, and the
 * scanner does not guess it from names.
 *
 * READ-ONLY, and METADATA-ONLY. The two LIST endpoints,
 * `GET {vault}/secrets` and `GET {vault}/certificates`, return identifiers,
 * attributes and tags and never a value. `GET {vault}/secrets/{name}` returns
 * the value, so it is never called: `scanner-surface.ts` declares the two list
 * paths as this source's whole surface and the tests hold the request log to
 * it. The identity it reads with needs `Key Vault Reader` and nothing more —
 * that role reads metadata and cannot read a secret's contents.
 *
 * The token is the OAuth client-credentials grant against
 * `login.microsoftonline.com` for `https://vault.azure.net/.default`: the one
 * POST this source makes, to the identity provider and not to the vault. The
 * client secret is named by an environment variable and never leaves this
 * exchange. Public cloud only; a sovereign-cloud vault is refused by the
 * configuration rather than reached by a guess at its hosts.
 *
 * Several vaults may be configured. They are one `vault` source in the report,
 * because the contract lists each kind once; the source is COMPLETE only when
 * every vault was read to its end.
 */
import { MAX_AGENTS } from '@rodnapamet/scanent-contract/harness-contract';

import {
    ageInDays,
    isJsonObject,
    readPages,
    ProbeLog,
    sourceResult,
    SourceReadError,
    type HarnessSource,
    type Observation,
    type ProbeStep,
    type SourceContext,
    type SourceRead,
    type WriteObservation,
} from '../source';

/** Vault hosts the token may be sent to: the public cloud's. */
export const AZURE_KEY_VAULT_HOST_SUFFIX = '.vault.azure.net';
/** Where the token comes from. */
export const AZURE_LOGIN_ORIGIN = 'https://login.microsoftonline.com';
/** The two collections this source lists. `scanner-surface.ts` declares them for the manifest hash. */
export const AZURE_KEY_VAULT_COLLECTIONS = ['secrets', 'certificates'] as const;
export const AZURE_KEY_VAULT_API_VERSION = '7.4';

/**
 * THE WRITE CHECK — Azure Resource Manager, for the doctor's preflight only.
 *
 * The vault's data-plane token carries no role, so whether the application can
 * write is read from the management plane, with a second token from the same
 * exchange for ARM's audience:
 *
 *   • the vault itself (`GET {id}`): whether it is authorised by Azure RBAC or
 *     by access policies, and, for the latter, the policies;
 *   • the application's effective permissions on it (`GET {id}/providers/
 *     Microsoft.Authorization/permissions`): every action and data action its
 *     role assignments, direct or through a group, grant there.
 *
 * Both are GETs. The answer is judged against fixed lists of write actions, so
 * `Key Vault Reader`'s own deployment and support actions are not mistaken for
 * writes to the vault. An access-policy vault is READ_ONLY only when no policy
 * could be the application's through a group: a policy naming another object
 * might be a group it belongs to, which this read cannot see.
 */
export const AZURE_RESOURCE_MANAGER_ORIGIN = 'https://management.azure.com';
/** The vault's ARM id: subscription, resource group, vault name. */
export const AZURE_KEY_VAULT_RESOURCE_ID = /^\/subscriptions\/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\/resourceGroups\/[-\w._()]{1,90}\/providers\/Microsoft\.KeyVault\/vaults\/[0-9A-Za-z-]{3,24}$/;
/** The two management-plane reads. `scanner-surface.ts` declares them; each `{…}` is one path segment. */
export const AZURE_KEY_VAULT_ARM_READ_PATHS = {
    vault: '/subscriptions/{subscription}/resourceGroups/{resourceGroup}/providers/Microsoft.KeyVault/vaults/{vault}',
    permissions: '/subscriptions/{subscription}/resourceGroups/{resourceGroup}/providers/Microsoft.KeyVault/vaults/{vault}/providers/Microsoft.Authorization/permissions',
} as const;
export const AZURE_KEY_VAULT_ARM_API_VERSION = '2023-07-01';
export const AZURE_AUTHORIZATION_API_VERSION = '2022-04-01';

/** Management-plane actions that change the vault or who may use it. */
export const AZURE_KEY_VAULT_WRITE_ACTIONS: readonly string[] = [
    'Microsoft.Authorization/roleAssignments/write',
    'Microsoft.KeyVault/vaults/accessPolicies/write',
    'Microsoft.KeyVault/vaults/delete',
    'Microsoft.KeyVault/vaults/write',
];
/** Data-plane actions that change what the vault holds. Granted through RBAC only on an RBAC vault. */
export const AZURE_KEY_VAULT_WRITE_DATA_ACTIONS: readonly string[] = [
    'Microsoft.KeyVault/vaults/certificates/create/action',
    'Microsoft.KeyVault/vaults/certificates/delete',
    'Microsoft.KeyVault/vaults/certificates/import/action',
    'Microsoft.KeyVault/vaults/certificates/update/action',
    'Microsoft.KeyVault/vaults/keys/create/action',
    'Microsoft.KeyVault/vaults/keys/delete',
    'Microsoft.KeyVault/vaults/secrets/delete',
    'Microsoft.KeyVault/vaults/secrets/setSecret/action',
];
/** Access-policy permissions that only read. Any other is a write. */
const ACCESS_POLICY_READS: readonly string[] = ['get', 'list', 'getissuers', 'listissuers'];

/** What to confirm by hand when the reads cannot say. */
export const AZURE_KEY_VAULT_WRITE_VERIFY = "confirm in each vault's Access control (IAM) that the application holds Key Vault Reader only";

/** Whether an ARM action pattern (`*` is any run of characters, case ignored) covers `action`. */
export function azureActionCovers(pattern: string, action: string): boolean {
    const re = new RegExp(`^${pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\/]/g, '\\$&')).join('.*')}$`, 'i');
    return re.test(action);
}

interface PermissionEntry {
    readonly actions: readonly string[];
    readonly notActions: readonly string[];
    readonly dataActions: readonly string[];
    readonly notDataActions: readonly string[];
}

const stringList = (v: unknown): readonly string[] | null => (v === undefined ? [] : Array.isArray(v) && v.every((x) => typeof x === 'string') ? v : null);

/** The permissions answer, or null when it is not one. */
function permissionEntries(body: unknown): PermissionEntry[] | null {
    const value = (body as { value?: unknown } | null)?.value;
    if (!Array.isArray(value)) return null;
    const out: PermissionEntry[] = [];
    for (const e of value) {
        const o = (e ?? {}) as Record<string, unknown>;
        const actions = stringList(o.actions);
        const notActions = stringList(o.notActions);
        const dataActions = stringList(o.dataActions);
        const notDataActions = stringList(o.notDataActions);
        if (actions === null || notActions === null || dataActions === null || notDataActions === null) return null;
        out.push({ actions, notActions, dataActions, notDataActions });
    }
    return out;
}

/** The write actions an entry list grants: each probe covered by some entry's grants and not by its exclusions. */
function grantedOf(entries: readonly PermissionEntry[], probes: readonly string[], data: boolean): string[] {
    return probes.filter((probe) =>
        entries.some((e) => {
            const grant = data ? e.dataActions : e.actions;
            const deny = data ? e.notDataActions : e.notActions;
            return grant.some((g) => azureActionCovers(g, probe)) && !deny.some((d) => azureActionCovers(d, probe));
        }),
    );
}

/** The `oid` claim of an access token, read to find the application's own access policy. Not a verification: the token is ours. */
export function tokenObjectId(token: string): string | null {
    const payload = token.split('.')[1];
    if (payload === undefined) return null;
    try {
        const oid = (JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { oid?: unknown }).oid;
        return typeof oid === 'string' && /^[0-9a-fA-F-]{36}$/.test(oid) ? oid.toLowerCase() : null;
    } catch {
        return null;
    }
}

/** One vault's verdict, from the two answers. Pure. */
export function judgeKeyVaultWrite(vault: unknown, permissions: unknown, objectId: string | null): { write: string[] } | { unknown: string } | { readOnly: true } {
    const entries = permissionEntries(permissions);
    if (entries === null) return { unknown: "Azure's permissions answer was not a permission list" };
    const writes = grantedOf(entries, AZURE_KEY_VAULT_WRITE_ACTIONS, false);
    const props = ((vault as { properties?: unknown } | null)?.properties ?? null) as { enableRbacAuthorization?: unknown; accessPolicies?: unknown } | null;
    const rbac = props?.enableRbacAuthorization;
    if (rbac === true) {
        writes.push(...grantedOf(entries, AZURE_KEY_VAULT_WRITE_DATA_ACTIONS, true));
        return writes.length > 0 ? { write: writes } : { readOnly: true };
    }
    if (rbac !== false && rbac !== undefined) return writes.length > 0 ? { write: writes } : { unknown: 'the vault did not say how it is authorised' };
    // Access policies: the application's own, by its object id.
    const policies = props?.accessPolicies;
    if (!Array.isArray(policies)) return writes.length > 0 ? { write: writes } : { unknown: "the vault's access policies were not readable" };
    if (objectId === null) return writes.length > 0 ? { write: writes } : { unknown: "the application's object id was not readable" };
    let others = false;
    for (const p of policies as { objectId?: unknown; permissions?: Record<string, unknown> }[]) {
        if (typeof p?.objectId !== 'string' || p.objectId.toLowerCase() !== objectId) {
            others = true;
            continue;
        }
        for (const collection of ['keys', 'secrets', 'certificates', 'storage'] as const) {
            const granted = stringList(p.permissions?.[collection]) ?? ['unreadable'];
            for (const g of granted) if (!ACCESS_POLICY_READS.includes(g.toLowerCase())) writes.push(`access policy ${collection}/${g.toLowerCase()}`);
        }
    }
    if (writes.length > 0) return { write: writes };
    if (others) return { unknown: 'an access policy names another object, which may be a group the application belongs to' };
    return { readOnly: true };
}

/**
 * Whether the application can write, vault by vault. Never throws for what
 * Azure answered: a refusal, or a vault with no resource id, is NOT_OBSERVABLE
 * with its reason. A write found on any vault is WRITE.
 */
export async function keyVaultWriteObservation(ctx: SourceContext, opts: AzureKeyVaultSourceOptions, vaultCount: number): Promise<WriteObservation> {
    const ids = opts.vaultResourceIds ?? [];
    if (ids.length === 0) {
        return { state: 'NOT_OBSERVABLE', verify: `no vault has a resource id in vaultResourceIds, so its permissions were not read; ${AZURE_KEY_VAULT_WRITE_VERIFY}` };
    }
    const writes = new Set<string>();
    let unknown: string | null = ids.length < vaultCount ? 'a vault has no resource id in vaultResourceIds' : null;
    let token: string;
    try {
        token = await ctx.tokens.clientCredentials({
            tokenUrl: `${AZURE_LOGIN_ORIGIN}/${encodeURIComponent(opts.directoryTenantId)}/oauth2/v2.0/token`,
            origin: AZURE_LOGIN_ORIGIN,
            clientId: opts.clientId,
            clientSecret: opts.clientSecret,
            scope: `${AZURE_RESOURCE_MANAGER_ORIGIN}/.default`,
        });
    } catch (err) {
        const status = err instanceof SourceReadError && err.status !== undefined ? ` (HTTP ${err.status})` : '';
        return { state: 'NOT_OBSERVABLE', verify: `a token for Azure Resource Manager was not issued${status}; ${AZURE_KEY_VAULT_WRITE_VERIFY}` };
    }
    const headers = { Authorization: `Bearer ${token}` };
    const origin = AZURE_RESOURCE_MANAGER_ORIGIN;
    for (const id of ids) {
        try {
            if (!AZURE_KEY_VAULT_RESOURCE_ID.test(id)) throw new SourceReadError('UNPARSEABLE', 'not a Key Vault resource id');
            const { body: vault } = await ctx.http.getJson(`${origin}${id}?api-version=${AZURE_KEY_VAULT_ARM_API_VERSION}`, { origin, headers });
            const { body: permissions } = await ctx.http.getJson(
                `${origin}${id}/providers/Microsoft.Authorization/permissions?api-version=${AZURE_AUTHORIZATION_API_VERSION}`,
                { origin, headers },
            );
            const verdict = judgeKeyVaultWrite(vault, permissions, tokenObjectId(token));
            if ('write' in verdict) for (const w of verdict.write) writes.add(w);
            else if ('unknown' in verdict) unknown ??= verdict.unknown;
        } catch (err) {
            const status = err instanceof SourceReadError && err.status !== undefined ? ` (HTTP ${err.status})` : '';
            unknown ??= `reading a vault's permissions did not succeed${status}`;
        }
    }
    if (writes.size > 0) {
        return { state: 'WRITE', names: [...writes].sort(), fix: "grant the application Key Vault Reader on each vault and remove every other role and access policy" };
    }
    if (unknown !== null) return { state: 'NOT_OBSERVABLE', verify: `${unknown}; ${AZURE_KEY_VAULT_WRITE_VERIFY}` };
    return { state: 'READ_ONLY', detail: `the application holds no write action on the ${ids.length} vault${ids.length === 1 ? '' : 's'} read` };
}

export interface AzureKeyVaultSourceOptions {
    /** Each vault's https origin, e.g. `https://acme-agents.vault.azure.net`. */
    readonly vaultUrls: readonly string[];
    /** The Entra tenant the reading identity belongs to (GUID or verified domain). */
    readonly directoryTenantId: string;
    readonly clientId: string;
    /** Resolved from the environment by the caller. */
    readonly clientSecret: string;
    readonly principalTag: string;
    readonly ownerTag: string;
    /** Each vault's ARM id, for the doctor's write check; absent or empty for none. */
    readonly vaultResourceIds?: readonly string[];
}

/** A principal reference as a tag carries it: `<source>:<id…>`, no whitespace. */
const PRINCIPAL_REF = /^[a-z][a-z0-9-]{0,31}:\S{1,220}$/;
/** Key Vault object names: alphanumerics and hyphens. */
const VAULT_OBJECT_NAME = /^[0-9A-Za-z-]{1,127}$/;

interface VaultItem {
    id?: unknown;
    managed?: unknown;
    attributes?: { enabled?: unknown; created?: unknown; exp?: unknown };
    tags?: Record<string, unknown> | null;
}

function unixDate(v: unknown): Date | null {
    return typeof v === 'number' && Number.isFinite(v) ? new Date(v * 1000) : null;
}

function tagValue(tags: VaultItem['tags'], key: string): string | null {
    const raw = tags?.[key];
    if (typeof raw !== 'string') return null;
    const v = raw.trim();
    return v === '' || v.length > 256 || /\s/.test(v) ? null : v;
}

/** One Key Vault list page: `{ value: [...], nextLink }`. */
function vaultPage(body: unknown): { items: readonly unknown[]; next: string | null } | null {
    if (body === null || typeof body !== 'object') return null;
    const { value, nextLink } = body as { value?: unknown; nextLink?: unknown };
    if (!Array.isArray(value)) return null;
    if (nextLink !== undefined && nextLink !== null && typeof nextLink !== 'string') return null;
    return { items: value, next: typeof nextLink === 'string' && nextLink !== '' ? nextLink : null };
}

/** The object's name, when `id` is `{origin}/{collection}/{name}[/{version}]` on this vault; else null. */
function objectName(id: unknown, origin: string, collection: string): string | null {
    if (typeof id !== 'string') return null;
    let url: URL;
    try {
        url = new URL(id);
    } catch {
        return null;
    }
    if (url.origin !== origin) return null;
    const [, coll, name] = url.pathname.split('/');
    return coll === collection && VAULT_OBJECT_NAME.test(name ?? '') ? name : null;
}

export function azureKeyVaultSource(opts: AzureKeyVaultSourceOptions): HarnessSource {
    const vaults = opts.vaultUrls.map((u) => ({ origin: new URL(u).origin, host: new URL(u).host }));

    return {
        kind: 'vault',
        product: 'azure-key-vault',
        async read(ctx: SourceContext): Promise<SourceRead> {
            const observations: Observation[] = [];
            let rows = 0;
            try {
                const token = await ctx.tokens.clientCredentials({
                    tokenUrl: `${AZURE_LOGIN_ORIGIN}/${encodeURIComponent(opts.directoryTenantId)}/oauth2/v2.0/token`,
                    origin: AZURE_LOGIN_ORIGIN,
                    clientId: opts.clientId,
                    clientSecret: opts.clientSecret,
                    scope: 'https://vault.azure.net/.default',
                });
                const headers = { Authorization: `Bearer ${token}` };

                for (const vault of vaults) {
                    for (const collection of AZURE_KEY_VAULT_COLLECTIONS) {
                        const first = `${vault.origin}/${collection}?api-version=${AZURE_KEY_VAULT_API_VERSION}&maxresults=25`;
                        const pages = readPages(ctx.http, first, { origin: vault.origin, headers, parse: vaultPage });
                        for await (const page of pages) {
                            for (const item of page as VaultItem[]) {
                                rows += 1;
                                const name = objectName(item?.id, vault.origin, collection);
                                if (name === null) {
                                    throw new SourceReadError('PAGINATION_TORN', 'a vault item had no usable id');
                                }
                                // A certificate's backing secret repeats the certificate.
                                if (collection === 'secrets' && item.managed === true) continue;
                                // A disabled object cannot be read by anybody: not a live credential.
                                if (item.attributes?.enabled === false) continue;
                                const principal = tagValue(item.tags, opts.principalTag);
                                if (principal === null || !PRINCIPAL_REF.test(principal)) continue;
                                if (observations.length >= MAX_AGENTS) {
                                    throw new SourceReadError('BYTE_CAP', 'more tagged credentials than one report may carry');
                                }
                                const owner = tagValue(item.tags, opts.ownerTag);
                                observations.push({
                                    discoveredId: principal,
                                    owner: owner === null ? null : { kind: 'user', id: owner, source: 'azure-key-vault-tag' },
                                    credentials: [
                                        {
                                            ref: `azure-kv://${vault.host}/${collection}/${name}`,
                                            // The listed attributes are the CURRENT version's, so
                                            // `created` is when the credential was last rotated.
                                            ageDays: ageInDays(unixDate(item.attributes?.created), ctx.asOf),
                                            expires: unixDate(item.attributes?.exp) !== null,
                                            // The tag names the one principal it is for.
                                            boundToAgent: true,
                                            // The vault does not know how the credential is granted.
                                            grant: 'unknown',
                                        },
                                    ],
                                    verdicts: [],
                                });
                            }
                        }
                    }
                }
                return sourceResult('vault', rows, observations, null);
            } catch (err) {
                return sourceResult('vault', rows, observations, err);
            }
        },
        async preflight(ctx: SourceContext): Promise<readonly ProbeStep[]> {
            const log = new ProbeLog();
            await ProbeLog.run(async () => {
                const token = await log.exchange('token', new URL(AZURE_LOGIN_ORIGIN).hostname, () =>
                    ctx.tokens.clientCredentials({
                        tokenUrl: `${AZURE_LOGIN_ORIGIN}/${encodeURIComponent(opts.directoryTenantId)}/oauth2/v2.0/token`,
                        origin: AZURE_LOGIN_ORIGIN,
                        clientId: opts.clientId,
                        clientSecret: opts.clientSecret,
                        scope: 'https://vault.azure.net/.default',
                    }),
                );
                const headers = { Authorization: `Bearer ${token}` };
                for (const vault of vaults) {
                    for (const collection of AZURE_KEY_VAULT_COLLECTIONS) {
                        await log.listing(
                            collection,
                            new URL(vault.origin).hostname,
                            () =>
                                ctx.http.getJson(`${vault.origin}/${collection}?api-version=${AZURE_KEY_VAULT_API_VERSION}&maxresults=1`, {
                                    origin: vault.origin,
                                    headers,
                                }),
                            (body) => isJsonObject(body) && Array.isArray(body.value),
                        );
                    }
                }
                // The data-plane token carries no role: the write check reads the management plane.
                log.write(await keyVaultWriteObservation(ctx, opts, vaults.length));
            });
            return log.steps;
        },
    };
}
