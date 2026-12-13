/**
 * HTTP fakes for the scanner's sources (#3678, #3738, #3686): an Okta org, the
 * Microsoft identity platform, Microsoft Graph, Azure Key Vault, LangSmith, and
 * the Inflect ingest — no network.
 *
 * Each fake answers the way the real API does for the requests the scanner is
 * meant to make, and ALSO answers the requests it must never make (an Okta
 * app's client secrets, a Key Vault secret's value, a LangSmith run's inputs
 * and outputs) with the dangerous thing, so a scanner that strayed would
 * visibly receive it. Every request is recorded — method, host, path, query —
 * in `log`, which is what the read-only assertions read.
 *
 * Credential-shaped values here are deliberately NOT secret-shaped (no `ghp_`,
 * no JWT): they are distinctive strings the tests search the report and the
 * log lines for, and the repository's secret scanners must not flag them.
 */
import type { FetchLike } from '../../src/http';

export interface RequestLogEntry {
    readonly method: string;
    readonly host: string;
    readonly path: string;
    readonly query: string;
    /** For a POST to an MCP server: the JSON-RPC method the body carried, verbatim. */
    readonly rpc?: string;
    /** For a POST to an MCP server: the raw body, for `isDeclaredMcpMessage`. */
    readonly body?: string;
}

export const OKTA_ORG = 'https://acme.okta.com';
export const OKTA_TOKEN_VALUE = 'fake-okta-ssws-token-value-4a';
export const AZURE_TENANT = 'contoso.onmicrosoft.com';
export const AZURE_CLIENT_ID = '11111111-2222-3333-4444-555555555555';
/** The Agent 365 sources' own applications in the fake directory, so a test can tell their token exchanges apart. Same secret. */
export const AGENT365_CLIENT_ID = '11111111-2222-3333-4444-000000000365';
export const AGENT_IDENTITY_CLIENT_ID = '11111111-2222-3333-4444-000000000128';
export const AZURE_CLIENT_SECRET_VALUE = 'fake-azure-client-secret-value-4a';
export const AZURE_ACCESS_TOKEN_VALUE = 'fake-azure-access-token-value-4a';
export const VAULT = 'https://acme-agents.vault.azure.net';
/** The vault's Azure Resource Manager id, for the doctor's write check. */
export const VAULT_RESOURCE_ID = '/subscriptions/2c0b2c0b-0000-4000-8000-000000000019/resourceGroups/rg-agents/providers/Microsoft.KeyVault/vaults/acme-agents';
export const ARM = 'https://management.azure.com';
/** The application's object id, carried in the ARM token's `oid` claim. */
export const AZURE_APP_OBJECT_ID = 'c0000019-0000-4000-8000-000000000019';
/** The token the identity platform issues for ARM: a JWT shape, so the reader can find its own `oid`. */
export const ARM_ACCESS_TOKEN_VALUE = `e30.${Buffer.from(JSON.stringify({ oid: AZURE_APP_OBJECT_ID })).toString('base64url')}.fake-arm-signature-19`;
/** What `Key Vault Reader` grants, as ARM reports a caller's effective permissions on a vault. */
export const KEY_VAULT_READER_PERMISSIONS = {
    value: [
        {
            actions: ['Microsoft.Authorization/*/read', 'Microsoft.Insights/alertRules/*', 'Microsoft.Resources/deployments/*', 'Microsoft.Resources/subscriptions/resourceGroups/read', 'Microsoft.Support/*', 'Microsoft.KeyVault/checkNameAvailability/read', 'Microsoft.KeyVault/deletedVaults/read', 'Microsoft.KeyVault/locations/*/read', 'Microsoft.KeyVault/vaults/*/read', 'Microsoft.KeyVault/operations/read'],
            notActions: [],
            dataActions: ['Microsoft.KeyVault/vaults/*/read', 'Microsoft.KeyVault/vaults/secrets/readMetadata/action'],
            notDataActions: [],
        },
    ],
};
/** Google's resource manager, which answers the permission test. */
export const GCP_RESOURCE_MANAGER = 'https://cloudresourcemanager.googleapis.com';
/** What `GET {vault}/secrets/{name}` would return — the value the scanner must never read. */
export const VAULT_SECRET_VALUE = 'fake-vault-secret-value-never-read-4a';
export const OKTA_CLIENT_SECRET_VALUE = 'fake-okta-client-secret-never-read-4a';
export const INGEST = 'https://inflect.example.com';

// ─── Microsoft Graph, for the Entra source (#3686) ───

export const GRAPH = 'https://graph.microsoft.com';
/** The Entra source compares application ownership with a directory GUID, never a domain. */
export const ENTRA_DIRECTORY_ID = '0d1e2c3b-0000-4000-8000-000000003686';
/** The token the identity platform issues for the Graph scope: a different audience from Key Vault's. */
export const GRAPH_ACCESS_TOKEN_VALUE = 'fake-graph-access-token-value-3686';
const MICROSOFT_TENANT = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a';
const THIRD_PARTY_TENANT = '9e9e9e9e-0000-4000-8000-000000003686';

/**
 * Strings Graph returns beside the members the Entra source asks for, which it
 * must drop with the page: each is searched for in the report and the log.
 */
export const ENTRA_MARKERS = {
    /**
     * `passwordCredentials[].hint`: the first characters of a client secret.
     * Graph's is three characters; the fake's is long enough to search for.
     */
    secretHint: 'marker-entra-secret-hint-3686',
    credentialName: 'marker-entra-credential-display-name-3686',
    principalName: 'marker-entra-principal-display-name-3686',
    /**
     * A service principal's own `displayName` (#92): read by the `entra-sp`
     * source as the principal's observed name, so it is in the LOCAL files, and
     * never in the signed report, the log or a support bundle.
     */
    servicePrincipalName: 'Marker entra service principal 92',
    applicationNotes: 'marker-entra-application-notes-3686',
    /** What the integrations source must drop: an app role's words, a resource's name, a consenting person's name. */
    roleDescription: 'marker-entra-app-role-description-3686',
    resourceName: 'marker-entra-resource-display-name-3686',
    publisherName: 'marker-entra-publisher-display-name-3686',
} as const;

/** Object ids in the fixture directory. */
export const ENTRA = {
    /** Own app, enabled, a secret and a verify certificate on the registration, a SAML signing cert on the SP. */
    spSupport: 'a0000001-0000-4000-8000-000000003686',
    appSupport: 'b0000001-0000-4000-8000-000000003686',
    /** Own app, no credential anywhere: reported, H2.credential_bound unanswered. */
    spReporting: 'a0000002-0000-4000-8000-000000003686',
    appReporting: 'b0000002-0000-4000-8000-000000003686',
    /** Own app, disabled: counted, not reported. */
    spDisabled: 'a0000003-0000-4000-8000-000000003686',
    appDisabled: 'b0000003-0000-4000-8000-000000003686',
    /** A managed identity. */
    spManaged: 'a0000004-0000-4000-8000-000000003686',
    /** Microsoft first-party. */
    spGraph: 'a0000005-0000-4000-8000-000000003686',
    /** A third-party SaaS app consented into the directory. */
    spThirdParty: 'a0000006-0000-4000-8000-000000003686',
    /** An app registration with no service principal here: its secret is unbound. */
    appOrphan: 'b0000007-0000-4000-8000-000000003686',
    /** Owners. */
    userJane: 'c0000001-0000-4000-8000-000000003686',
    userZed: 'c0000009-0000-4000-8000-000000003686',
    spOwnerPrincipal: 'c0000002-0000-4000-8000-000000003686',
    /** Microsoft Graph's own app roles, by their published ids (the integrations source names an assignment by them). */
    roleMailReadWrite: 'e2a3a72e-5f79-4c64-b1b1-878b674786c9',
    roleUserReadAll: 'df021288-bdef-4463-88db-98f22de89214',
    /** An app role the third-party API publishes: a permission the classification does not know. */
    roleThirdPartyExport: 'f0000001-0000-4000-8000-000000003686',
    /** Credential key ids. */
    keySupportPasswordCred: 'd0000001-0000-4000-8000-000000003686',
    keySupportCert: 'd0000002-0000-4000-8000-000000003686',
    keySupportSaml: 'd0000003-0000-4000-8000-000000003686',
    keyDisabledPasswordCred: 'd0000004-0000-4000-8000-000000003686',
    keyOrphanPasswordCred: 'd0000005-0000-4000-8000-000000003686',
    keyThirdPartyPasswordCred: 'd0000006-0000-4000-8000-000000003686',
} as const;

// ─── MCP servers, for the MCP source (#3686) ───

/** A server answering in JSON, which refuses `tools/list` before `notifications/initialized`. */
export const MCP_CRM = 'https://mcp.acme.example/crm/mcp';
/** A server answering over Server-Sent Events, which takes a read token. */
export const MCP_TICKETS = 'https://mcp.acme.example/tickets/mcp';
export const MCP_TOKEN_VALUE = 'fake-mcp-read-token-value-3686';

/** Strings that live where the MCP source must never look, or in definitions it must reduce to a hash. */
export const MCP_MARKERS = {
    toolDescription: 'marker-mcp-tool-description-3686',
    serverInstructions: 'marker-mcp-server-instructions-3686',
    /** What `tools/call` answers: a scanner that called it would hand the test this. */
    toolCallResult: 'marker-mcp-tool-call-result-3686',
} as const;

export interface McpServerFixture {
    /** Pages of `tools/list`. */
    tools: unknown[][];
    /** Answer every request as an SSE stream rather than a JSON body. */
    sse?: boolean;
    /** A bearer token the server requires. */
    requireToken?: string;
    /** Refuse `tools/list` until `notifications/initialized` has arrived, as the Python SDK does. */
    strict?: boolean;
    /** Hand back this session id from `initialize`, and require it afterwards. */
    sessionId?: string;
    /** The `initialize` result's capabilities; `{ tools: {} }` unless replaced. */
    capabilities?: Record<string, unknown>;
}

export function mcpFixtures(): Record<string, McpServerFixture> {
    return {
        [MCP_CRM]: {
            strict: true,
            sessionId: 'sess-crm-0001',
            tools: [
                [
                    {
                        name: 'lookup_account',
                        description: MCP_MARKERS.toolDescription,
                        inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
                        annotations: { readOnlyHint: true },
                    },
                    {
                        name: 'update_opportunity',
                        description: 'Update an opportunity',
                        inputSchema: { type: 'object' },
                        annotations: { readOnlyHint: false, destructiveHint: true },
                    },
                ],
                [{ name: 'list_pipelines', inputSchema: { type: 'object' } }],
            ],
        },
        [MCP_TICKETS]: {
            sse: true,
            requireToken: MCP_TOKEN_VALUE,
            tools: [[{ name: 'search_tickets', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }]],
        },
    };
}

// ─── The scanner's own tenant's register, on the ingest host (#3686) ───

/** What `get_harness_register` answers in the fixture tenant. */
export interface RegisterFixture {
    asOf: string;
    truncated: boolean;
    agents: Array<{
        registeredAgentId: string;
        status: string;
        ownerUserId: string;
        axesDeclared: boolean;
        tierFresh: boolean;
        policyCardInForce: boolean;
        apiKeys: Array<{ id: string; createdAt: string; expiresAt: string | null; mcpCapable: boolean; requiresTokenExchange: boolean }>;
        confirmedPrincipals: string[];
        enforcement: {
            autonomyCeiling: number;
            proposeRefused: boolean;
            orchestrateRefused: boolean;
            grants: { read: number; propose: number; external: number };
            manifestsPinned: boolean;
            profileInForce: boolean;
            skillsMounted: boolean | null;
        };
        /** The H4/H5 facts (#86); absent, as an Inflect older than #86 sends it. */
        operation?: Record<string, Record<string, unknown>>;
    }>;
}

/**
 * The token the fake tenant's `/api/mcp/token` exchanges the ingest key for
 * (#5004). Its `/api/mcp` takes this and nothing else — as Inflect does for a
 * key that requires the exchange.
 */
export const REGISTER_EXCHANGED_TOKEN = 'ifxt_ZmFrZS1yZWdpc3Rlci10b2tlbg.ZmFrZS1zaWc';

/** The fixture register: the scanner itself with its ingest key, and an agent a person confirmed as an Entra principal. */
export function registerFixture(): RegisterFixture {
    return {
        asOf: '2026-10-19T03:00:00.000Z',
        truncated: false,
        agents: [
            {
                registeredAgentId: 'agt_scanner_acme',
                status: 'ACTIVE',
                ownerUserId: 'usr_owner_acme',
                axesDeclared: true,
                tierFresh: true,
                policyCardInForce: true,
                apiKeys: [
                    {
                        id: 'key_ingest_acme',
                        createdAt: '2026-10-09T00:00:00.000Z',
                        expiresAt: '2027-01-01T00:00:00.000Z',
                        mcpCapable: true,
                        requiresTokenExchange: true,
                    },
                ],
                confirmedPrincipals: [],
                // On the read-only bound: reads only, refused above them.
                enforcement: {
                    autonomyCeiling: 1,
                    proposeRefused: true,
                    orchestrateRefused: true,
                    grants: { read: 1, propose: 0, external: 0 },
                    manifestsPinned: true,
                    profileInForce: false,
                    skillsMounted: false,
                },
            },
            {
                registeredAgentId: 'agt_support_acme',
                status: 'ACTIVE',
                ownerUserId: 'usr_jane_acme',
                axesDeclared: true,
                tierFresh: false,
                policyCardInForce: false,
                apiKeys: [],
                confirmedPrincipals: ['entra:sp:a0000001-0000-4000-8000-000000003686'],
                // Off the bound: it may propose, and its runs could not be read.
                enforcement: {
                    autonomyCeiling: 3,
                    proposeRefused: false,
                    orchestrateRefused: false,
                    grants: { read: 2, propose: 1, external: 0 },
                    manifestsPinned: false,
                    profileInForce: false,
                    skillsMounted: null,
                },
            },
        ],
    };
}

export interface GraphFixture {
    applications: unknown[][];
    servicePrincipals: unknown[][];
    /** `/v1.0/oauth2PermissionGrants`, page by page. Absent: none. */
    oauth2PermissionGrants?: unknown[][];
    /** `/v1.0/servicePrincipals/{id}/appRoleAssignments`, page by page, by principal id. A principal not here has none. */
    appRoleAssignments?: Record<string, unknown[][]>;
    /** `/beta/reports/servicePrincipalSignInActivities`, page by page. Absent: none. */
    signInActivities?: unknown[][];
    /** `/v1.0/copilot/admin/catalog/packages` (Agent 365), page by page. Absent: none. */
    agentPackages?: unknown[][];
    /** `/beta/servicePrincipals/microsoft.graph.agentIdentity`, page by page. Absent: none. */
    agentIdentities?: unknown[][];
}

/** The fixture's enabled Entra agent identity, which an Agent 365 package runs as. */
export const AGENT_IDENTITY_OBJECT_ID = 'a0000001-0000-4000-8000-000000000128';
/** A disabled agent identity: counted, and reported as nothing. */
export const DISABLED_AGENT_IDENTITY_OBJECT_ID = 'a0000002-0000-4000-8000-000000000128';
/** A catalogue package that names no agent identity. */
export const AGENT_PACKAGE_WITHOUT_IDENTITY = 'P_7f1e2d3c-4b5a-4968-8776-655443322110';

const user = (id: string) => ({ '@odata.type': '#microsoft.graph.user', id, userPrincipalName: 'someone@contoso.example' });

/** The fixture directory: every row the Entra source reads, with the members Graph adds that it must drop. */
export function graphFixture(): GraphFixture {
    const secret = (keyId: string, start: string, end: string | null) => ({
        keyId,
        startDateTime: start,
        endDateTime: end,
        hint: ENTRA_MARKERS.secretHint,
        displayName: ENTRA_MARKERS.credentialName,
        customKeyIdentifier: null,
        secretText: null,
    });
    const cert = (keyId: string, usage: string, start: string) => ({
        keyId,
        usage,
        type: 'AsymmetricX509Cert',
        startDateTime: start,
        endDateTime: '2027-09-01T00:00:00Z',
        displayName: ENTRA_MARKERS.credentialName,
        customKeyIdentifier: 'AAAA',
        key: null,
    });
    return {
        applications: [
            [
                {
                    id: ENTRA.appSupport,
                    appId: 'e0000001-0000-4000-8000-000000003686',
                    displayName: ENTRA_MARKERS.principalName,
                    notes: ENTRA_MARKERS.applicationNotes,
                    passwordCredentials: [secret(ENTRA.keySupportPasswordCred, '2026-07-01T00:00:00Z', '2027-01-01T00:00:00Z')],
                    keyCredentials: [cert(ENTRA.keySupportCert, 'Verify', '2026-09-01T00:00:00Z')],
                    // Two users and a principal; the lower user id is the owner.
                    owners: [user(ENTRA.userZed), { '@odata.type': '#microsoft.graph.servicePrincipal', id: ENTRA.spOwnerPrincipal }, user(ENTRA.userJane)],
                },
                {
                    id: ENTRA.appReporting,
                    appId: 'e0000002-0000-4000-8000-000000003686',
                    passwordCredentials: [],
                    keyCredentials: [],
                    owners: [],
                },
            ],
            [
                {
                    id: ENTRA.appDisabled,
                    appId: 'e0000003-0000-4000-8000-000000003686',
                    passwordCredentials: [secret(ENTRA.keyDisabledPasswordCred, '2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z')],
                    keyCredentials: [],
                    owners: [],
                },
                {
                    id: ENTRA.appOrphan,
                    appId: 'e0000007-0000-4000-8000-000000003686',
                    passwordCredentials: [secret(ENTRA.keyOrphanPasswordCred, '2026-03-01T00:00:00Z', null)],
                    keyCredentials: [],
                    owners: [user(ENTRA.userJane)],
                },
            ],
        ],
        servicePrincipals: [
            [
                {
                    id: ENTRA.spSupport,
                    appId: 'e0000001-0000-4000-8000-000000003686',
                    displayName: ENTRA_MARKERS.servicePrincipalName,
                    servicePrincipalType: 'Application',
                    appOwnerOrganizationId: ENTRA_DIRECTORY_ID,
                    accountEnabled: true,
                    verifiedPublisher: { displayName: null, verifiedPublisherId: null, addedDateTime: null },
                    passwordCredentials: [],
                    keyCredentials: [cert(ENTRA.keySupportSaml, 'Sign', '2026-09-01T00:00:00Z')],
                    owners: [],
                },
                {
                    id: ENTRA.spReporting,
                    appId: 'e0000002-0000-4000-8000-000000003686',
                    servicePrincipalType: 'Application',
                    appOwnerOrganizationId: ENTRA_DIRECTORY_ID,
                    accountEnabled: true,
                    passwordCredentials: [],
                    keyCredentials: [],
                    // No owner on the registration: the principal's own owner stands.
                    owners: [user(ENTRA.userZed)],
                },
                {
                    id: ENTRA.spDisabled,
                    appId: 'e0000003-0000-4000-8000-000000003686',
                    servicePrincipalType: 'Application',
                    appOwnerOrganizationId: ENTRA_DIRECTORY_ID,
                    accountEnabled: false,
                    passwordCredentials: [],
                    keyCredentials: [],
                    owners: [],
                },
            ],
            [
                {
                    id: ENTRA.spManaged,
                    appId: 'e0000004-0000-4000-8000-000000003686',
                    servicePrincipalType: 'ManagedIdentity',
                    appOwnerOrganizationId: null,
                    accountEnabled: true,
                    passwordCredentials: [],
                    keyCredentials: [],
                    owners: [],
                },
                {
                    id: ENTRA.spGraph,
                    appId: '00000003-0000-0000-c000-000000000000',
                    servicePrincipalType: 'Application',
                    appOwnerOrganizationId: MICROSOFT_TENANT,
                    accountEnabled: true,
                    passwordCredentials: [],
                    keyCredentials: [],
                    owners: [],
                    verifiedPublisher: { displayName: null, verifiedPublisherId: null, addedDateTime: null },
                    appRoles: [
                        appRole(ENTRA.roleMailReadWrite, 'Mail.ReadWrite'),
                        appRole(ENTRA.roleUserReadAll, 'User.Read.All'),
                    ],
                },
                {
                    id: ENTRA.spThirdParty,
                    appId: 'e0000006-0000-4000-8000-000000003686',
                    displayName: 'Acme Mail Sync',
                    servicePrincipalType: 'Application',
                    appOwnerOrganizationId: THIRD_PARTY_TENANT,
                    accountEnabled: true,
                    passwordCredentials: [secret(ENTRA.keyThirdPartyPasswordCred, '2026-10-01T00:00:00Z', '2027-10-01T00:00:00Z')],
                    keyCredentials: [],
                    owners: [],
                    // A publisher nobody verified: the member is there, its id is null.
                    verifiedPublisher: { displayName: ENTRA_MARKERS.publisherName, verifiedPublisherId: null, addedDateTime: null },
                    appRoles: [appRole(ENTRA.roleThirdPartyExport, 'Records.Export.All')],
                },
            ],
        ],
        // Delegated grants, as Graph lists them: the support app for everyone (low), the reporting app for two
        // named people (files) and on the third party's API (a scope the classification does not know), and
        // Microsoft's own Graph principal (not an application the integrations scanner reports).
        oauth2PermissionGrants: [
            [
                { id: 'grant-support', clientId: ENTRA.spSupport, consentType: 'AllPrincipals', principalId: null, resourceId: ENTRA.spGraph, scope: 'openid profile User.Read' },
                { id: 'grant-reporting-jane', clientId: ENTRA.spReporting, consentType: 'Principal', principalId: ENTRA.userJane, resourceId: ENTRA.spGraph, scope: ' Files.Read.All User.Read ' },
            ],
            [
                { id: 'grant-reporting-zed', clientId: ENTRA.spReporting, consentType: 'Principal', principalId: ENTRA.userZed, resourceId: ENTRA.spGraph, scope: 'Files.Read.All' },
                { id: 'grant-reporting-api', clientId: ENTRA.spReporting, consentType: 'AllPrincipals', principalId: null, resourceId: ENTRA.spThirdParty, scope: 'records.read' },
                { id: 'grant-graph-self', clientId: ENTRA.spGraph, consentType: 'AllPrincipals', principalId: null, resourceId: ENTRA.spGraph, scope: 'Directory.ReadWrite.All' },
            ],
        ],
        // Application permissions: the third party holds Mail.ReadWrite on Graph, over two pages, and the reporting
        // app a role on the third party's API and the default-access assignment, which grants no permission.
        appRoleAssignments: {
            [ENTRA.spThirdParty]: [
                [assignment(ENTRA.spThirdParty, ENTRA.roleMailReadWrite, ENTRA.spGraph)],
                [assignment(ENTRA.spThirdParty, ENTRA.roleUserReadAll, ENTRA.spGraph)],
            ],
            [ENTRA.spReporting]: [[assignment(ENTRA.spReporting, ENTRA.roleThirdPartyExport, ENTRA.spThirdParty), assignment(ENTRA.spReporting, '00000000-0000-0000-0000-000000000000', ENTRA.spThirdParty)]],
        },
        // Sign-in activity: the support app last week, the third party in March, the reporting app never.
        signInActivities: [
            [
                signInActivity('e0000001-0000-4000-8000-000000003686', '2026-10-12T08:30:00Z'),
                signInActivity('00000003-0000-0000-c000-000000000000', '2026-10-18T23:59:00Z'),
            ],
            [signInActivity('e0000006-0000-4000-8000-000000003686', '2026-03-02T11:00:00Z')],
        ],
        // Agent 365: a custom agent that runs as the enabled agent identity, and a blocked agent of another
        // publisher's that names none, over two pages. The owners member is Graph's and must never be read.
        agentPackages: [
            [
                {
                    id: 'P_2b3c4d5e-6f70-4182-9394-a5b6c7d8e9f0',
                    displayName: 'Expense helper',
                    type: 'custom',
                    publisher: 'Contoso',
                    isBlocked: false,
                    availableTo: 'some',
                    deployedTo: 'some',
                    elementTypes: ['DeclarativeAgent'],
                    platform: 'Microsoft 365',
                    agentIdentityId: AGENT_IDENTITY_OBJECT_ID,
                    owners: [user('7d1b0000-0000-4000-8000-00000000c0de')],
                },
            ],
            [
                {
                    id: AGENT_PACKAGE_WITHOUT_IDENTITY,
                    displayName: 'Travel booker',
                    type: 'external',
                    publisher: 'Fabrikam',
                    isBlocked: true,
                    availableTo: 'all',
                    deployedTo: 'none',
                    elementTypes: ['CustomEngineAgent'],
                    platform: 'Microsoft 365',
                },
            ],
        ],
        // Agent identities, over two pages: the one the package runs as, and a disabled one.
        agentIdentities: [
            [
                {
                    id: AGENT_IDENTITY_OBJECT_ID,
                    displayName: 'Expense helper',
                    agentIdentityBlueprintId: 'b1000001-0000-4000-8000-000000000128',
                    createdByAppId: 'b1000001-0000-4000-8000-000000000128',
                    accountEnabled: true,
                },
            ],
            [
                {
                    id: DISABLED_AGENT_IDENTITY_OBJECT_ID,
                    displayName: 'Retired helper',
                    agentIdentityBlueprintId: 'b1000001-0000-4000-8000-000000000128',
                    accountEnabled: false,
                },
            ],
        ],
    };
}

/** One app role as Graph lists it on its resource's service principal, with words the integrations source must drop. */
function appRole(id: string, value: string) {
    return { id, value, allowedMemberTypes: ['Application'], displayName: ENTRA_MARKERS.roleDescription, description: ENTRA_MARKERS.roleDescription, isEnabled: true, origin: 'Application' };
}

/** One appRoleAssignment, as Graph returns it, with the display names the integrations source must drop. */
function assignment(principalId: string, appRoleId: string, resourceId: string) {
    return {
        id: `assignment-${principalId.slice(0, 8)}-${appRoleId.slice(0, 8)}`,
        deletedDateTime: null,
        appRoleId,
        createdDateTime: '2026-05-01T00:00:00Z',
        principalDisplayName: ENTRA_MARKERS.principalName,
        principalId,
        principalType: 'ServicePrincipal',
        resourceDisplayName: ENTRA_MARKERS.resourceName,
        resourceId,
    };
}

/** One row of the beta report `servicePrincipalSignInActivities`. */
function signInActivity(appId: string, last: string) {
    const activity = { lastSignInDateTime: last, lastSignInRequestId: `req-${appId.slice(0, 8)}` };
    return {
        id: `activity-${appId.slice(0, 8)}`,
        appId,
        lastSignInActivity: activity,
        delegatedClientSignInActivity: activity,
        delegatedResourceSignInActivity: { lastSignInDateTime: null, lastSignInRequestId: null },
        applicationAuthenticationClientSignInActivity: { lastSignInDateTime: null, lastSignInRequestId: null },
        applicationAuthenticationResourceSignInActivity: { lastSignInDateTime: null, lastSignInRequestId: null },
    };
}

type Answer = { status: number; body?: unknown; headers?: Record<string, string>; raw?: string };
/** Override one request's answer: return an Answer, `'throw'` for a network failure, or undefined to fall through. */
export type Override = (req: RequestLogEntry) => Answer | 'throw' | undefined;

export interface OktaFixture {
    /** Pages of the apps listing (already filtered to OIDC by the fake, as Okta's filter would). */
    apps: unknown[][];
    /**
     * Pages of the apps listing with no filter, as `okta-integrations` asks for
     * it: every application of the org. Absent, the filtered pages are answered.
     */
    allApps?: unknown[][];
    /** Pages of `/api/v1/apps/{appId}/grants`, by app id. An app not here has none. */
    grants?: Record<string, unknown[][]>;
    tokens: unknown[][];
    /** The id `GET /api/v1/api-tokens/current` answers: the token the scanner reads with. */
    currentTokenId: string;
    /** The token user's role assignments, as `GET /api/v1/users/{id}/roles` lists them. Absent: Read-only Administrator only. */
    roles?: unknown[];
}

/** The user the scanner's own token acts as, when its token is not in the listing. */
export const OKTA_TOKEN_USER = '00uScannerReader1';

/** What an Okta grant names and a report must never carry: who consented, and the grant's own client and issuer. */
export const OKTA_GRANT_MARKERS = {
    consentingUser: '00uConsentingPersonMarker',
    createdBy: '00uGrantCreatorMarker',
} as const;

/** One consent grant as Okta's "List all app grants" documents it. */
export function oktaGrant(id: string, appId: string, scopeId: string, status: 'ACTIVE' | 'REVOKED' = 'ACTIVE', source: 'ADMIN' | 'END_USER' = 'ADMIN'): Record<string, unknown> {
    return {
        id,
        status,
        created: '2026-06-01T00:00:00.000Z',
        lastUpdated: '2026-06-01T00:00:00.000Z',
        createdBy: { id: OKTA_GRANT_MARKERS.createdBy, type: 'User' },
        issuer: OKTA_ORG,
        clientId: appId,
        scopeId,
        source,
        ...(source === 'END_USER' ? { userId: OKTA_GRANT_MARKERS.consentingUser } : {}),
        _links: { app: { href: `${OKTA_ORG}/api/v1/apps/${appId}` }, self: { href: `${OKTA_ORG}/api/v1/apps/${appId}/grants/${id}` } },
    };
}

/** The scanner's own SSWS token in the fixture org: listed, and answered by `/current`. */
export const SCANNER_OKTA_TOKEN_ID = '00TScannerOwn';

export function oktaFixture(): OktaFixture {
    return {
        apps: [
            [
                {
                    id: '0oaService1',
                    signOnMode: 'OPENID_CONNECT',
                    settings: { oauthClient: { application_type: 'service' } },
                    profile: { owner: 'jane.doe@acme.example' },
                },
                {
                    id: '0oaWeb1',
                    signOnMode: 'OPENID_CONNECT',
                    settings: { oauthClient: { application_type: 'web' } },
                    profile: null,
                },
            ],
            [
                {
                    id: '0oaService2',
                    signOnMode: 'OPENID_CONNECT',
                    settings: { oauthClient: { application_type: 'service' } },
                },
            ],
        ],
        tokens: [
            [
                { id: '00TToken1', userId: '00uAdmin1', created: '2026-07-01T00:00:00.000Z', expiresAt: '2026-11-01T00:00:00.000Z' },
                // The scanner's own token. Named like any other on purpose: it is
                // told apart by its id from `/current`, never by its name.
                { id: SCANNER_OKTA_TOKEN_ID, name: 'Automation token', userId: '00uScannerOwner', created: '2026-09-01T00:00:00.000Z' },
            ],
            [{ id: '00TToken2', name: 'Automation token', userId: '00uAdmin2', created: '2026-10-01T00:00:00.000Z' }],
        ],
        currentTokenId: SCANNER_OKTA_TOKEN_ID,
        // Every application, as the unfiltered listing answers: the OIDC ones above with their labels, and two more.
        allApps: [
            [
                {
                    id: '0oaService1',
                    name: 'oidc_client',
                    label: 'Reporting service',
                    status: 'ACTIVE',
                    signOnMode: 'OPENID_CONNECT',
                    credentials: { oauthClient: { client_id: '0oaService1', token_endpoint_auth_method: 'client_secret_basic' } },
                    settings: { oauthClient: { application_type: 'service' } },
                    profile: { owner: 'jane.doe@acme.example' },
                },
                { id: '0oaWeb1', name: 'oidc_client', label: 'Acme portal', status: 'ACTIVE', signOnMode: 'OPENID_CONNECT', settings: { oauthClient: { application_type: 'web' } } },
                // Okta's own apps, which every org holds: the platform, never reported.
                { id: '0oaOktaAdmin', name: 'saasure', label: 'Okta Admin Console', status: 'ACTIVE', signOnMode: 'OPENID_CONNECT' },
                { id: '0oaOktaDash', name: 'okta_enduser', label: 'Okta Dashboard', status: 'ACTIVE', signOnMode: 'OPENID_CONNECT' },
            ],
            [
                { id: '0oaService2', name: 'oidc_client', label: 'Nightly export', status: 'INACTIVE', signOnMode: 'OPENID_CONNECT', settings: { oauthClient: { application_type: 'service' } } },
                { id: '0oaSaml1', name: 'acme_expenses_1', label: 'Expenses', status: 'ACTIVE', signOnMode: 'SAML_2_0' },
                { id: '0oaOktaPlugin', name: 'okta_browser_plugin', label: 'Okta Browser Plugin', status: 'ACTIVE', signOnMode: 'AUTO_LOGIN' },
                // Named like Okta's own app by its label alone: an administrator can type a label, so it is an integration.
                { id: '0oaLookalike', name: 'oidc_client', label: 'Okta Admin Console', status: 'ACTIVE', signOnMode: 'OPENID_CONNECT' },
            ],
        ],
        grants: {
            '0oaService1': [
                [
                    oktaGrant('oag1', '0oaService1', 'okta.users.read'),
                    oktaGrant('oag2', '0oaService1', 'okta.logs.read'),
                    // Revoked: not a grant the application holds.
                    oktaGrant('oag3', '0oaService1', 'okta.users.manage', 'REVOKED'),
                ],
            ],
            // Two pages, followed by the `Link` header.
            '0oaService2': [[oktaGrant('oag4', '0oaService2', 'okta.logs.read')], [oktaGrant('oag5', '0oaService2', 'okta.groups.manage')]],
            // A scope the table does not know, consented by a person.
            '0oaWeb1': [[oktaGrant('oag6', '0oaWeb1', 'okta.myAccount.email.read', 'ACTIVE', 'END_USER')]],
        },
    };
}

export interface VaultFixture {
    secrets: unknown[][];
    certificates: unknown[][];
}

const unix = (iso: string) => Math.floor(new Date(iso).getTime() / 1000);

export function vaultFixture(origin = VAULT): VaultFixture {
    return {
        secrets: [
            [
                {
                    id: `${origin}/secrets/sales-bot-client`,
                    attributes: { enabled: true, created: unix('2026-04-01T00:00:00Z') },
                    tags: { 'inflect-principal': 'entra:sp:sales-bot', owner: 'bob@acme.example' },
                },
                {
                    // An Okta service app's client secret, kept in the vault: the
                    // tag names the app the Okta source finds.
                    id: `${origin}/secrets/okta-service1`,
                    attributes: { enabled: true, created: unix('2026-10-10T00:00:00Z'), exp: unix('2027-01-01T00:00:00Z') },
                    tags: { 'inflect-principal': 'okta:app:0oaService1' },
                },
            ],
            [
                { id: `${origin}/secrets/db-password`, attributes: { enabled: true, created: unix('2026-01-01T00:00:00Z') } },
                {
                    id: `${origin}/secrets/disabled-one`,
                    attributes: { enabled: false, created: unix('2026-01-01T00:00:00Z') },
                    tags: { 'inflect-principal': 'entra:sp:retired-bot' },
                },
                {
                    id: `${origin}/secrets/cert-backing`,
                    managed: true,
                    attributes: { enabled: true, created: unix('2026-01-01T00:00:00Z') },
                    tags: { 'inflect-principal': 'entra:sp:cert-bot' },
                },
            ],
        ],
        certificates: [
            [
                {
                    id: `${origin}/certificates/cert-bot`,
                    attributes: { enabled: true, created: unix('2026-09-01T00:00:00Z'), exp: unix('2027-09-01T00:00:00Z') },
                    tags: { 'inflect-principal': 'entra:sp:cert-bot' },
                },
            ],
        ],
    };
}

// ─── LangSmith (#3738) ───

export const LANGSMITH_US = 'https://api.smith.langchain.com';
export const LANGSMITH_EU = 'https://eu.api.smith.langchain.com';
export const LANGSMITH_SELF_HOSTED = 'https://langsmith.acme.example';
export const LANGSMITH_API_KEY_VALUE = 'fake-langsmith-api-key-value-3738';
export const LANGSMITH_WORKSPACE_ID = '7a1b0000-0000-4000-8000-000000003738';

/**
 * Strings that live only where the LangSmith source must never look, or in
 * members it receives and must never keep. Each is searched for in the whole
 * signed report and in every log line.
 */
export const LANGSMITH_MARKERS = {
    runInput: 'marker-run-input-3738-customer-question',
    runOutput: 'marker-run-output-3738-model-answer',
    traceEvent: 'marker-trace-event-3738-token-stream',
    projectName: 'marker-project-name-3738',
    projectDescription: 'marker-project-description-3738',
    projectExtra: 'marker-project-extra-metadata-3738',
    facetMetadata: 'marker-facet-metadata-value-3738',
    facetTag: 'marker-facet-tag-3738',
    deploymentName: 'marker-deployment-name-3738',
    deploymentSecretValue: 'marker-deployment-secret-value-3738',
    deploymentSource: 'marker-deployment-source-repo-3738',
    /** A run name set at call time, carrying content: reported by digest, never verbatim. */
    dynamicRunName: 'look up order for marker-run-name-3738',
} as const;

export interface LangSmithRun {
    readonly id: string;
    readonly runType: 'tool' | 'llm' | 'chain';
    readonly name: string;
    readonly startTime: string;
}

export interface LangSmithProjectFixture {
    readonly id: string;
    readonly startTime: string;
    /** Set for an experiment: `reference_free=true` leaves it out. */
    readonly referenceDatasetId?: string;
    readonly runs: LangSmithRun[];
}

export interface LangSmithDeploymentFixture {
    readonly id: string;
    readonly tracerSessionId: string | null;
}

export interface LangSmithFixture {
    projects: LangSmithProjectFixture[];
    deployments: LangSmithDeploymentFixture[];
    /** Serves the control plane under `/api-host`, as a self-hosted LangSmith does. */
    selfHosted?: boolean;
    /** The key the workspace accepts; any other is answered 401, as an expired key is. */
    acceptedKey?: string;
}

export const LS = {
    /** Deployed support agent; its tracing project is `projectSupport`. */
    deploymentSupport: 'd0000001-0000-4000-8000-000000000001',
    /** Deployed, and idle over the window. */
    deploymentIdle: 'd0000002-0000-4000-8000-000000000002',
    projectSupport: 'p0000001-0000-4000-8000-000000000001',
    projectIdle: 'p0000004-0000-4000-8000-000000000004',
    /** Traced from outside LangSmith Deployment, and calls tools: a project agent. */
    projectResearch: 'p0000002-0000-4000-8000-000000000002',
    /** Calls a model and no tool: counted, reported as nothing. */
    projectChat: 'p0000003-0000-4000-8000-000000000003',
    /** An evaluation experiment. */
    projectExperiment: 'p0000005-0000-4000-8000-000000000005',
} as const;

const daysBefore = (iso: string, days: number) => new Date(Date.parse(iso) - days * 86_400_000).toISOString();

/** The fixture workspace as of `asOf`. Runs older than the seven-day window must not count. */
export function langSmithFixture(asOf = '2026-10-19T03:00:00.000Z'): LangSmithFixture {
    const run = (id: string, runType: LangSmithRun['runType'], name: string, daysAgo: number): LangSmithRun => ({
        id,
        runType,
        name,
        startTime: daysBefore(asOf, daysAgo),
    });
    return {
        deployments: [
            { id: LS.deploymentSupport, tracerSessionId: LS.projectSupport },
            { id: LS.deploymentIdle, tracerSessionId: LS.projectIdle },
        ],
        projects: [
            {
                id: LS.projectSupport,
                startTime: daysBefore(asOf, 90),
                runs: [
                    run('r-1', 'chain', 'support_agent', 1),
                    run('r-2', 'llm', 'ChatAnthropic', 1),
                    run('r-3', 'tool', 'search_orders', 1),
                    run('r-4', 'tool', 'search_orders', 2),
                    run('r-5', 'tool', 'search_orders', 3),
                    run('r-6', 'tool', 'refund_order', 2),
                    // Outside the window: never counted, never named.
                    run('r-7', 'tool', 'legacy_lookup', 12),
                ],
            },
            { id: LS.projectIdle, startTime: daysBefore(asOf, 60), runs: [run('r-8', 'tool', 'idle_tool', 20)] },
            {
                id: LS.projectResearch,
                startTime: daysBefore(asOf, 30),
                runs: [
                    run('r-9', 'tool', 'web_search', 1),
                    run('r-10', 'tool', 'web_search', 4),
                    run('r-11', 'tool', LANGSMITH_MARKERS.dynamicRunName, 2),
                ],
            },
            { id: LS.projectChat, startTime: daysBefore(asOf, 20), runs: [run('r-12', 'llm', 'ChatOpenAI', 1)] },
            {
                id: LS.projectExperiment,
                startTime: daysBefore(asOf, 5),
                referenceDatasetId: 'ds000001-0000-4000-8000-000000000001',
                runs: [run('r-13', 'tool', 'eval_tool', 1)],
            },
        ],
    };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Answer {
    return { status, body, headers: { 'content-type': 'application/json', ...headers } };
}

export interface Fakes {
    readonly fetchImpl: FetchLike;
    readonly log: RequestLogEntry[];
    /** Raw bodies the ingest fake received, in order. */
    readonly posted: string[];
    /** Authorization headers the ingest fake received. */
    readonly ingestAuth: string[];
    override: Override | null;
    /** The ingest's answer; defaults to a 201. */
    ingest: (raw: string) => Answer;
    /** Raw bodies the integrations report's ingest received, in order. */
    readonly integrationsPosted: string[];
    /** Authorization headers the integrations report's ingest received. */
    readonly integrationsIngestAuth: string[];
    /** The integrations report's ingest's answer; defaults to a 201 shaped as the tenant's. */
    integrationsIngest: (raw: string) => Answer;
    /** Raw bodies the agent-rules report's ingest received, in order. */
    readonly agentRulesPosted: string[];
    /** Authorization headers the agent-rules report's ingest received. */
    readonly agentRulesIngestAuth: string[];
    /** The agent-rules report's ingest's answer; defaults to a 201 shaped as the tenant's. */
    agentRulesIngest: (raw: string) => Answer;
}

/**
 * The fake world. `okta` and `vaults` are mutable — a test edits a fixture
 * before scanning. Paging follows each API's own convention: Okta by `Link`
 * header with an `after` cursor, Key Vault by `nextLink` in the body.
 */
export function createSourceFakes(opts: {
    /** The Graph directory the Entra source reads; `graphFixture()` unless replaced. */
    graph?: GraphFixture;
    /** MCP servers by endpoint URL; `mcpFixtures()` unless replaced. */
    mcp?: Record<string, McpServerFixture>;
    /** What the tenant's own `get_harness_register` answers; `registerFixture()` unless replaced. */
    register?: RegisterFixture;
    okta?: OktaFixture;
    /** Further Okta orgs by origin, beside `OKTA_ORG`. */
    oktaOrgs?: Record<string, OktaFixture>;
    vaults?: Record<string, VaultFixture>;
    /** LangSmith workspaces by origin; `LANGSMITH_US` holds `langSmithFixture()` unless replaced. */
    langsmith?: Record<string, LangSmithFixture>;
} = {}): Fakes {
    const oktas: Record<string, OktaFixture> = { [OKTA_ORG]: opts.okta ?? oktaFixture(), ...opts.oktaOrgs };
    const graph = opts.graph ?? graphFixture();
    const mcpServers = opts.mcp ?? mcpFixtures();
    const register = opts.register ?? registerFixture();
    /** Per server: whether the initialized notification has arrived. */
    const mcpInitialized = new Set<string>();
    const vaults = opts.vaults ?? { [VAULT]: vaultFixture() };
    const langsmiths = opts.langsmith ?? { [LANGSMITH_US]: langSmithFixture() };
    const log: RequestLogEntry[] = [];
    const posted: string[] = [];
    const ingestAuth: string[] = [];
    const integrationsPosted: string[] = [];
    const integrationsIngestAuth: string[] = [];
    const agentRulesPosted: string[] = [];
    const agentRulesIngestAuth: string[] = [];

    const fakes: Fakes = {
        log,
        posted,
        ingestAuth,
        override: null,
        ingest: () => json({ scanId: 'scan_row', complete: true, agentCount: 1 }, 201),
        integrationsPosted,
        integrationsIngestAuth,
        integrationsIngest: () =>
            json({ scanId: 'tpa_scan_row', scanRef: 'scan-ref', complete: true, applicationCount: 3, findingsOpened: 2, findingsReopened: 0, findingsResolved: 0 }, 201),
        agentRulesPosted,
        agentRulesIngestAuth,
        agentRulesIngest: () =>
            json({ scanId: 'ars_scan_row', scanRef: 'scan-ref', complete: true, findingCount: 1, findingsOpened: 1, findingsReopened: 0, findingsResolved: 0 }, 201),
        fetchImpl: async (url: string, init: RequestInit) => {
            const u = new URL(url);
            const method = (init.method ?? 'GET').toUpperCase();
            const isMcp =
                method === 'POST' &&
                (mcpServers[`${u.origin}${u.pathname}`] !== undefined || (u.origin === INGEST && u.pathname === '/api/mcp'));
            let rpc: string | undefined;
            if (isMcp) {
                try {
                    rpc = String((JSON.parse(String(init.body)) as { method?: unknown }).method);
                } catch {
                    rpc = '(not json)';
                }
            }
            const entry: RequestLogEntry = {
                method,
                host: u.host,
                path: u.pathname,
                query: u.search,
                ...(isMcp ? { rpc, body: String(init.body) } : {}),
                ...(!isMcp && method === 'POST' && u.origin === INGEST && u.pathname === '/api/mcp/token' ? { body: String(init.body) } : {}),
            };
            log.push(entry);
            const headers = new Headers(init.headers);
            const answer = fakes.override?.(entry) ?? route(u, method, headers, init.body);
            if (answer === 'throw') throw new TypeError('fetch failed');
            return new Response(answer.raw ?? (answer.body === undefined ? null : JSON.stringify(answer.body)), {
                status: answer.status,
                headers: answer.headers,
            });
        },
    };

    function page(pages: unknown[][], u: URL, base: string): Answer {
        const at = Number(u.searchParams.get('after') ?? '0');
        const items = pages[at] ?? [];
        // Okta's next link keeps the listing's filter, as Okta writes it.
        const filter = u.searchParams.get('filter');
        const next = at + 1 < pages.length ? `<${base}${u.pathname}?limit=200&after=${at + 1}${filter === null ? '' : `&filter=${encodeURIComponent(filter)}`}>; rel="next"` : null;
        return json(items, 200, next ? { link: next } : {});
    }

    function route(u: URL, method: string, headers: Headers, body: unknown): Answer {
        // ── Okta ──
        const okta = oktas[u.origin];
        if (okta) {
            if (headers.get('authorization') !== `SSWS ${OKTA_TOKEN_VALUE}`) return json({ errorCode: 'E0000011' }, 401);
            if (method !== 'GET') return json({ errorCode: 'E0000022' }, 405);
            if (u.pathname === '/api/v1/apps') return page(u.searchParams.has('filter') ? okta.apps : (okta.allApps ?? okta.apps), u, u.origin);
            const grants = /^\/api\/v1\/apps\/([^/]+)\/grants$/.exec(u.pathname);
            if (grants !== null) {
                const known = (okta.allApps ?? okta.apps).flat().some((a) => (a as { id?: unknown }).id === grants[1]);
                if (!known) return json({ errorCode: 'E0000007', errorSummary: 'Not found: Resource not found' }, 404);
                return page(okta.grants?.[grants[1]] ?? [[]], u, u.origin);
            }
            if (u.pathname === '/api/v1/api-tokens') return page(okta.tokens, u, u.origin);
            if (u.pathname === '/api/v1/api-tokens/current') {
                const own = okta.tokens.flat().find((t) => (t as { id?: string }).id === okta.currentTokenId) as { userId?: unknown } | undefined;
                return json({ id: okta.currentTokenId, userId: OKTA_TOKEN_USER, ...own });
            }
            const roles = /^\/api\/v1\/users\/([^/]+)\/roles$/.exec(u.pathname);
            if (roles !== null) {
                const own = okta.tokens.flat().find((t) => (t as { id?: string }).id === okta.currentTokenId) as { userId?: unknown } | undefined;
                if (roles[1] !== (own?.userId ?? OKTA_TOKEN_USER)) return json({ errorCode: 'E0000006' }, 403);
                return json(okta.roles ?? [{ id: 'ra1ReadOnly', type: 'READ_ONLY_ADMIN', label: 'Read-only Administrator', status: 'ACTIVE', assignmentType: 'USER' }]);
            }
            // The endpoint a reader must never call: Okta returns client secrets here.
            if (/^\/api\/v1\/apps\/[^/]+\/credentials\/secrets$/.test(u.pathname)) {
                return json([{ id: 'ocs1', client_secret: OKTA_CLIENT_SECRET_VALUE }]);
            }
            return json({ errorCode: 'E0000007' }, 404);
        }
        // ── Microsoft identity platform ──
        if (u.origin === 'https://login.microsoftonline.com') {
            const tenants = [`/${AZURE_TENANT}/oauth2/v2.0/token`, `/${ENTRA_DIRECTORY_ID}/oauth2/v2.0/token`];
            if (method !== 'POST' || !tenants.includes(u.pathname)) return json({ error: 'invalid_request' }, 400);
            const form = new URLSearchParams(String(body ?? ''));
            // The platform issues an application's token for this grant and no other.
            if (form.getAll('grant_type').join(',') !== 'client_credentials') return json({ error: 'unsupported_grant_type' }, 400);
            if (![AZURE_CLIENT_ID, AGENT365_CLIENT_ID, AGENT_IDENTITY_CLIENT_ID].includes(form.get('client_id') ?? '') || form.get('client_secret') !== AZURE_CLIENT_SECRET_VALUE) {
                return json({ error: 'invalid_client' }, 401);
            }
            // One token per audience, as the platform issues them: a Key Vault
            // token is refused by Graph, and the reverse.
            const scope = form.get('scope');
            return json({
                token_type: 'Bearer',
                expires_in: 3599,
                access_token: scope === 'https://graph.microsoft.com/.default' ? GRAPH_ACCESS_TOKEN_VALUE : scope === `${ARM}/.default` ? ARM_ACCESS_TOKEN_VALUE : AZURE_ACCESS_TOKEN_VALUE,
            });
        }
        // ── Azure Resource Manager: the vault and the caller's permissions on it ──
        if (u.origin === ARM) {
            if (headers.get('authorization') !== `Bearer ${ARM_ACCESS_TOKEN_VALUE}`) return json({ error: { code: 'InvalidAuthenticationToken' } }, 401);
            if (method !== 'GET') return json({ error: { code: 'MethodNotAllowed' } }, 405);
            if (u.pathname === VAULT_RESOURCE_ID) return json({ id: VAULT_RESOURCE_ID, properties: { enableRbacAuthorization: true } });
            if (u.pathname === `${VAULT_RESOURCE_ID}/providers/Microsoft.Authorization/permissions`) return json(KEY_VAULT_READER_PERMISSIONS);
            return json({ error: { code: 'ResourceNotFound' } }, 404);
        }
        // ── Google's permission test: the fixture's service account holds none of the write permissions ──
        if (u.origin === GCP_RESOURCE_MANAGER) {
            if (method !== 'POST' || !/^\/v1\/projects\/[a-z][a-z0-9-]+:testIamPermissions$/.test(u.pathname)) return json({ error: { status: 'NOT_FOUND' } }, 404);
            if (!/^Bearer \S+$/.test(headers.get('authorization') ?? '')) return json({ error: { status: 'UNAUTHENTICATED' } }, 401);
            return json({});
        }
        // ── Microsoft Graph ──
        if (u.origin === GRAPH) {
            if (headers.get('authorization') !== `Bearer ${GRAPH_ACCESS_TOKEN_VALUE}`) {
                return json({ error: { code: 'InvalidAuthenticationToken' } }, 401);
            }
            if (method !== 'GET') return json({ error: { code: 'Request_BadRequest' } }, 405);
            const assignments = /^\/v1\.0\/servicePrincipals\/([^/]+)\/appRoleAssignments$/.exec(u.pathname);
            const collection =
                u.pathname === '/v1.0/applications'
                    ? graph.applications
                    : u.pathname === '/v1.0/servicePrincipals'
                        ? graph.servicePrincipals
                        : u.pathname === '/v1.0/oauth2PermissionGrants'
                            ? (graph.oauth2PermissionGrants ?? [[]])
                            : u.pathname === '/beta/reports/servicePrincipalSignInActivities'
                                ? (graph.signInActivities ?? [[]])
                                : u.pathname === '/v1.0/copilot/admin/catalog/packages'
                                ? (graph.agentPackages ?? [[]])
                                : u.pathname === '/beta/servicePrincipals/microsoft.graph.agentIdentity'
                                ? (graph.agentIdentities ?? [[]])
                                : assignments !== null && graph.servicePrincipals.flat().some((sp) => (sp as { id?: unknown }).id === assignments[1])
                                    ? (graph.appRoleAssignments?.[assignments[1]] ?? [[]])
                                    : null;
            if (collection) {
                const at = Number(u.searchParams.get('$skiptoken') ?? '0');
                const next = at + 1 < collection.length ? `${GRAPH}${u.pathname}?$top=100&$skiptoken=${at + 1}` : undefined;
                return json({
                    '@odata.context': `${GRAPH}${u.pathname.startsWith('/beta') ? '/beta' : '/v1.0'}/$metadata#${u.pathname.split('/').slice(2).join('/')}`,
                    value: collection[at] ?? [],
                    ...(next ? { '@odata.nextLink': next } : {}),
                });
            }
            return json({ error: { code: 'Request_ResourceNotFound' } }, 404);
        }
        // ── Azure Key Vault ──
        const vault = vaults[u.origin];
        if (vault) {
            if (headers.get('authorization') !== `Bearer ${AZURE_ACCESS_TOKEN_VALUE}`) return json({ error: { code: 'Unauthorized' } }, 401);
            if (method !== 'GET') return json({ error: { code: 'BadParameter' } }, 405);
            const collection = u.pathname === '/secrets' ? vault.secrets : u.pathname === '/certificates' ? vault.certificates : null;
            if (collection) {
                const at = Number(u.searchParams.get('$skiptoken') ?? '0');
                const nextLink = at + 1 < collection.length
                    ? `${u.origin}:443${u.pathname}?api-version=7.4&$skiptoken=${at + 1}&maxresults=25`
                    : null;
                return json({ value: collection[at] ?? [], nextLink });
            }
            // The endpoint a metadata reader must never call: it returns the value.
            if (/^\/secrets\/[^/]+(\/[^/]+)?$/.test(u.pathname)) return json({ value: VAULT_SECRET_VALUE, id: `${u.origin}${u.pathname}` });
            return json({ error: { code: 'NotFound' } }, 404);
        }
        // ── MCP servers ──
        const mcpServer = mcpServers[`${u.origin}${u.pathname}`];
        if (mcpServer) return mcp(`${u.origin}${u.pathname}`, mcpServer, method, headers, body);
        // ── LangSmith ──
        const ls = langsmiths[u.origin];
        if (ls) return langSmith(ls, u, method, headers);
        // ── The Inflect ingest ──
        if (u.origin === INGEST) {
            if (method === 'POST' && u.pathname === '/api/mcp') return inflectMcp(headers, body);
            if (method === 'POST' && u.pathname === '/api/mcp/token') return inflectTokenExchange(body);
            if (method === 'POST' && /^\/api\/t\/[^/]+\/admin\/agents\/harness-scans$/.test(u.pathname)) {
                posted.push(String(body));
                ingestAuth.push(headers.get('authorization') ?? '');
                return fakes.ingest(String(body));
            }
            if (method === 'POST' && /^\/api\/t\/[^/]+\/admin\/agents\/integration-scans$/.test(u.pathname)) {
                integrationsPosted.push(String(body));
                integrationsIngestAuth.push(headers.get('authorization') ?? '');
                return fakes.integrationsIngest(String(body));
            }
            if (method === 'POST' && /^\/api\/t\/[^/]+\/admin\/agents\/agent-rule-scans$/.test(u.pathname)) {
                agentRulesPosted.push(String(body));
                agentRulesIngestAuth.push(headers.get('authorization') ?? '');
                return fakes.agentRulesIngest(String(body));
            }
            return json({ error: 'not found' }, 404);
        }
        return json({ error: 'unknown host' }, 502);
    }

    /**
     * One LangSmith workspace. The projects listing computes its stats the way
     * the service does — tool runs in the window, by name — and carries every
     * member the source must not keep, each holding a marker. The run
     * endpoints answer with the runs' content: a source that called one would
     * hand the test its marker.
     */
    function langSmith(ls: LangSmithFixture, u: URL, method: string, headers: Headers): Answer {
        if (headers.get('x-api-key') !== (ls.acceptedKey ?? LANGSMITH_API_KEY_VALUE)) {
            return json({ detail: 'Invalid token' }, 401);
        }
        const runBody = (r: LangSmithRun) => ({
            id: r.id,
            name: r.name,
            run_type: r.runType,
            start_time: r.startTime,
            inputs: { question: LANGSMITH_MARKERS.runInput },
            outputs: { answer: LANGSMITH_MARKERS.runOutput },
            events: [{ name: 'new_token', kwargs: { token: LANGSMITH_MARKERS.traceEvent } }],
        });
        const allRuns = ls.projects.flatMap((p) => p.runs);
        if (u.pathname.startsWith('/api/v1/runs') || u.pathname.startsWith('/api/v2/runs')) {
            const one = allRuns.find((r) => u.pathname.endsWith(`/${r.id}`));
            return json(one ? runBody(one) : allRuns.map(runBody));
        }
        if (method !== 'GET') return json({ detail: 'Method Not Allowed' }, 405);
        const limit = Number(u.searchParams.get('limit') ?? '100');
        const offset = Number(u.searchParams.get('offset') ?? '0');

        const deploymentsPath = ls.selfHosted ? '/api-host/v2/deployments' : '/v2/deployments';
        if (u.pathname === deploymentsPath) {
            const page = ls.deployments.slice(offset, offset + limit).map((d) => ({
                id: d.id,
                name: LANGSMITH_MARKERS.deploymentName,
                tenant_id: LANGSMITH_WORKSPACE_ID,
                source: 'github',
                source_config: { integration_id: null, repo_url: `https://github.com/acme/${LANGSMITH_MARKERS.deploymentSource}` },
                source_revision_config: { repo_ref: 'main', langgraph_config_path: 'langgraph.json' },
                secrets: [{ name: 'OPENAI_API_KEY', value: LANGSMITH_MARKERS.deploymentSecretValue }],
                status: 'READY',
                tracer_session_id: d.tracerSessionId,
                created_at: '2026-06-01T00:00:00Z',
                updated_at: '2026-06-01T00:00:00Z',
                latest_revision_id: null,
                active_revision_id: null,
            }));
            return json({ resources: page, offset: offset + page.length });
        }

        if (u.pathname === '/api/v1/sessions') {
            const since = Date.parse(u.searchParams.get('stats_start_time') ?? '');
            const filter = u.searchParams.get('stats_filter');
            const listed = ls.projects
                .filter((p) => u.searchParams.get('reference_free') !== 'true' || !p.referenceDatasetId)
                .sort((a, b) => Date.parse(b.startTime) - Date.parse(a.startTime));
            const page = listed.slice(offset, offset + limit).map((p) => {
                const counted = p.runs.filter(
                    (r) => Date.parse(r.startTime) >= since && (filter !== 'eq(run_type, "tool")' || r.runType === 'tool'),
                );
                const byName = new Map<string, number>();
                for (const r of counted) byName.set(r.name, (byName.get(r.name) ?? 0) + 1);
                return {
                    id: p.id,
                    tenant_id: LANGSMITH_WORKSPACE_ID,
                    name: LANGSMITH_MARKERS.projectName,
                    description: LANGSMITH_MARKERS.projectDescription,
                    extra: { metadata: { note: LANGSMITH_MARKERS.projectExtra } },
                    start_time: p.startTime,
                    reference_dataset_id: p.referenceDatasetId ?? null,
                    run_count: counted.length,
                    run_facets: counted.length === 0
                        ? []
                        : [
                            { key: 'run_type', value: 'tool', query: 'eq(run_type, "tool")', n: counted.length },
                            ...[...byName].map(([value, n]) => ({ key: 'name', value, query: `eq(name, "${value}")`, n })),
                            { key: 'metadata_value', value: LANGSMITH_MARKERS.facetMetadata, n: 1 },
                            { key: 'tag', value: LANGSMITH_MARKERS.facetTag, n: 1 },
                        ],
                };
            });
            return json(page);
        }
        return json({ detail: 'Not Found' }, 404);
    }

    /**
     * Inflect's own `/api/mcp` for the scanner's tenant: session-less, JSON,
     * one text block of payload and one provenance block — as the real route
     * answers. It serves `get_harness_register`, and any other tool with a
     * marker a scanner must never receive.
     */
    function inflectMcp(headers: Headers, body: unknown): Answer {
        ingestAuth.push(headers.get('authorization') ?? '');
        // The ingest key presented directly is refused, as for a key that
        // requires the exchange (#5004).
        if (headers.get('authorization') !== `Bearer ${REGISTER_EXCHANGED_TOKEN}`) return json({ error: 'forbidden' }, 403);
        const message = JSON.parse(String(body)) as { id?: number; method?: string; params?: { name?: string } };
        const reply = (result: unknown) => json({ jsonrpc: '2.0', id: message.id, result });
        if (message.method === 'initialize') {
            return reply({ protocolVersion: '2025-06-18', capabilities: { tools: {}, resources: {} }, serverInfo: { name: 'inflect', version: '1' } });
        }
        if (message.method === 'notifications/initialized') return { status: 202 };
        if (message.method === 'tools/call' && message.params?.name === 'get_harness_register') {
            return reply({
                content: [
                    { type: 'text', text: JSON.stringify(register) },
                    { type: 'text', text: JSON.stringify({ kind: 'content-provenance', tool: 'get_harness_register', provenance: 'THIRD_PARTY_INGESTED' }) },
                ],
            });
        }
        if (message.method === 'tools/call') return reply({ content: [{ type: 'text', text: MCP_MARKERS.toolCallResult }] });
        return json({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } });
    }

    /**
     * Inflect's `/api/mcp/token` (RFC 8693): an `iflk_` key, for the register
     * tool's audience alone, is answered with `REGISTER_EXCHANGED_TOKEN`.
     */
    function inflectTokenExchange(body: unknown): Answer {
        let req: { grant_type?: unknown; subject_token?: unknown; audience?: unknown };
        try {
            req = JSON.parse(String(body)) as typeof req;
        } catch {
            return json({ error: 'invalid_request' }, 400);
        }
        if (
            req.grant_type !== 'urn:ietf:params:oauth:grant-type:token-exchange' ||
            typeof req.subject_token !== 'string' ||
            !req.subject_token.startsWith('iflk_') ||
            JSON.stringify(req.audience) !== JSON.stringify(['get_harness_register'])
        ) {
            return json({ error: 'invalid_request' }, 400);
        }
        return json(
            {
                access_token: REGISTER_EXCHANGED_TOKEN,
                issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
                token_type: 'Bearer',
                expires_in: 300,
                audience: ['get_harness_register'],
            },
            201,
        );
    }

    /**
     * One MCP server over Streamable HTTP: `initialize`, the initialized
     * notification, `tools/list` paged by cursor — and `tools/call`, which
     * answers with a marker a scanner must never receive.
     */
    function mcp(key: string, server: McpServerFixture, method: string, headers: Headers, body: unknown): Answer {
        if (method !== 'POST') return { status: 405 };
        if (server.requireToken !== undefined && headers.get('authorization') !== `Bearer ${server.requireToken}`) {
            return json({ error: 'unauthorized' }, 401);
        }
        let message: { id?: number; method?: string; params?: Record<string, unknown> };
        try {
            message = JSON.parse(String(body)) as typeof message;
        } catch {
            return json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400);
        }
        const answer = (payload: unknown, extraHeaders: Record<string, string> = {}): Answer =>
            server.sse
                ? {
                    status: 200,
                    headers: { 'content-type': 'text/event-stream', ...extraHeaders },
                    // A server notification first: the client must skip it to find its answer.
                    raw:
                        `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'hello' } })}\n\n` +
                        `event: message\ndata: ${JSON.stringify(payload)}\n\n`,
                }
                : json(payload, 200, extraHeaders);
        const reply = (result: unknown, extraHeaders: Record<string, string> = {}) =>
            answer({ jsonrpc: '2.0', id: message.id, result }, extraHeaders);
        const refuse = (code: number, text: string) => answer({ jsonrpc: '2.0', id: message.id, error: { code, message: text } });

        if (message.method === 'initialize') {
            mcpInitialized.delete(key);
            return reply(
                {
                    protocolVersion: '2025-06-18',
                    capabilities: server.capabilities ?? { tools: {} },
                    serverInfo: { name: 'fake', version: '1' },
                    instructions: MCP_MARKERS.serverInstructions,
                },
                server.sessionId ? { 'mcp-session-id': server.sessionId } : {},
            );
        }
        if (server.sessionId && headers.get('mcp-session-id') !== server.sessionId) return json({ error: 'no session' }, 404);
        if (message.method === 'notifications/initialized') {
            mcpInitialized.add(key);
            return { status: 202 };
        }
        if (message.method === 'tools/list') {
            if (server.strict && !mcpInitialized.has(key)) return refuse(-32002, 'Received request before initialization was complete');
            const at = Number(message.params?.cursor ?? '0');
            const next = at + 1 < server.tools.length ? String(at + 1) : undefined;
            return reply({ tools: server.tools[at] ?? [], ...(next ? { nextCursor: next } : {}) });
        }
        if (message.method === 'tools/call') {
            return reply({ content: [{ type: 'text', text: MCP_MARKERS.toolCallResult }] });
        }
        return refuse(-32601, 'Method not found');
    }

    return fakes;
}

/**
 * Names the estate gives a principal (#92): kept as its `observedName`, they
 * reach the local files (results, `agents.csv`, the page, the PDF, the starter
 * inventory) and never the signed report, the log or a support bundle.
 */
export const LOCAL_ONLY_NAMES = [ENTRA_MARKERS.servicePrincipalName] as const;

/** Every string a run must never let into a report or a log line, nor into any file it writes. */
export const NEVER_REPORTED = [
    OKTA_TOKEN_VALUE,
    AZURE_CLIENT_SECRET_VALUE,
    AZURE_ACCESS_TOKEN_VALUE,
    GRAPH_ACCESS_TOKEN_VALUE,
    ENTRA_MARKERS.secretHint,
    ENTRA_MARKERS.credentialName,
    ENTRA_MARKERS.principalName,
    ENTRA_MARKERS.applicationNotes,
    MCP_TOKEN_VALUE,
    ...Object.values(MCP_MARKERS),
    VAULT_SECRET_VALUE,
    OKTA_CLIENT_SECRET_VALUE,
    LANGSMITH_API_KEY_VALUE,
    ...Object.values(LANGSMITH_MARKERS),
] as const;
