/**
 * WHAT THIS SCANNER CAN REACH, declared once — and hashed into the report.
 *
 * The contract asks a scanner for the `sha256:` manifest hash of its own tool
 * surface (`scan.scanner.manifestHash`). This scanner calls no MCP tool; its
 * surface is the requests it can make. So the manifest is that list — each
 * source's GET endpoints, the token exchanges, and the two POSTs to the
 * tenant's ingest, one per report — plus the local files the `code` source
 * reads, and the hash is
 * SHA-256 over its canonical JSON, the construction the report's own signature
 * uses.
 *
 * Two things follow. A change to what the scanner can call changes the hash
 * the tenant sees on every scan, so a widened surface cannot ship silently;
 * and the tests hold every request the fakes saw to this list
 * (`isDeclaredRequest`), so the declaration cannot drift from the code either.
 */
import { createHash } from 'crypto';

import { canonicalJson } from '@rodnapamet/scanent-contract/canonical-json';

import { OKTA_READ_PATHS } from './sources/okta';
import { OKTA_CURRENT_TOKEN_PATH, OKTA_USER_ROLES_PATH } from './sources/okta-roles';
import { AZURE_KEY_VAULT_ARM_READ_PATHS, AZURE_KEY_VAULT_COLLECTIONS, AZURE_LOGIN_ORIGIN, AZURE_RESOURCE_MANAGER_ORIGIN } from './sources/azure-key-vault';
import { AGENT365_READ_PATH } from './sources/agent365';
import { ENTRA_AGENT_IDENTITY_READ_PATH } from './sources/entra-agent-identities';
import { ENTRA_READ_PATHS, GRAPH_ORIGIN } from './sources/entra';
import { ENTRA_INTEGRATIONS_READ_PATHS } from './sources/entra-integrations';
import { GITHUB_INTEGRATIONS_READ_PATHS } from './sources/github-integrations';
import { OKTA_INTEGRATIONS_READ_PATHS } from './sources/okta-integrations';
import { GCP_IAM_ORIGIN, GCP_READ_PATHS, GOOGLE_OAUTH_ORIGIN, GOOGLE_TOKEN_PATH } from './sources/gcp-service-accounts';
import { GITHUB_API_ORIGIN, GITHUB_READ_PATHS } from './sources/github-actions';
import { CLIENT_CREDENTIALS_GRANT, GCP_PERMISSION_TEST_PATH, GCP_RESOURCE_MANAGER_ORIGIN, GCP_WRITE_PERMISSIONS, HARNESS_REGISTER_TOOL, JWT_BEARER_GRANT, MCP_MESSAGES, TOKEN_EXCHANGE_GRANT, OPENSHELL_METHODS, OPENSHELL_SERVICE } from './http';
import { INFLECT_MCP_PATH, INFLECT_TOKEN_PATH } from './sources/inflect-register';
import { SKIPPED_DIRECTORIES, SOURCE_EXTENSIONS } from './sources/code/files';
import { LANGSMITH_READ_PATHS } from './sources/langsmith';
import { ALL_SOURCE_KINDS, SCANNER_CONTRACT, SCANNER_OF_SOURCE, SCANNERS } from './scanners';

export const SCANNER_NAME = 'inflect-agent-harness-scanner';
/**
 * Raised with any change to what the scanner reads or reports. 0.2.0: the
 * LangSmith source. 0.3.0: reports under `inflect-agent-harness/2`. 0.4.0: the
 * `code` source, LangChain and LangGraph. 0.5.0: the Entra source. 0.6.0: the
 * MCP source. 0.7.0: the register source. 0.8.0: the GitHub Actions source.
 * 0.9.0: reports under `inflect-agent-harness/3`, and the GCP service-account
 * source.
 * 0.10.0: the OpenShell source — a gRPC gateway read, declared below as
 * its own surface because it is neither a GET nor JSON-RPC over HTTP.
 * 0.11.0: the register read exchanges the ingest key for a token naming the
 * register tool alone, and the register source reports the gate's enforcement
 * as H2 and H3 verdicts. 0.12.0: the egress proof, and the proxy it
 * runs behind. 0.13.0: the grant of each token exchange is declared inside the
 * surface, so the manifest hash covers it; no request changed. Also in
 * 0.13.0: the `code` source reads agents built directly on a model provider's
 * SDK (Anthropic, OpenAI, Gemini, Bedrock), which changes what it reports and
 * no file operation, so the surface and its hash are as they were.
 * 0.14.0: reports under `inflect-agent-harness/4`, with the `code` source's
 * payment-capability fact. The contract id is part of the surface, so the
 * manifest hash moved with it. 0.15.0: the integrations scanner, its contract
 * `scanent-integrations/1` and its Entra, Okta and GitHub readers. The surface
 * is one for the image and names every scanner's requests, so an agents-only
 * run's report carries the new hash too; nothing else in it changed. 0.16.0:
 * the integrations report is posted to the tenant's own ingest for it, a
 * second declared POST beside the agent report's. 0.17.0: the `mcp` source
 * runs the agent-surface rules over each tool definition it reads and the run
 * signs a third report, `scanent-agent-rules/1`, which the `inflect` output
 * posts to its own ingest with its own key, a third declared POST; and the
 * `code` source narrows an Agent SDK agent's tools to
 * what `allowedTools` approves when `dontAsk` makes that the reachable set.
 * 0.18.0: nothing the scanner reads or reports changed. The version moves
 * with the contract package, which gains the probes contract
 * (`scanent-probes/1`, the active flavour's report); the surface names the
 * version, so the manifest hash moved with it. 0.18.1: nothing the scanner
 * reads or reports changed. The image's runtime base moves to the distroless
 * build whose libzstd1 is 1.5.7+dfsg-1+deb13u1 (CVE-2026-124851); the version
 * names the image, so the manifest hash moved with it. 0.19.0: nothing the
 * scanner reads or reports changed. The release is the contract package's,
 * which gains `scanent-probes/2`; the version moved with it, and so did the
 * manifest hash. 0.20.0: a scanner whose key also holds an ML-DSA-65 half
 * signs every report with Ed25519 and ML-DSA-65, under the hybrid id of its
 * kind (harness `/5`, integrations `/2`, agent-rules `/2`). With an Ed25519
 * key alone it writes what 0.19.0 wrote. Nothing it requests changed; the
 * version moved, and so did the manifest hash. 0.20.1: nothing the scanner
 * reads or reports changed. The image's runtime base moves to the distroless
 * build whose libssl3t64 is 3.5.10-1~deb13u1 (nine High OpenSSL CVEs); the
 * version names the image, so the manifest hash moved with it. 0.21.0:
 * `doctor` asks whether each Okta, Key Vault and Google credential can write
 * (the Okta token user's roles, a vault's management-plane permissions, a
 * `testIamPermissions` POST). The requests are `preflightOnly`, so a scan
 * sends none of them, and the POST is a family of its own
 * (`testsPermissions`). The surface gained them, so the manifest hash moved.
 * 0.22.0: the Entra source also selects a service principal's `displayName`,
 * kept with Google's account e-mail and Okta's labels as an agent's observed
 * name in the local files only, never in a report; a run also writes
 * `inventory-starter.csv`. No request was added, but the version names the
 * image, so the manifest hash moved with it.
 * 0.24.1: 0.24.0 again, which was tagged and never released (its release run
 * failed after pushing the images), with pdfkit 0.21.0 writing `report.pdf`.
 * No request was added; the version names the image, so the hash moved.
 * 0.25.0: the Windows zip (Node.js for Windows, the scanner and a launcher
 * that checks the folders' access lists); typed paths judged for the platform
 * the scanner runs on; permission bits not judged on Windows. No request was
 * added; the version names the image, so the hash moved.
 * 0.26.0: the Linux and macOS portable zips, the launcher zip (scripts that
 * run the image with the hardened container line), and `scanent mounts`,
 * which lists the host paths a configuration names and reaches no network.
 * No request was added; the version names the image, so the hash moved.
 * 0.27.0: the Inflect register's agents may carry an `operation` block, the
 * facts the register holds about each agent's operation, which become the
 * nine H4 and H5 verdicts (#86); the register read itself is unchanged. No
 * request was added; the version names the image, so the hash moved.
 * 0.28.0: an integrations row is labelled when the list of applications a
 * vendor publishes to run its AI names it by the vendor's id (#133), and a
 * read-only high-privilege grant is described as one that reads (#132). No
 * request was added and no signed report changed; the version names the
 * image, so the hash moved.
 * 0.29.0: two read-only sources of the agent scanner (scanent #128):
 * `agent365`, the agents a Microsoft 365 tenant's Agent 365 catalogue lists
 * (`GET /v1.0/copilot/admin/catalog/packages`), and `entra-agent-id`, a
 * directory's Entra agent identities (`GET /beta/servicePrincipals/microsoft.graph.agentIdentity`),
 * each after the client-credentials exchange `entra` makes. A report that
 * carries either kind is written under `inflect-agent-harness/6` (`/7` with
 * both keys); every other report keeps `/4`. Two reads and two token
 * exchanges were added, so the hash moved for them as well as the version.
 * 0.29.1: the Windows zip carries the client guide, and the image runs
 * Node 24.24.0. No request was added and no report changed; the version
 * names the image, so the hash moved.
 * 0.29.2: a report printed to a pipe is no longer cut at 64 KiB (the
 * command line exits once stdout and stderr have flushed). No request was
 * added and no report changed; the version names the image, so the hash moved.
 * 0.30.0: the OpenShell gateway source (`runtime`, product `openshell`) reads
 * five declared gRPC methods over mutual TLS, and the egress proxy admits a
 * declared `host:port`. The gateway's surface says `auth: 'mtls'` where it
 * said `scopes`, since a client certificate carries none; the hash moved.
 * 0.31.0: the release also publishes the prober's image, which is no scanner,
 * and the prober writes its results as a PDF. Nothing a scan requests or
 * reports changed; the version names the image, so the hash moved.
 * 0.24.0: `inventory-starter.csv` gains a `summary` column, a line built
 * from what each source already read saying what the agent presumably does,
 * and the inventory reads that column and ignores it. No request was added,
 * but the version names the image, so the manifest hash moved with it.
 * 0.23.0: three commands that read no source of their own: `verify` checks a
 * signed report offline, `share` packs a run as one .zip, and `assess` runs
 * doctor, scan and share in order; `init --draft` writes an access pack with
 * grant and removal scripts for an administrator to run. No request was
 * added, but the version names the image, so the manifest hash moved with it.
 */
export const SCANNER_VERSION = '0.31.0';

/** The ingest route, as `docs/contract.md` (Transport) names it. */
export const INGEST_PATH_TEMPLATE = '/api/t/{tenantSlug}/admin/agents/harness-scans';

/**
 * The integrations report's ingest route, beside the agent report's: the same
 * tenant, the same method and body (the signed report), a key of its own.
 * Declared from 0.16.0.
 */
export const INTEGRATIONS_INGEST_PATH_TEMPLATE = '/api/t/{tenantSlug}/admin/agents/integration-scans';

/**
 * The agent-rules report's ingest route, beside the other two: the same tenant,
 * the same method and body (the signed report), a key of its own. The report is
 * the agent scanner's, made by a run with an `mcp` source.
 */
export const AGENT_RULES_INGEST_PATH_TEMPLATE = '/api/t/{tenantSlug}/admin/agents/agent-rule-scans';

export const SCANNER_SURFACE = {
    name: SCANNER_NAME,
    version: SCANNER_VERSION,
    // One surface for every scanner (`docs/design/scanners.md`, decision 2):
    // which contract each speaks, and which source kinds are its.
    scanners: SCANNERS.map((id) => ({ id, contract: SCANNER_CONTRACT[id], sources: ALL_SOURCE_KINDS.filter((k) => SCANNER_OF_SOURCE[k] === id) })),
    reads: [
        { source: 'entra-sp', product: 'entra', method: 'GET', origin: GRAPH_ORIGIN, paths: [...ENTRA_READ_PATHS] },
        { source: 'okta-app', product: 'okta', method: 'GET', paths: [...OKTA_READ_PATHS] },
        // Templates: `{owner}`, `{repo}` and `{file}` each stand for one path segment.
        { source: 'cicd', product: 'github-actions', method: 'GET', origin: GITHUB_API_ORIGIN, paths: [...GITHUB_READ_PATHS] },
        { source: 'gcp-sa', product: 'gcp-iam', method: 'GET', origin: GCP_IAM_ORIGIN, paths: [...GCP_READ_PATHS] },
        // Microsoft Graph again, on the same origin as `entra-sp`: the Agent 365
        // catalogue, and the cast to agent identities (beta only).
        { source: 'agent365', product: 'agent365', method: 'GET', origin: GRAPH_ORIGIN, paths: [AGENT365_READ_PATH] },
        { source: 'entra-agent-id', product: 'entra-agent-id', method: 'GET', origin: GRAPH_ORIGIN, paths: [ENTRA_AGENT_IDENTITY_READ_PATH] },
        {
            source: 'vault',
            product: 'azure-key-vault',
            method: 'GET',
            paths: AZURE_KEY_VAULT_COLLECTIONS.map((c) => `/${c}`),
        },
        {
            source: 'runtime',
            product: 'langsmith',
            method: 'GET',
            paths: [
                ...new Set([
                    ...Object.values(LANGSMITH_READ_PATHS.cloud),
                    ...Object.values(LANGSMITH_READ_PATHS.selfHosted),
                ]),
            ],
        },
        // The write checks: read by `doctor`'s preflight only, never by a scan.
        // An Okta token's administrator roles (`{user}` is the token's own user,
        // read from `/api/v1/api-tokens/current`), and a vault's authorisation and
        // the application's effective permissions on it, from Azure Resource
        // Manager (each `{…}` is one segment of a configured vault resource id).
        { source: 'okta-app', product: 'okta', method: 'GET', paths: [OKTA_USER_ROLES_PATH], preflightOnly: true },
        {
            source: 'vault',
            product: 'azure-resource-manager',
            method: 'GET',
            origin: AZURE_RESOURCE_MANAGER_ORIGIN,
            paths: [AZURE_KEY_VAULT_ARM_READ_PATHS.vault, AZURE_KEY_VAULT_ARM_READ_PATHS.permissions],
            preflightOnly: true,
        },
        // The integrations scanner. `{id}` is one service principal's object id.
        {
            source: 'entra-integrations',
            product: 'entra-integrations',
            method: 'GET',
            origin: GRAPH_ORIGIN,
            paths: [
                ENTRA_INTEGRATIONS_READ_PATHS.servicePrincipals,
                ENTRA_INTEGRATIONS_READ_PATHS.applications,
                ENTRA_INTEGRATIONS_READ_PATHS.delegatedGrants,
                ENTRA_INTEGRATIONS_READ_PATHS.appRoleAssignments,
                ENTRA_INTEGRATIONS_READ_PATHS.signInActivity,
            ],
        },
        // `{app}` is one application's id. The org's host is configured, on Okta's own domains.
        { source: 'okta-integrations', product: 'okta-integrations', method: 'GET', paths: [OKTA_INTEGRATIONS_READ_PATHS.apps, OKTA_INTEGRATIONS_READ_PATHS.grants] },
        // Its write check, as `okta-app`'s: the token, then its user's roles. `doctor` only.
        { source: 'okta-integrations', product: 'okta-integrations', method: 'GET', paths: [OKTA_CURRENT_TOKEN_PATH, OKTA_USER_ROLES_PATH], preflightOnly: true },
        // `{org}` is the organisation's login. A webhook is read for its host alone.
        {
            source: 'github-integrations',
            product: 'github-integrations',
            method: 'GET',
            origin: GITHUB_API_ORIGIN,
            paths: [GITHUB_INTEGRATIONS_READ_PATHS.installations, GITHUB_INTEGRATIONS_READ_PATHS.hooks],
        },
    ],
    authenticates: [
        // `grant` is what the body may ask the token endpoint for: a request to a
        // declared endpoint with another grant (a password grant, say) is not a
        // declared request. It is inside the surface, so it is in the manifest
        // hash: a scanner that asked for another grant would show another hash.
        { product: 'azure-key-vault', method: 'POST', origin: AZURE_LOGIN_ORIGIN, path: '/{directoryTenantId}/oauth2/v2.0/token', grant: CLIENT_CREDENTIALS_GRANT },
        { product: 'entra', method: 'POST', origin: AZURE_LOGIN_ORIGIN, path: '/{directoryId}/oauth2/v2.0/token', grant: CLIENT_CREDENTIALS_GRANT },
        // The JWT-bearer grant (RFC 7523): an assertion the scanner signed, for a token to read with.
        { product: 'gcp-iam', method: 'POST', origin: GOOGLE_OAUTH_ORIGIN, path: GOOGLE_TOKEN_PATH, grant: JWT_BEARER_GRANT },
        // The integrations scanner's Entra reader asks the same endpoint for the same grant as `entra`.
        { product: 'entra-integrations', method: 'POST', origin: AZURE_LOGIN_ORIGIN, path: '/{directoryId}/oauth2/v2.0/token', grant: CLIENT_CREDENTIALS_GRANT },
        // The two Agent 365 readers ask the same endpoint for the same grant as `entra`.
        { product: 'agent365', method: 'POST', origin: AZURE_LOGIN_ORIGIN, path: '/{directoryId}/oauth2/v2.0/token', grant: CLIENT_CREDENTIALS_GRANT },
        { product: 'entra-agent-id', method: 'POST', origin: AZURE_LOGIN_ORIGIN, path: '/{directoryId}/oauth2/v2.0/token', grant: CLIENT_CREDENTIALS_GRANT },
    ],
    // No request: the `code` source reads local files, and never runs them.
    // Declared all the same, so reading code shows in the manifest hash.
    readsFiles: [
        {
            source: 'code',
            product: 'langchain',
            operations: ['lstat', 'readdir', 'readFile'],
            extensions: [...SOURCE_EXTENSIONS],
            skips: [...SKIPPED_DIRECTORIES],
            followsSymlinks: false,
            executes: false,
        },
    ],
    // An MCP server is the estate's own host, named in its configuration. To
    // it the scanner POSTs these JSON-RPC messages and no other: never
    // `tools/call`. No tool of an estate's server is ever called.
    lists: [{ source: 'mcp', method: 'POST', host: 'configured', jsonRpc: [...MCP_MESSAGES] }],
    // The scanner's own tenant's register: the handshake, then ONE tool call,
    // of ONE named read tool, and of no other tool on any endpoint,
    // on a token exchanged for that one tool. The key goes to the
    // exchange; the MCP endpoint sees only the token.
    readsRegister: [
        {
            source: 'inflect-register',
            method: 'POST',
            path: INFLECT_MCP_PATH,
            jsonRpc: ['initialize', 'notifications/initialized', 'tools/call'],
            tool: HARNESS_REGISTER_TOOL,
            exchange: { method: 'POST', path: INFLECT_TOKEN_PATH, audience: [HARNESS_REGISTER_TOOL] },
        },
    ],
    // The client's own OpenShell gateway, named in its configuration. The
    // gateway speaks gRPC and publishes no REST transcoding, so this is neither
    // a `reads` (GET) nor a `lists` (JSON-RPC) entry: it names the ONE service
    // and the FIVE read RPCs the scanner may call on it, out of the many that
    // service declares. The siblings it must never call — `CreateSandbox`,
    // `ExecSandbox`, `DeleteSandbox`, `AttachSandboxProvider` — sit on the same
    // service, which is why the list is declared rather than assumed, and why
    // the client refuses any other method before it sends.
    //
    // Authenticated by mutual TLS, which carries no scopes: the certificate's
    // OU names a role (`openshell-user`) that may also write. This list, and
    // the client that holds to it, is the only limit, which is why the entry
    // names the authentication rather than a scope. `GetProviderProfile` and
    // `ListSandboxProviders` are reached only when an estate opts in to
    // reading providers, because the listing returns a message whose
    // `credentials` map is marked secret in the proto.
    readsGateway: [
        {
            source: 'runtime',
            product: 'openshell',
            method: 'POST',
            host: 'configured',
            service: OPENSHELL_SERVICE,
            rpcs: [...OPENSHELL_METHODS],
            auth: 'mtls',
        },
    ],
    // Google's permission test, for the `gcp-sa` source's write check, by
    // `doctor` only. A POST by protocol that changes nothing: it asks which of
    // these FIXED permissions the scanner's own identity holds on one project
    // (`{project}`), and the wire can ask nothing else. Google requires no
    // permission to ask it.
    testsPermissions: [
        {
            source: 'gcp-sa',
            product: 'gcp-resource-manager',
            method: 'POST',
            origin: GCP_RESOURCE_MANAGER_ORIGIN,
            path: GCP_PERMISSION_TEST_PATH,
            permissions: [...GCP_WRITE_PERMISSIONS],
            preflightOnly: true,
        },
    ],
    // The three posts: each signed report to its own ingest on the configured
    // tenant. No other path is ever posted to.
    sends: [
        { method: 'POST', path: INGEST_PATH_TEMPLATE, report: 'agents' },
        { method: 'POST', path: INTEGRATIONS_INGEST_PATH_TEMPLATE, report: 'integrations' },
        { method: 'POST', path: AGENT_RULES_INGEST_PATH_TEMPLATE, report: 'agent-rules' },
    ],
    // The egress proof, only when the configuration names a
    // proxy: two CONNECTs to it — the Inflect host, which it must admit, and
    // the configured canary, which it must refuse — and one direct TCP dial to
    // the Inflect host, which must fail. Each is opened and closed; nothing is
    // sent through a tunnel.
    provesEgress: [
        { method: 'CONNECT', via: 'configured proxy', target: '{inflectHost}:443', expect: 200 },
        { method: 'CONNECT', via: 'configured proxy', target: '{canaryHost}:443', expect: 403 },
        { method: 'TCP', via: 'direct', target: '{inflectHost}:443', expect: 'refused' },
    ],
} as const;

type TokenExchangeProduct = (typeof SCANNER_SURFACE.authenticates)[number]['product'];

/**
 * The OAuth grant each `authenticates` entry asks its token endpoint for, by
 * the entry's `product`. It is READ FROM the surface and holds nothing of its
 * own: the grant is declared once, in the entry, where the manifest hash covers
 * it. (Until 0.13.0 it stood beside the surface, and the hash did not.)
 */
export const TOKEN_EXCHANGE_GRANTS: Readonly<Record<TokenExchangeProduct, string>> = Object.fromEntries(
    SCANNER_SURFACE.authenticates.map((entry) => [entry.product, entry.grant]),
) as Record<TokenExchangeProduct, string>;

/**
 * Whether one form body sent to a product's token endpoint is on the declared
 * surface: it names that product's grant, once, and no other.
 */
export function isDeclaredTokenExchange(product: keyof typeof TOKEN_EXCHANGE_GRANTS, body: string): boolean {
    const grants = new URLSearchParams(body).getAll('grant_type');
    return grants.length === 1 && grants[0] === TOKEN_EXCHANGE_GRANTS[product];
}

/**
 * Whether one gRPC call is on the declared surface: the one service, and one of
 * its declared read RPCs. The path form is gRPC's own,
 * `/<package>.<Service>/<Method>`.
 *
 * Held beside `isDeclaredRequest` the way `isDeclaredMcpMessage` is: the
 * request log of every OpenShell test is checked against it, so the declaration
 * cannot drift from the code.
 */
export function isDeclaredGatewayCall(pathname: string): boolean {
    const m = /^\/([A-Za-z0-9_.]+)\/([A-Za-z0-9_]+)$/.exec(pathname);
    if (m === null) return false;
    const [, service, rpc] = m;
    return service === OPENSHELL_SERVICE && (OPENSHELL_METHODS as readonly string[]).includes(rpc);
}

export function scannerManifestHash(): string {
    return `sha256:${createHash('sha256').update(canonicalJson(SCANNER_SURFACE), 'utf8').digest('hex')}`;
}

/**
 * Whether one message to an MCP server is on the declared surface: a JSON-RPC
 * body whose method is one of `MCP_MESSAGES`. The request log of every MCP
 * test is held to this, beside `isDeclaredRequest` for every other request.
 */
export function isDeclaredMcpMessage(body: string): boolean {
    let message: unknown;
    try {
        message = JSON.parse(body);
    } catch {
        return false;
    }
    const method = (message as { method?: unknown } | null)?.method;
    return typeof method === 'string' && (MCP_MESSAGES as readonly string[]).includes(method);
}

/**
 * Whether one message to the scanner's own tenant's `/api/mcp` is on the
 * declared surface: the handshake, or a `tools/call` naming
 * `get_harness_register` and nothing else.
 */
export function isDeclaredRegisterMessage(body: string): boolean {
    let message: { method?: unknown; params?: { name?: unknown } } | null;
    try {
        message = JSON.parse(body) as typeof message;
    } catch {
        return false;
    }
    if (message?.method === 'initialize' || message?.method === 'notifications/initialized') return true;
    return message?.method === 'tools/call' && message.params?.name === HARNESS_REGISTER_TOOL;
}

/**
 * Whether one body sent to the tenant's `/api/mcp/token` is on the declared
 * surface: the token-exchange grant, for an audience of the register tool and
 * nothing else.
 */
export function isDeclaredRegisterExchange(body: string): boolean {
    let message: { grant_type?: unknown; audience?: unknown } | null;
    try {
        message = JSON.parse(body) as typeof message;
    } catch {
        return false;
    }
    const audience = message?.audience;
    return (
        message?.grant_type === TOKEN_EXCHANGE_GRANT &&
        Array.isArray(audience) &&
        audience.length === 1 &&
        audience[0] === HARNESS_REGISTER_TOOL
    );
}

/** Whether `pathname` is `declared`, where a `{name}` segment of `declared` stands for exactly one segment. */
function pathMatches(declared: string, pathname: string): boolean {
    const want = declared.split('/');
    const got = pathname.split('/');
    return want.length === got.length && want.every((seg, i) => (/^\{[A-Za-z]+\}$/.test(seg) ? got[i] !== '' : seg === got[i]));
}

/**
 * Whether one request is on the declared surface: a GET to a declared read
 * path, a token exchange, the register read, a gateway call, or a POST to one
 * of the two ingest routes. The request log of every test is held to this.
 */
/** The permission test's path with its one project segment, as a project id is spelled. */
const GCP_PERMISSION_TEST_PATHNAME = /^\/v1\/projects\/[a-z][a-z0-9-]{4,28}[a-z0-9]:testIamPermissions$/;

/**
 * Whether one body sent to the permission test is on the declared surface: it
 * asks about exactly the declared permissions, in order, and nothing else.
 */
export function isDeclaredPermissionTest(body: string): boolean {
    try {
        const parsed = JSON.parse(body) as unknown;
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
        const keys = Object.keys(parsed);
        const asked = (parsed as { permissions?: unknown }).permissions;
        return keys.length === 1 && keys[0] === 'permissions' && Array.isArray(asked) && JSON.stringify(asked) === JSON.stringify(SCANNER_SURFACE.testsPermissions[0].permissions);
    } catch {
        return false;
    }
}

export function isDeclaredRequest(method: string, url: string): boolean {
    const { origin, pathname } = new URL(url);
    if (method === 'GET') {
        // A read that names its origin (one whose host is fixed by kind) is held to it.
        return SCANNER_SURFACE.reads.some(
            (r) => (r.paths as readonly string[]).some((p) => pathMatches(p, pathname)) && (!('origin' in r) || r.origin === origin),
        );
    }
    if (method !== 'POST') return false;
    if (origin === AZURE_LOGIN_ORIGIN) return /^\/[^/]+\/oauth2\/v2\.0\/token$/.test(pathname);
    if (origin === GOOGLE_OAUTH_ORIGIN) return pathname === GOOGLE_TOKEN_PATH;
    // Google's permission test, on one project; its body is held by `isDeclaredPermissionTest`.
    if (origin === GCP_RESOURCE_MANAGER_ORIGIN) return GCP_PERMISSION_TEST_PATHNAME.test(pathname);
    // The register read posts to the tenant's `/api/mcp`; its messages are held
    // by `isDeclaredRegisterMessage`.
    if (pathname === INFLECT_MCP_PATH) return true;
    // The register token's exchange, on the same tenant's origin; its body is
    // held by `isDeclaredRegisterExchange`.
    if (pathname === INFLECT_TOKEN_PATH) return true;
    // A gRPC call to the client's gateway: the service and RPC decide, not the
    // host, which the estate configures.
    if (isDeclaredGatewayCall(pathname)) return true;
    // The two ingest posts, and no third path: each declared route with one tenant segment.
    return SCANNER_SURFACE.sends.some((send) => send.method === method && pathMatches(send.path, pathname));
}
