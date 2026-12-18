/**
 * THE ACCESS EACH SOURCE NEEDS — one table per source, in one place.
 *
 * The wizard prints these for the sources an operator chose, `doctor` quotes
 * the grant when a read is refused, and `docs/access.md` is rendered from the
 * same object (`renderAccessMarkdown`; a test compares it with the committed
 * file), so the three cannot disagree.
 *
 * Every grant here is READ-ONLY, and each table says what must NOT be
 * granted: the scanner has no use for a write permission and should not be
 * handed one.
 */
import { inflectPosts, type ScannerConfig } from '../config';
import { egressAllowEntries, hostsFor } from '../hosts';
import { SCANNER_OF_SOURCE, SCANNER_TITLE, SCANNERS, type ScannerSourceKind } from '../scanners';
import { ENTRA_INTEGRATIONS_REQUIRED_ROLES, ENTRA_SIGN_IN_ROLE } from '../sources/entra-integrations';

/** What an access table is for: a source, or the integrations report's ingest key, which is no source's. */
export type AccessKind = ScannerSourceKind | 'inflect-integrations' | 'inflect-agent-rules';

export interface AccessEntry {
    readonly kind: AccessKind;
    readonly title: string;
    /** The role or scope, exactly as the product names it. */
    readonly grant: string;
    /** The steps to create it. */
    readonly where: readonly string[];
    /** What it lets the scanner read. */
    readonly reads: readonly string[];
    /** What must not be granted. */
    readonly notNeeded: readonly string[];
    /** The variable the credential goes in, by its default name. */
    readonly credential: string;
    /** The credential is a file with line breaks: it is given as `<credential>_FILE=/path`, never as a value. */
    readonly asFile?: true;
    /** What this grant does NOT let the scanner see, where the product's own rules make the read narrower than its name. */
    readonly limits?: readonly string[];
    /** The hosts it reaches, in words, for the document. A configuration's real hosts come from `hostsFor`. */
    readonly hostsNote: string;
}

/** One source's table for one configuration: the entry, and the hosts that configuration reaches for it. */
export interface AccessTable extends AccessEntry {
    /** Each host as `EGRESS_ALLOW` names it: bare on 443, `host:port` on any other port. */
    readonly hosts: readonly string[];
}

/** The order the wizard asks about sources in, and the order the tables print in. */
export const GUIDE_ORDER: readonly ScannerSourceKind[] = [
    'entra-sp',
    'vault',
    'okta-app',
    'cicd',
    'gcp-sa',
    'runtime',
    'mcp',
    'code',
    'agent365',
    'entra-agent-id',
    'inflect-register',
    'entra-integrations',
    'okta-integrations',
    'github-integrations',
];

export const ACCESS_GUIDE: Readonly<Record<ScannerSourceKind, AccessEntry>> = Object.freeze({
    'entra-sp': {
        kind: 'entra-sp',
        title: 'Microsoft Entra ID (service principals and app registrations)',
        grant: 'Microsoft Graph application permission Application.Read.All, with admin consent',
        where: [
            'Entra admin centre: App registrations, New registration.',
            'API permissions: Add a permission, Microsoft Graph, Application permissions, Application.Read.All.',
            'Grant admin consent.',
            'Certificates and secrets: New client secret.',
        ],
        reads: ['Application registrations and service principals', 'Their credential metadata (ids and dates) and their owners'],
        notNeeded: [
            'Any ReadWrite permission',
            'Directory.* permissions, unless the same application also reads for `entra-integrations`, which needs Directory.Read.All',
            'Any delegated permission',
            'Any directory role',
        ],
        credential: 'ENTRA_CLIENT_SECRET',
        hostsNote: 'login.microsoftonline.com, graph.microsoft.com',
    },
    agent365: {
        kind: 'agent365',
        title: 'Microsoft Agent 365 (the agents its catalogue lists)',
        grant: 'Microsoft Graph application permission CopilotPackages.Read.All, with admin consent. The tenant needs a Microsoft Agent 365 licence',
        where: [
            'Entra admin centre: App registrations: the application `entra-sp` reads with, or a new registration.',
            'API permissions: Add a permission, Microsoft Graph, Application permissions, CopilotPackages.Read.All.',
            'Grant admin consent.',
            'Certificates and secrets: New client secret, if the application has none yet.',
        ],
        reads: [
            'The agents the Agent 365 catalogue lists: each one\'s id, name, type, publisher, whether it is blocked, whom it is deployed to, and the Entra agent identity it runs as',
        ],
        limits: [
            'Without a Microsoft Agent 365 licence, Graph refuses the read, and the source is reported incomplete. The `entra-agent-id` source is read on its own, so agent identities are still read in full.',
        ],
        notNeeded: ['CopilotPackages.ReadWrite.All', 'Any ReadWrite permission', 'Any delegated permission', 'Any directory role'],
        credential: 'ENTRA_CLIENT_SECRET',
        hostsNote: 'login.microsoftonline.com, graph.microsoft.com',
    },
    'entra-agent-id': {
        kind: 'entra-agent-id',
        title: 'Microsoft Entra agent identities',
        grant: 'Microsoft Graph application permission AgentIdentity.Read.All, with admin consent',
        where: [
            'Entra admin centre: App registrations: the application `entra-sp` reads with, or a new registration.',
            'API permissions: Add a permission, Microsoft Graph, Application permissions, AgentIdentity.Read.All.',
            'Grant admin consent.',
            'Certificates and secrets: New client secret, if the application has none yet.',
        ],
        reads: ['The agent identities in the directory: each one\'s id, name, blueprint and whether it is enabled'],
        limits: [
            "Graph serves agent identities on its beta endpoint only, which Microsoft may change. The read is held to the listing's shape, and a changed answer is reported as an incomplete source, never as no agent identities.",
        ],
        notNeeded: ['AgentIdentity.ReadWrite.All', 'Any ReadWrite permission', 'Any delegated permission', 'Any directory role'],
        credential: 'ENTRA_CLIENT_SECRET',
        hostsNote: 'login.microsoftonline.com, graph.microsoft.com',
    },
    vault: {
        kind: 'vault',
        title: 'Azure Key Vault (credential metadata)',
        grant: 'Key Vault Reader on each listed vault (RBAC vaults). For a vault on access policies: List on secrets and List on certificates, and nothing else',
        where: [
            "Each vault: Access control (IAM), Add role assignment, Key Vault Reader, to the application's service principal.",
            "Optional, so that `scanent doctor` can show the application cannot write: put each vault's resource id (its Properties, Resource ID) in `vaultResourceIds`. Key Vault Reader already lets the application read its own permissions on the vault; nothing more is granted for it.",
        ],
        reads: [
            'Names, tags and dates of secrets and certificates',
            "For `doctor` only, for a vault named in `vaultResourceIds`: how the vault is authorised, and the application's own permissions on it (Azure Resource Manager)",
        ],
        notNeeded: ['Key Vault Secrets User', 'Key Vault Administrator', 'Get on secrets: each of these reads or changes secret values'],
        credential: 'AZURE_CLIENT_SECRET',
        hostsNote: "login.microsoftonline.com, and each vault's host; management.azure.com for doctor, when vaultResourceIds is set",
    },
    'okta-app': {
        kind: 'okta-app',
        title: 'Okta (service apps and API tokens)',
        grant: 'An SSWS API token created by a user holding the Read-only Administrator role only',
        where: [
            'Okta admin console: Security, Administrators: assign Read-only Administrator to a dedicated user.',
            'Signed in as that user: Security, API, Tokens, Create token.',
        ],
        reads: [
            'Service apps',
            'API token metadata, as far as the role shows it (see the limit)',
            "The token's own id",
            "For `doctor` only: the administrator roles of the token's user, to show the token cannot write",
        ],
        limits: [
            "Okta's role table lets a Read-only Administrator view API tokens of its own user only. With this grant the scan sees every service app, and of API tokens only those of the token's own user: other users' API tokens are not seen, and the report does not say they are absent.",
            'Seeing every API token takes Super Administrator or Org Administrator. Both can write, so this guide does not ask for them; list API tokens in Security, API, Tokens by hand instead.',
            "This is from Okta's documentation and has not been confirmed against a live org.",
        ],
        notNeeded: ['Super Administrator', 'Org Administrator', 'App Administrator', 'API Access Management Administrator'],
        credential: 'OKTA_API_TOKEN',
        hostsNote: "the Okta org's host",
    },
    cicd: {
        kind: 'cicd',
        title: 'GitHub Actions (workflows and secret names)',
        grant: 'A fine-grained personal access token (or a GitHub App installation) limited to the listed repositories, with Contents: Read-only and Secrets: Read-only. Metadata: Read-only is added by GitHub',
        where: [
            'GitHub: Settings, Developer settings, Personal access tokens, Fine-grained tokens, Generate new token.',
            'Repository access: Only select repositories.',
            'Repository permissions: Contents: Read-only, Secrets: Read-only.',
        ],
        reads: ['Workflow files on the default branch', 'The names of Actions secrets, never a value'],
        notNeeded: ['Any Read and write permission', 'Actions', 'Administration', 'Workflows', 'A classic token with the repo scope'],
        credential: 'GITHUB_READ_TOKEN',
        hostsNote: 'api.github.com',
    },
    'gcp-sa': {
        kind: 'gcp-sa',
        title: 'Google Cloud (service accounts and their keys)',
        grant: 'roles/iam.serviceAccountViewer on each listed project, held by a dedicated service account; one JSON key for that account',
        where: [
            'Google Cloud console: IAM and admin, Service accounts, Create service account.',
            'IAM: Grant access on each project, role Service Account Viewer.',
            'The service account: Keys, Add key, JSON.',
            "For `scanent doctor` to show the account cannot write: the Cloud Resource Manager API enabled in the service account's own project (APIs and services). Google asks no permission for the check; without the API, doctor says it could not tell.",
        ],
        reads: [
            'Service accounts',
            'The metadata of their user-managed keys',
            'For `doctor` only: which of a fixed list of write permissions the account holds on each project (Google\'s permission test)',
        ],
        notNeeded: [
            'roles/iam.serviceAccountAdmin',
            'roles/iam.serviceAccountKeyAdmin',
            'roles/iam.serviceAccountUser',
            'roles/iam.serviceAccountTokenCreator',
            'Editor',
            'Owner',
        ],
        credential: 'GCP_SCANNER_KEY',
        asFile: true,
        hostsNote: 'oauth2.googleapis.com, iam.googleapis.com; cloudresourcemanager.googleapis.com for doctor',
    },
    runtime: {
        kind: 'runtime',
        title: 'LangSmith (tracing projects and deployments)',
        grant: 'A service key holding the workspace Viewer role',
        where: ['LangSmith: Settings, API keys, Create API key, Service key, role Viewer.'],
        reads: ['Tracing projects and their aggregate tool statistics', 'Deployments, only when readDeployments is set'],
        notNeeded: ['The Editor or Admin role', 'A personal access token of an administrator'],
        credential: 'LANGSMITH_API_KEY',
        hostsNote: 'api.smith.langchain.com or eu.api.smith.langchain.com, or the self-hosted host',
    },
    mcp: {
        kind: 'mcp',
        title: 'MCP servers (tool listings)',
        grant: 'Per server, a token that can list tools and nothing else; none when the server takes none',
        where: ["The server's own administration."],
        reads: ['Tool names and annotations', 'Tool definitions, kept as hashes'],
        notNeeded: ['Any scope that lets the token call a tool'],
        credential: 'MCP_<LABEL>_TOKEN',
        hostsNote: "each server's host",
    },
    code: {
        kind: 'code',
        title: 'Agent code (local directories)',
        grant: 'Read access to the listed directories for the user the scanner runs as',
        where: ['The file system, or the read-only mount the directories are given to the container as.'],
        reads: ['Python, JavaScript and TypeScript files under the roots. Nothing is run.'],
        notNeeded: ['Write access: mount the roots read-only'],
        credential: '(none)',
        hostsNote: 'none',
    },
    'inflect-register': {
        kind: 'inflect-register',
        title: 'An Inflect tenant (posting the agent report, and reading its agent register)',
        grant: 'An API key bound to the scanner agent with the admin:harness_ingest scope, plus mcp:read when the register is read',
        where: ["The Inflect tenant's API keys page."],
        reads: ["The tenant's agent register, through one tool, when the register is read"],
        notNeeded: ['Any other scope'],
        credential: 'INFLECT_INGEST_KEY',
        hostsNote: "the tenant's host",
    },
    'entra-integrations': {
        kind: 'entra-integrations',
        title: 'Microsoft Entra ID (applications and what they were granted)',
        grant: `Microsoft Graph application permissions ${ENTRA_INTEGRATIONS_REQUIRED_ROLES.join(' and ')}, with admin consent; ${ENTRA_SIGN_IN_ROLE} as well only when readSignInActivity is set`,
        where: [
            'Entra admin centre: App registrations, New registration (or the application the entra-sp source already uses).',
            `API permissions: Add a permission, Microsoft Graph, Application permissions, ${ENTRA_INTEGRATIONS_REQUIRED_ROLES.join(', ')}.`,
            `For the last sign-in of each application, also ${ENTRA_SIGN_IN_ROLE}.`,
            'Grant admin consent.',
            'Certificates and secrets: New client secret.',
        ],
        reads: [
            'Service principals of applications, with their verified publisher, owners and credential metadata',
            "The owners of this directory's own app registrations",
            'Delegated grants: their scopes, consent type and how many people each was made for, never who',
            'Application permissions: the app roles assigned to each application',
            'Each application\'s last sign-in, to the day, only when readSignInActivity is set',
        ],
        limits: [
            'Sign-in activity is a beta report of Microsoft Graph and needs a licence that records it (Microsoft Entra ID P1 or P2). Without it, or without AuditLog.Read.All, the read is refused and no application is concluded unused.',
            "Graph returns at most 20 owners of an application. An application's owners in the directory that registered it are not visible from another directory.",
        ],
        notNeeded: ['Any ReadWrite permission', 'Any delegated permission', 'Any directory role', 'AuditLog.Read.All, unless readSignInActivity is set'],
        credential: 'ENTRA_INTEGRATIONS_CLIENT_SECRET',
        hostsNote: 'login.microsoftonline.com, graph.microsoft.com',
    },
    'okta-integrations': {
        kind: 'okta-integrations',
        title: 'Okta (applications and the Okta API scopes granted to them)',
        grant: 'An SSWS API token created by a user holding the Read-only Administrator role only. It may be the token the okta-app source uses',
        where: [
            'Okta admin console: Security, Administrators: assign Read-only Administrator to a dedicated user.',
            'Signed in as that user: Security, API, Tokens, Create token.',
        ],
        reads: [
            "Every application of the org except Okta's own (the Admin Console, the End-User Dashboard, the Browser Plugin): its id, label, status and sign-on mode (GET /api/v1/apps)",
            'The Okta API scopes consented to each application, never who consented (GET /api/v1/apps/{appId}/grants)',
            "For `doctor` only: the token's own user and that user's administrator roles, to show the token cannot write (GET /api/v1/api-tokens/current, GET /api/v1/users/{userId}/roles)",
        ],
        limits: [
            "Okta's application object records no owner, no publisher verification and no time of last use, so the three findings that need them are not concluded for Okta, and the results say so. Last use is only in the System Log, which this source does not read.",
            'It reads consent grants of Okta API scopes. Scopes of a custom authorization server, and the people and groups assigned to an application, are not read.',
        ],
        notNeeded: ['Super Administrator', 'Org Administrator', 'App Administrator', 'API Access Management Administrator'],
        credential: 'OKTA_API_TOKEN',
        hostsNote: "the Okta org's host",
    },
    'github-integrations': {
        kind: 'github-integrations',
        title: 'GitHub (an organisation\'s app installations and webhooks)',
        grant: "A fine-grained personal access token whose resource owner is the organisation, with the organisation permissions Administration: Read-only and Webhooks: Read-only, created by an organisation owner",
        where: [
            'Signed in as an owner of the organisation: Settings, Developer settings, Personal access tokens, Fine-grained tokens, Generate new token.',
            'Resource owner: the organisation. Repository access: Public repositories (read-only); no repository is needed.',
            'Organization permissions: Administration: Read-only, Webhooks: Read-only.',
            'If the organisation requires approval of fine-grained tokens, approve it in the organisation\'s settings.',
        ],
        reads: [
            "The organisation's GitHub App installations: each app's slug and id, its permissions, its repository selection, its events and whether it is suspended (GET /orgs/{org}/installations)",
            "The organisation's webhooks: each one's target HOST, events, active state and creation date; never its URL or secret (GET /orgs/{org}/hooks)",
        ],
        limits: [
            'GitHub answers both endpoints only for a token of an organisation owner.',
            "The installation response names no owner of an installation, no publisher verification and no last use, so the three findings that need them are not concluded for GitHub, and the results say so.",
            'OAuth apps authorised by members, and repository webhooks, are not read.',
        ],
        notNeeded: [
            'Any Read and write permission',
            'Any repository permission',
            'Members, or any organisation permission other than the two above',
            'A classic token: listing webhooks takes admin:org_hook, which can also change them',
        ],
        credential: 'GITHUB_INTEGRATIONS_TOKEN',
        hostsNote: 'api.github.com',
    },
});

/**
 * The integrations report's ingest key: not a source, the `inflect` output's
 * second key. It posts that report and reads nothing. Listed after the
 * integrations scanner's sources, in `docs/access.md` and by `init`.
 */
export const INFLECT_INTEGRATIONS_ACCESS: AccessEntry = Object.freeze({
    kind: 'inflect-integrations',
    title: 'An Inflect tenant (posting the integrations report)',
    grant: 'A second API key bound to the scanner agent, with the admin:integrations_ingest scope and no other',
    where: [
        "The Inflect tenant's API keys page: a key of its own, not the key that posts the agent report.",
        'Name its variable in the configuration as inflect.integrationsApiKeyEnv. Without it the integrations report is not posted, and the log says so.',
    ],
    reads: ['Nothing: it posts the signed integrations report, and is used for no other request'],
    notNeeded: ['admin:harness_ingest, mcp:read or any other scope', 'The agent report\'s key: a key minted for one report does not post the other'],
    credential: 'INFLECT_INTEGRATIONS_KEY',
    hostsNote: "the tenant's host",
});

/**
 * The agent-rules report's ingest key: not a source, the `inflect` output's
 * third key. It posts that report and reads nothing. Listed after the agent
 * scanner's sources, whose `mcp` source makes the report.
 */
export const INFLECT_AGENT_RULES_ACCESS: AccessEntry = Object.freeze({
    kind: 'inflect-agent-rules',
    title: 'An Inflect tenant (posting the agent-rules report)',
    grant: 'A third API key bound to the scanner agent, with the admin:agent_rules_ingest scope and no other',
    where: [
        "The Inflect tenant's API keys page: a key of its own, not a key that posts another report.",
        'Name its variable in the configuration as inflect.agentRulesApiKeyEnv. Without it the agent-rules report is not posted, and the log says so.',
    ],
    reads: ['Nothing: it posts the signed agent-rules report, and is used for no other request'],
    notNeeded: ['admin:harness_ingest, admin:integrations_ingest, mcp:read or any other scope', "Another report's key: a key minted for one report does not post another"],
    credential: 'INFLECT_AGENT_RULES_KEY',
    hostsNote: "the tenant's host",
});

/**
 * The `runtime` source when its product is OpenShell. One kind, two products:
 * the configuration names one of them, and its table is this one or
 * `ACCESS_GUIDE.runtime` accordingly.
 */
export const OPENSHELL_ACCESS: AccessEntry = Object.freeze({
    kind: 'runtime',
    title: 'NVIDIA OpenShell (the gateway\'s sandboxes)',
    grant: 'A client certificate the gateway\'s CA signs, with OU=openshell-user',
    where: [
        'On the machine the scanner runs on, make the key and a signing request; the key never leaves that machine: openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout openshell-client.key -out openshell-client.csr -subj "/CN=<a name for the scanner>/OU=openshell-user"',
        'Keep the key readable by the scanner\'s user alone: chmod 0400 openshell-client.key.',
        'Send only the signing request to the gateway\'s administrator, who signs it with the gateway\'s client CA and returns the certificate, with the CA certificate.',
        'Name the three files in the configuration: keyFile, certFile, caFile.',
    ],
    reads: [
        'The sandboxes in the workspaces the certificate may read: each one\'s policy reduced to a digest and the facts a verdict needs, and whether the runtime has loaded it',
        'Each sandbox\'s attached providers, by name only, when readProviders is set',
    ],
    notNeeded: ['OU=operator, which can read credential values', 'Any change at the gateway: the scanner creates, runs and changes nothing'],
    limits: [
        'An openshell-user certificate carries no scopes, and its role may also write. The scanner\'s own request list (five read calls) is the only limit on what it sends.',
    ],
    credential: '(three files: keyFile, certFile, caFile)',
    hostsNote: 'the gateway you configure, on its own port',
});

/** The variable an operator sets for an entry's credential: its name, or the `_FILE` form for a credential that is a file. */
export function credentialVariable(entry: AccessEntry): string {
    return entry.asFile === true ? `${entry.credential}_FILE` : entry.credential;
}

const FILE_NOTE = (entry: AccessEntry): string => `a key file: set ${entry.credential}_FILE to its path`;

/** The access tables for the sources one configuration has, in guide order, each with the hosts that configuration reaches. */
export function accessTablesFor(config: ScannerConfig): AccessTable[] {
    const entries = hostsFor(config);
    const kinds = new Set<ScannerSourceKind>(config.sources.map((s) => s.kind));
    // The agent report's ingest uses the same key as the register read.
    if (config.inflect?.apiKeyEnv !== undefined) kinds.add('inflect-register');
    const openShell = config.sources.some((x) => x.kind === 'runtime' && x.product === 'openshell');
    const tables: AccessTable[] = GUIDE_ORDER.filter((k) => kinds.has(k)).map((kind) => ({
        ...(kind === 'runtime' && openShell ? OPENSHELL_ACCESS : ACCESS_GUIDE[kind]),
        hosts: egressAllowEntries(entries.filter((e) => e.source === kind || (kind === 'inflect-register' && e.source === 'inflect' && e.scanner === 'agents'))),
    }));
    // The agent-rules report's own key, after the agent scanner's sources, when this configuration posts that report.
    if (inflectPosts(config).agentRules) {
        tables.push({ ...INFLECT_AGENT_RULES_ACCESS, credential: config.inflect?.agentRulesApiKeyEnv ?? INFLECT_AGENT_RULES_ACCESS.credential, hosts: egressAllowEntries(entries.filter((e) => e.source === 'inflect' && e.scanner === 'agents')) });
    }
    // The integrations report's own key, last, when this configuration posts that report.
    if (inflectPosts(config).integrations) {
        tables.push({ ...INFLECT_INTEGRATIONS_ACCESS, credential: config.inflect?.integrationsApiKeyEnv ?? INFLECT_INTEGRATIONS_ACCESS.credential, hosts: egressAllowEntries(entries.filter((e) => e.source === 'inflect' && e.scanner === 'integrations')) });
    }
    return tables;
}

/** One table as plain text, for the terminal. */
export function renderAccessText(table: AccessTable): string {
    const list = (items: readonly string[]) => items.map((i) => `      - ${i}\n`).join('');
    return (
        `${table.title}  [${table.kind}]\n` +
        `    Grant:       ${table.grant}\n` +
        `    Create it:\n${list(table.where)}` +
        `    It reads:\n${list(table.reads)}` +
        `    Do not grant:\n${list(table.notNeeded)}` +
        (table.limits === undefined ? '' : `    Limits:\n${list(table.limits)}`) +
        `    Credential:  ${table.credential}${table.asFile === true ? ` (${FILE_NOTE(table)})` : ''}\n` +
        `    Hosts:       ${table.hosts.length === 0 ? 'none' : table.hosts.map((h) => (h.includes(':') ? h : `${h}:443`)).join(', ')}\n`
    );
}

const cell = (text: string) => text.replace(/\|/g, '\\|');

/** `docs/access.md`, whole. Rendered from `ACCESS_GUIDE`; never edited by hand. */
export function renderAccessMarkdown(): string {
    const lines: string[] = [
        '# Access the scanner needs',
        '',
        '<!-- Generated by `npm run docs:access` from packages/scanner/src/init/access-guide.ts. Do not edit by hand. -->',
        '',
        'scanent reads and never writes. Each source needs one read-only grant, listed here with where to',
        'create it, what it lets the scanner read, and what must not be granted. `scanent init` prints the',
        'tables for the sources you choose, and `scanent doctor` checks them.',
        '',
        'No credential value goes in the configuration. Each goes in the environment variable named below,',
        'or in a file named by that variable with `_FILE` appended (`NAME_FILE=/path`). A credential that is',
        'itself a file with line breaks is given only in the `_FILE` form.',
        '',
        'The sources are grouped by the scanner that reads them. One configuration may hold sources of',
        'both; a product read by both (Microsoft Entra ID) is two sources, which may use one application.',
        '',
        '| Scanner | Source | Grant | Credential | Hosts (port 443 unless named) |',
        '|---|---|---|---|---|',
        ...GUIDE_ORDER.flatMap((k): (readonly [ScannerSourceKind, AccessEntry])[] => (k === 'runtime' ? [[k, ACCESS_GUIDE[k]], [k, OPENSHELL_ACCESS]] : [[k, ACCESS_GUIDE[k]]])).map(([k, e]) => {
            return `| ${SCANNER_OF_SOURCE[k]} | \`${e.kind}\` | ${cell(e.grant)} | \`${e.credential}\`${e.asFile === true ? ` (${FILE_NOTE(e)})` : ''} | ${cell(e.hostsNote)} |`;
        }),
        '',
    ];
    for (const scanner of SCANNERS) {
        lines.push(`## ${SCANNER_TITLE[scanner]}`, '');
        for (const k of GUIDE_ORDER.filter((kind) => SCANNER_OF_SOURCE[kind] === scanner)) {
            pushEntry(ACCESS_GUIDE[k]);
            if (k === 'runtime') pushEntry(OPENSHELL_ACCESS);
        }
        // The integrations report's ingest key is no source's: it follows that scanner's sources.
        if (scanner === 'agents') pushEntry(INFLECT_AGENT_RULES_ACCESS);
        if (scanner === 'integrations') pushEntry(INFLECT_INTEGRATIONS_ACCESS);
    }
    return `${lines.join('\n')}`;

    function pushEntry(e: AccessEntry): void {
        const what =
            e.kind === 'inflect-integrations'
                ? 'Not a source: the `inflect` output\'s second key.'
                : e.kind === 'inflect-agent-rules'
                  ? 'Not a source: the `inflect` output\'s third key, for the report the `mcp` source makes.'
                  : `Source kind: \`${e.kind}\`.`;
        lines.push(`### ${e.title}`, '', `${what} Credential: \`${e.credential}\`${e.asFile === true ? ` (${FILE_NOTE(e)})` : ''}. Hosts: ${e.hostsNote}.`, '', `**Grant.** ${e.grant}.`, '');
        lines.push('**Where it is created.**', '', ...e.where.map((w, i) => `${i + 1}. ${w}`), '');
        lines.push('**Lets the scanner read.**', '', ...e.reads.map((r) => `- ${r}`), '');
        if (e.limits !== undefined) lines.push('**What this grant does not show.**', '', ...e.limits.map((l) => `- ${l}`), '');
        lines.push('**Not needed, and must not be granted.**', '', ...e.notNeeded.map((n) => `- ${n}`), '');
    }
}
