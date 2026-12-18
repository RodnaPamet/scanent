/**
 * THE ACCESS PACK — everything the client's administrators need, written on
 * the day the scope is agreed, before any access exists.
 *
 * `scanent init --draft` takes the scoping answers, with the ids that only
 * exist once access is granted (an Entra application's client id) left out,
 * and writes `access/` beside the draft answers:
 *
 *   README.md              who does what, in order, and what each sends back
 *   <group>-request.md     one request per administrator, with this estate's identifiers
 *   <group>-grant.sh/.ps1  where the product has a CLI or an API: creates exactly that access
 *   <group>-remove.sh/.ps1 removes it again, from the record the grant wrote
 *   firewall-hosts.txt     the hosts the scanner reaches, for the network team
 *
 * A group is one administrator's work: one Microsoft Entra directory (its
 * Entra sources and its vaults, read with one new application), Google
 * Cloud, one Okta org, GitHub, LangSmith, the MCP servers, the code roots,
 * an Inflect tenant. What each needs comes from `ACCESS_GUIDE`; the scripts
 * come from `grant-scripts.ts`. scanent runs none of the scripts.
 *
 * Pure: the configuration in, the files' names and contents out.
 */
import type { ScannerConfig } from '../config';
import { hostPorts, hostsFor, renderHosts } from '../hosts';
import { AZURE_KEY_VAULT_HOST_SUFFIX } from '../sources/azure-key-vault';
import { ACCESS_GUIDE, INFLECT_AGENT_RULES_ACCESS, INFLECT_INTEGRATIONS_ACCESS, credentialVariable, type AccessEntry } from './access-guide';
import {
    azureGrantBash,
    azureGrantPowerShell,
    azureRemoveBash,
    azureRemovePowerShell,
    gcpGrantBash,
    gcpGrantPowerShell,
    gcpRemoveBash,
    gcpRemovePowerShell,
    gcpServiceAccountName,
    grantObjectName,
    graphRolesFor,
    GCP_READ_ROLE,
    KEY_VAULT_READER_ROLE,
    OKTA_READ_ROLE,
    oktaGrantBash,
    oktaGrantPowerShell,
    oktaRemoveBash,
    oktaRemovePowerShell,
} from './grant-scripts';

/** The directory under the set-up directory the pack is written into. */
export const ACCESS_PACK_DIR = 'access';
export const FIREWALL_FILE = 'firewall-hosts.txt';
/** The schema of the file an Azure grant script writes for the operator: ids only. */
export const RETURNED_SCHEMA = 'scanent-returned/1';

export interface PackFile {
    readonly name: string;
    readonly content: string;
}

/** A value of the answers that does not exist yet: it is created by a grant. */
export interface PendingValue {
    /** The index of the source in the answers. */
    readonly source: number;
    readonly kind: 'entra-sp' | 'entra-integrations' | 'agent365' | 'entra-agent-id' | 'vault';
    readonly field: 'clientId';
    /** The pack group whose grant creates it, and whose returned-values file carries it. */
    readonly group: string;
}

type AzureKind = PendingValue['kind'];
const AZURE_KINDS: readonly AzureKind[] = ['entra-sp', 'entra-agent-id', 'agent365', 'entra-integrations', 'vault'];

/** One source as the grouping reads it: from the answers (draft) or the configuration. */
export interface AzureSourceView {
    readonly index: number;
    readonly kind: AzureKind;
    /** `directoryId`, or a vault's `directoryTenantId` (a GUID or a domain). */
    readonly directory: string;
    /** Null while it is pending. */
    readonly clientId: string | null;
}

export interface AzureGroup {
    /** `azure`, `azure-2`, … in the order the sources come. */
    readonly prefix: string;
    readonly directory: string;
    /** Null when a new application is to be created by the grant script. */
    readonly clientId: string | null;
    readonly sources: readonly number[];
}

const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/**
 * The Azure groups: one per directory and application. Sources whose client id
 * is pending, in one directory, share one new application, which the group's
 * script creates. A source that names an existing application is grouped with
 * the others that name it: its request asks for the grant on that application.
 */
export function azureGroupsOf(sources: readonly AzureSourceView[]): AzureGroup[] {
    const groups: { directory: string; clientId: string | null; sources: number[] }[] = [];
    for (const s of sources) {
        const directory = s.directory.toLowerCase();
        const clientId = s.clientId?.toLowerCase() ?? null;
        const found = groups.find((g) => g.directory === directory && g.clientId === clientId);
        if (found) found.sources.push(s.index);
        else groups.push({ directory, clientId, sources: [s.index] });
    }
    return groups.map((g, i) => ({ prefix: i === 0 ? 'azure' : `azure-${i + 1}`, directory: g.directory, clientId: g.clientId, sources: g.sources }));
}

const vaultName = (url: string) => new URL(url).hostname.slice(0, -AZURE_KEY_VAULT_HOST_SUFFIX.length);

/** Removal, in words, per product: what the administrator undoes when the scan ends. */
const REMOVAL: Readonly<Record<string, string>> = {
    azure: 'Delete the client secret, then the app registration. With the script: the remove script, beside the record the grant wrote.',
    gcp: 'Delete the key, then the service account; remove its role on each project. With the script: the remove script, beside the record the grant wrote.',
    okta: "Revoke the API token, take the role from the user, deactivate and delete the user. With the script: the remove script, beside the record the grant wrote; the user's tokens go with it.",
    github: 'Delete the fine-grained token (Settings, Developer settings, Personal access tokens), or uninstall the GitHub App.',
    langsmith: 'Delete the service key (Settings, API keys).',
    mcp: "Revoke each server's token in that server's administration.",
    code: 'Remove any copy of the code made for the scanner; take the read-only mount away.',
    inflect: "Revoke each API key on the tenant's API keys page, and remove the scanner's public key.",
};

const WHO: Readonly<Record<string, string>> = {
    azure: 'A Microsoft Entra administrator who can grant admin consent (Privileged Role Administrator or Global Administrator)',
    gcp: 'Someone who can create service accounts and manage IAM on the projects (for example Project IAM Admin and Service Account Admin)',
    okta: 'A Super Administrator of the Okta org, who can assign administrator roles',
    github: 'For the repositories: someone who can create a fine-grained token with access to them. For the organisation: an owner of the organisation',
    langsmith: 'A LangSmith workspace administrator',
    mcp: "Each MCP server's administrator",
    code: "Whoever runs the scanner's machine",
    inflect: 'An administrator of the Inflect tenant',
};

interface Group {
    readonly prefix: string;
    readonly product: keyof typeof REMOVAL;
    readonly title: string;
    readonly entries: readonly AccessEntry[];
    readonly identifiers: readonly string[];
    readonly scripted: boolean;
    readonly extraWho?: string;
    readonly sendsBack: string;
    readonly scriptNotes: readonly string[];
    readonly files: readonly PackFile[];
    readonly asks: readonly string[];
}

const bullet = (items: readonly string[]) => items.map((i) => `- ${i}`);

function credentialLine(entry: AccessEntry): string {
    return entry.credential === '(none)' ? 'No credential.' : `\`${credentialVariable(entry)}\` in the scanner's \`scanent.env\``;
}

function requestDoc(estate: string, g: Group): string {
    const lines: string[] = [
        `# Access request: ${g.title}`,
        '',
        `For the estate **${estate}**. scanent reads, and never changes anything. This asks for read-only access and nothing more.`,
        '',
        `**Who can do this:** ${WHO[g.product]}${g.extraWho === undefined ? '' : `. ${g.extraWho}`}.`,
        '',
        '## What to create',
        '',
        ...bullet(g.asks),
        '',
    ];
    if (g.identifiers.length > 0) lines.push('## For', '', ...bullet(g.identifiers), '');
    if (g.scripted) {
        lines.push('## With the script', '', ...g.scriptNotes, '');
    }
    for (const e of g.entries) {
        lines.push(`## ${e.title}`, '', `**Grant.** ${e.grant}.`, '', '**By hand.**', '', ...e.where.map((w, i) => `${i + 1}. ${w}`), '');
        if (e.limits !== undefined) lines.push('**What this does not show.**', '', ...bullet(e.limits), '');
        lines.push('**Do not grant.**', '', ...bullet(e.notNeeded), '', `**The credential goes in:** ${credentialLine(e)}. Hand it to whoever holds the scanner's credentials; do not send it by e-mail.`, '');
    }
    lines.push('## Send back', '', g.sendsBack, '', '## When the scan ends', '', REMOVAL[g.product], '');
    return lines.join('\n');
}

function azureGroupsFor(config: ScannerConfig, pending: readonly PendingValue[]): AzureGroup[] {
    const views: AzureSourceView[] = [];
    config.sources.forEach((s, index) => {
        if (!AZURE_KINDS.includes(s.kind as AzureKind)) return;
        const isPending = pending.some((p) => p.source === index);
        const directory = s.kind === 'vault' ? s.directoryTenantId : (s as { directoryId: string }).directoryId;
        views.push({ index, kind: s.kind as AzureKind, directory, clientId: isPending ? null : (s as { clientId: string }).clientId });
    });
    return azureGroupsOf(views);
}

/** The pack groups of one configuration, in the guide's order of products. */
function groupsOf(config: ScannerConfig, pending: readonly PendingValue[]): Group[] {
    const estate = config.estate;
    const groups: Group[] = [];

    for (const az of azureGroupsFor(config, pending)) {
        const sources = az.sources.map((i) => config.sources[i]);
        const has = (kind: string) => sources.some((s) => s.kind === kind);
        const signIn = sources.some((s) => s.kind === 'entra-integrations' && s.readSignInActivity);
        const roles = graphRolesFor({
            entraSp: has('entra-sp'),
            entraIntegrations: has('entra-integrations'),
            signInActivity: signIn,
            agent365: has('agent365'),
            entraAgentIdentities: has('entra-agent-id'),
        });
        const vaults = sources.flatMap((s) => (s.kind === 'vault' ? s.vaultUrls.map(vaultName) : []));
        const directoryId = GUID.test(az.directory) ? az.directory : null;
        const input = { estate, prefix: az.prefix, directoryId, graphRoles: roles, vaults };
        const scripted = az.clientId === null;
        const app = scripted ? `a new app registration, ${grantObjectName(estate)}` : `the existing app registration whose application (client) id is ${az.clientId}`;
        const entries = AZURE_KINDS.filter((k) => has(k)).map((k) => ACCESS_GUIDE[k]);
        // Several sources may read with one application under one variable (the Agent 365 sources share `entra-sp`'s): each name once.
        const secretNames = [...new Set(entries.map((e) => e.credential))];
        groups.push({
            prefix: az.prefix,
            product: 'azure',
            title: `Microsoft Entra ID${vaults.length > 0 ? ' and Azure Key Vault' : ''}, directory ${az.directory}`,
            entries,
            identifiers: [`Directory (tenant): ${az.directory}`, ...vaults.map((v) => `Vault: https://${v}${AZURE_KEY_VAULT_HOST_SUFFIX}`)],
            scripted,
            extraWho: vaults.length > 0 ? 'For each vault, also someone who can assign roles on it (Owner or User Access Administrator)' : undefined,
            asks: [
                `On ${app}:${roles.length === 0 ? '' : ` the Microsoft Graph application permissions ${roles.join(', ')}, with admin consent`}${roles.length > 0 && vaults.length > 0 ? ';' : ''}${vaults.length === 0 ? '' : ` ${KEY_VAULT_READER_ROLE} on ${vaults.join(', ')} (on an access-policy vault: List on secrets and on certificates only)`}.`,
                'One client secret for it.',
                ...(secretNames.length > 1 ? [`The same secret serves ${secretNames.map((name) => `\`${name}\``).join(', ')}: put it in each.`] : []),
            ],
            sendsBack: scripted
                ? `The file \`${az.prefix}-returned-values.json\` the script writes: the directory id and the new application's client id. Neither is a secret. Without the script, send those two ids; they go in \`answers.json\` as each source's \`clientId\`.`
                : 'Confirm the grant is done. Nothing else: the ids are already known.',
            scriptNotes: [
                'In Azure Cloud Shell (Bash), or wherever the Azure CLI is signed in to this directory:',
                '',
                '```',
                `bash ${az.prefix}-grant.sh                          # shows what it would do; changes nothing`,
                `bash ${az.prefix}-grant.sh --apply --secret-out ./scanent-secret.txt`,
                '```',
                '',
                `In PowerShell: \`pwsh ./${az.prefix}-grant.ps1\`, then \`-Apply -SecretOut ./scanent-secret.txt\`. Keep \`${az.prefix}-grant-record.json\`: the remove script reads it.`,
            ],
            files: scripted
                ? [
                      { name: `${az.prefix}-grant.sh`, content: azureGrantBash(input) },
                      { name: `${az.prefix}-grant.ps1`, content: azureGrantPowerShell(input) },
                      { name: `${az.prefix}-remove.sh`, content: azureRemoveBash(input) },
                      { name: `${az.prefix}-remove.ps1`, content: azureRemovePowerShell(input) },
                  ]
                : [],
        });
    }

    const projects = [...new Set(config.sources.flatMap((s) => (s.kind === 'gcp-sa' ? s.projects : [])))];
    if (projects.length > 0) {
        const input = { estate, projects };
        groups.push({
            prefix: 'gcp',
            product: 'gcp',
            title: 'Google Cloud',
            entries: [ACCESS_GUIDE['gcp-sa']],
            identifiers: projects.map((p) => `Project: ${p}`),
            scripted: true,
            asks: [
                `A service account, ${gcpServiceAccountName(estate)}, with ${GCP_READ_ROLE} on ${projects.join(', ')}, and nothing else.`,
                'One JSON key for it.',
                "The Cloud Resource Manager API enabled in the service account's own project, so that the scanner's check can show the account cannot write.",
            ],
            sendsBack: 'Confirm the grant is done. The key goes to whoever holds the scanner\'s credentials, not back to the engagement team.',
            scriptNotes: [
                'In Google Cloud Shell, or wherever gcloud is signed in:',
                '',
                '```',
                'bash gcp-grant.sh                          # shows what it would do; changes nothing',
                'bash gcp-grant.sh --apply --key-out ./scanent-gcp-key.json',
                '```',
                '',
                'In PowerShell: `pwsh ./gcp-grant.ps1`, then `-Apply -KeyOut ./scanent-gcp-key.json`. Keep `gcp-grant-record.json`: the remove script reads it.',
            ],
            files: [
                { name: 'gcp-grant.sh', content: gcpGrantBash(input) },
                { name: 'gcp-grant.ps1', content: gcpGrantPowerShell(input) },
                { name: 'gcp-remove.sh', content: gcpRemoveBash(input) },
                { name: 'gcp-remove.ps1', content: gcpRemovePowerShell(input) },
            ],
        });
    }

    const orgs = [...new Set(config.sources.flatMap((s) => (s.kind === 'okta-app' || s.kind === 'okta-integrations' ? [s.orgUrl] : [])))];
    orgs.forEach((orgUrl, i) => {
        const prefix = i === 0 ? 'okta' : `okta-${i + 1}`;
        const kinds = config.sources.filter((s) => (s.kind === 'okta-app' || s.kind === 'okta-integrations') && s.orgUrl === orgUrl).map((s) => s.kind);
        const input = { estate, prefix, orgUrl };
        groups.push({
            prefix,
            product: 'okta',
            title: `Okta, ${orgUrl}`,
            entries: [...new Set(kinds)].map((k) => ACCESS_GUIDE[k]),
            identifiers: [`Org: ${orgUrl}`],
            scripted: true,
            asks: [`A dedicated user holding the ${OKTA_READ_ROLE} administrator role (Read-only Administrator) and no other.`, 'One API token created by that user.'],
            sendsBack: "Confirm the grant is done. The token goes to whoever holds the scanner's credentials, not back to the engagement team.",
            scriptNotes: [
                "Anywhere with bash, curl and jq, with your own administrator's API token in `OKTA_ADMIN_TOKEN` (it is read from there and never printed):",
                '',
                '```',
                `bash ${prefix}-grant.sh --email <address for the new user>            # shows what it would do`,
                `bash ${prefix}-grant.sh --email <address for the new user> --apply`,
                '```',
                '',
                `In PowerShell: \`pwsh ./${prefix}-grant.ps1 -Email <address>\`, then add \`-Apply\`. The script creates the user and gives it the role; the token is then created in the admin console, signed in as that user, as the script says.`,
            ],
            files: [
                { name: `${prefix}-grant.sh`, content: oktaGrantBash(input) },
                { name: `${prefix}-grant.ps1`, content: oktaGrantPowerShell(input) },
                { name: `${prefix}-remove.sh`, content: oktaRemoveBash(input) },
                { name: `${prefix}-remove.ps1`, content: oktaRemovePowerShell(input) },
            ],
        });
    });

    const cicd = config.sources.flatMap((s) => (s.kind === 'cicd' ? s.repositories : []));
    const githubOrgs = config.sources.flatMap((s) => (s.kind === 'github-integrations' ? [s.organization] : []));
    if (cicd.length > 0 || githubOrgs.length > 0) {
        groups.push({
            prefix: 'github',
            product: 'github',
            title: 'GitHub',
            entries: [...(cicd.length > 0 ? [ACCESS_GUIDE.cicd] : []), ...(githubOrgs.length > 0 ? [ACCESS_GUIDE['github-integrations']] : [])],
            identifiers: [...cicd.map((r) => `Repository: ${r}`), ...githubOrgs.map((o) => `Organisation: ${o}`)],
            scripted: false,
            asks: [
                ...(cicd.length > 0 ? ['A fine-grained token on the listed repositories only, with Contents: Read-only and Secrets: Read-only.'] : []),
                ...(githubOrgs.length > 0 ? ["A fine-grained token whose resource owner is the organisation, made by an owner, with the organisation permissions Administration: Read-only and Webhooks: Read-only."] : []),
            ],
            sendsBack: "Confirm the grant is done. GitHub makes fine-grained tokens only in its web interface, so there is no script. Each token goes to whoever holds the scanner's credentials.",
            scriptNotes: [],
            files: [],
        });
    }

    const runtime = config.sources.find((s) => s.kind === 'runtime' && s.product === 'langsmith');
    if (runtime !== undefined) {
        groups.push({
            prefix: 'langsmith',
            product: 'langsmith',
            title: 'LangSmith',
            entries: [ACCESS_GUIDE.runtime],
            identifiers: [],
            scripted: false,
            asks: ['A service key holding the workspace Viewer role.'],
            sendsBack: "Confirm the grant is done. The key goes to whoever holds the scanner's credentials.",
            scriptNotes: [],
            files: [],
        });
    }

    const servers = config.sources.flatMap((s) => (s.kind === 'mcp' ? s.servers : []));
    if (servers.length > 0) {
        groups.push({
            prefix: 'mcp',
            product: 'mcp',
            title: 'MCP servers',
            entries: [ACCESS_GUIDE.mcp],
            identifiers: servers.map((s) => `${s.label}: ${s.url}${s.readTokenEnv === undefined ? ' (no token)' : ` (token in \`${s.readTokenEnv}\`)`}`),
            scripted: false,
            asks: ['Per server that takes a token: a token that can list tools and nothing else.'],
            sendsBack: "Confirm each server's token is ready. Each token goes to whoever holds the scanner's credentials.",
            scriptNotes: [],
            files: [],
        });
    }

    const roots = config.sources.flatMap((s) => (s.kind === 'code' ? s.roots : []));
    if (roots.length > 0) {
        groups.push({
            prefix: 'code',
            product: 'code',
            title: 'Agent code',
            entries: [ACCESS_GUIDE.code],
            identifiers: roots.map((r) => `${r.label}: seen by the scanner at ${r.path}`),
            scripted: false,
            asks: ['Each directory of agent code, readable by the user the scanner runs as, and given to the scanner read-only.'],
            sendsBack: 'Confirm where each directory is on the scanner\'s machine.',
            scriptNotes: [],
            files: [],
        });
    }

    if (config.inflect !== undefined) {
        const inflectEntries: AccessEntry[] = [];
        if (config.inflect.apiKeyEnv !== undefined) inflectEntries.push(ACCESS_GUIDE['inflect-register']);
        if (config.inflect.agentRulesApiKeyEnv !== undefined) inflectEntries.push(INFLECT_AGENT_RULES_ACCESS);
        if (config.inflect.integrationsApiKeyEnv !== undefined) inflectEntries.push(INFLECT_INTEGRATIONS_ACCESS);
        if (inflectEntries.length > 0) {
            groups.push({
                prefix: 'inflect',
                product: 'inflect',
                title: `Inflect tenant ${config.inflect.tenantSlug}`,
                entries: inflectEntries,
                identifiers: [`Tenant: ${config.inflect.baseUrl}/t/${config.inflect.tenantSlug}`, `Scanner agent: ${config.scanner.agentId}`],
                scripted: false,
                asks: ['One API key per report posted, bound to the scanner agent, each with its one scope.', "The scanner's public key registered, once `scanent init` has made it."],
                sendsBack: "Confirm the keys are made. Each goes to whoever holds the scanner's credentials.",
                scriptNotes: [],
                files: [],
            });
        }
    }
    return groups;
}

/** The pack's files for one configuration: the index, one request per group, the scripts, the firewall list. */
export function renderAccessPack(config: ScannerConfig, pending: readonly PendingValue[]): PackFile[] {
    const groups = groupsOf(config, pending);
    const estate = config.estate;
    const entries = hostsFor(config);
    const pendingLines = pending.map((p) => `- \`sources[${p.source}].clientId\` (${p.kind}): from \`${p.group}-returned-values.json\``);
    const readme: string[] = [
        `# Access pack for ${estate}`,
        '',
        'Written by `scanent init --draft`. One request per administrator, each with the identifiers agreed in scoping.',
        'Where the product has a command line or an API, a script creates exactly that access, and a second script removes it.',
        'Each script changes nothing unless it is given `--apply` (`-Apply` in PowerShell): run it once without, and read what it would do.',
        'scanent itself only reads; it runs none of these scripts.',
        '',
        '| Request | Who | Script | Credential it produces |',
        '|---|---|---|---|',
        ...groups.map(
            (g) =>
                `| [${g.title}](${g.prefix}-request.md) | ${WHO[g.product]} | ${g.files.length > 0 ? `\`${g.prefix}-grant.sh\` / \`.ps1\`` : 'by hand'} | ${[...new Set(g.entries.map((e) => (e.credential === '(none)' ? 'none' : `\`${credentialVariable(e)}\``)))].join(', ')} |`,
        ),
        '',
        '## Order',
        '',
        '1. Send each request today, with its scripts, to the administrator it names.',
        `2. Send \`${FIREWALL_FILE}\` to the network team if outbound traffic is filtered.`,
        "3. Each credential goes straight to whoever holds the scanner's credentials, never to the engagement team and never by e-mail.",
        ...(pending.length === 0
            ? ['4. When the credentials are in place: `scanent init --answers answers.json`, then `scanent doctor`.']
            : [
                  '4. Collect each `*-returned-values.json` (ids only, no secret). Then write the configuration:',
                  '',
                  '   ```',
                  `   scanent init --answers answers.json${[...new Set(pending.map((p) => p.group))].map((g) => ` --returned ${ACCESS_PACK_DIR}/${g}-returned-values.json`).join('')}`,
                  '   ```',
                  '',
                  '5. Then `scanent doctor`, one system at a time as its credential arrives (`--source <kind>`).',
              ]),
        '',
    ];
    if (pending.length > 0) readme.push('## Values that do not exist yet', '', 'The grants create these. The configuration cannot be written until they are known:', '', ...pendingLines, '');
    readme.push('## When the scan ends', '', 'Each request says how to remove its access. Run each `*-remove.sh` (or `.ps1`) beside the record its grant wrote.', '');

    const firewall = [
        `# The hosts scanent reaches for the estate ${estate}, each on the port shown (HTTPS). One per line:`,
        ...hostPorts(entries),
        '#',
        '# The same, as one comma-separated line (for an allowlist such as EGRESS_ALLOW):',
        `# ${renderHosts(entries, 'egress-allow').trim()}`,
        '',
    ].join('\n');

    return [
        { name: 'README.md', content: readme.join('\n') },
        ...groups.flatMap((g) => [{ name: `${g.prefix}-request.md`, content: requestDoc(estate, g) }, ...g.files]),
        { name: FIREWALL_FILE, content: firewall },
    ];
}

/** The request documents alone, for `docs/engagement/access-request-templates.md`. */
export function renderRequestsMarkdown(config: ScannerConfig): string {
    const groups = groupsOf(config, config.sources.flatMap((s, index) => (AZURE_KINDS.includes(s.kind as AzureKind) ? [{ source: index, kind: s.kind as AzureKind, field: 'clientId' as const, group: '' }] : [])));
    const lines = [
        '# Access request templates',
        '',
        '<!-- Generated by `npm run docs:access-requests` from packages/scanner/src/init/access-pack.ts. Do not edit by hand. -->',
        '',
        'One request per administrator, as `scanent init --draft` writes them into the access pack for one estate',
        '(see [Run it](../guide/run-it.md), the [run-book](run-book.md) and [the journey](journey.md)). These are made from the example estate',
        `\`${config.estate}\` in \`deploy/examples/everything.answers.json\`; the pack for a real estate carries its own`,
        'identifiers, and beside each scriptable request a grant script and a removal script, in Bash and PowerShell.',
        '',
    ];
    for (const g of groups) {
        const doc = requestDoc(config.estate, g)
            .split('\n')
            .map((l) => (l.startsWith('#') ? `#${l}` : l))
            .join('\n');
        lines.push(doc);
    }
    return `${lines.join('\n').replace(/\n+$/, '')}\n`;
}
