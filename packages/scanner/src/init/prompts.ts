/**
 * THE WIZARD'S PROMPTS — the same answers object a file would supply, asked
 * for a line at a time.
 *
 * Two rules hold every question:
 *
 *   • NO QUESTION ASKS FOR A SECRET, and none is worded so it could be read as
 *     asking for one. Where a source has a credential, the prompt says which
 *     variable it goes in and moves on.
 *   • EVERY ANSWER IS CHECKED FOR A SECRET'S SHAPE before anything else looks
 *     at it: the contract's shapes and the credentials this scanner is given
 *     (`secret-shapes.ts`), and for a name, a long bare token. A hit is refused, is not stored, written or repeated back, and
 *     the question is asked again; three refusals of one question end the
 *     wizard. The terminal has already echoed what was typed, which scanent
 *     cannot undo: that is why the refusal says to rotate it.
 *
 * An answer that fails its field's rule repeats the question with the rule,
 * never the value. The rules are the configuration schema's own.
 */
import { runsAgentRules, ScannerConfigSchema, SourceConfigSchema } from '../config';
import { isAbsoluteCleanPath } from '../paths';
import { ANSWERABLE_KINDS, INIT_ANSWERS_SCHEMA, type AnswerableKind, type InitAnswers, type SourceAnswer } from './answers';
import { ACCESS_GUIDE, credentialVariable } from './access-guide';
import { DEFAULT_AGENT_RULES_INGEST_KEY_ENV, DEFAULT_ENTRA_SECRET_ENV, DEFAULT_EVERY_HOURS, DEFAULT_INGEST_KEY_ENV, DEFAULT_INTEGRATIONS_INGEST_KEY_ENV, DEFAULT_OUTPUT_DIR, mcpTokenEnvName } from './plan';
import { looksLikeBareToken, looksLikeCredential } from './secret-shapes';

export interface PromptIo {
    /** One line of input, without its line break. */
    ask(question: string): Promise<string>;
    say(text: string): void;
}

/** The wizard stopped without answers: three refusals, no source chosen, or input ended. Exit code 2. */
export class InitAborted extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'InitAborted';
    }
}

export const SECRET_REFUSAL =
    'That looks like a credential. It was not stored. scanent never asks for a secret value; if it was real, rotate it.';
export const MAX_REFUSALS = 3;

export const KIND_QUESTION: Readonly<Record<AnswerableKind, string>> = {
    'entra-sp': 'Do you have Microsoft Entra ID (service principals and app registrations)?',
    vault: 'Do you have Azure Key Vault?',
    'okta-app': 'Do you have Okta?',
    cicd: 'Do you have GitHub Actions?',
    'gcp-sa': 'Do you have Google Cloud service accounts?',
    runtime: 'Do you have LangSmith?',
    mcp: 'Do you have MCP servers to list?',
    code: 'Do you have agent code in local directories to read?',
    agent365:
        'Also read the agents the Agent 365 catalogue lists? The app registration then also needs CopilotPackages.Read.All, and the tenant a Microsoft Agent 365 licence',
    'entra-agent-id': "Also read the directory's Entra agent identities? The app registration then also needs AgentIdentity.Read.All",
    'entra-integrations': 'Also scan what this directory has granted to applications, and who owns them (the integrations scanner)?',
    'okta-integrations': 'Also scan what this Okta org has granted to applications (the integrations scanner)?',
    'github-integrations': "Also scan a GitHub organisation's app installations and webhooks (the integrations scanner)?",
};

/** The integrations scanner's questions when no agent source was chosen: each product on its own. */
const ALONE_QUESTION: Readonly<Record<'entra-integrations' | 'okta-integrations' | 'github-integrations', string>> = {
    'entra-integrations': 'Scan what an Entra directory has granted to applications, and who owns them?',
    'okta-integrations': 'Scan what an Okta org has granted to applications?',
    'github-integrations': "Scan a GitHub organisation's app installations and webhooks?",
};

/** The kinds of the integrations scanner: offered beside the agent source that reads the same product, or on their own. */
const INTEGRATION_KINDS: readonly AnswerableKind[] = ['entra-integrations', 'okta-integrations', 'github-integrations'];

/**
 * The agent scanner's kinds that read the Entra directory `entra-sp` names:
 * offered with it, read with the same app registration. An answers file may
 * name either on its own.
 */
const ALONG_ENTRA_KINDS: readonly AnswerableKind[] = ['entra-agent-id', 'agent365'];

/** The placeholder each kind's product and credential name take while one field is being checked. */
const SHELL: Readonly<Record<AnswerableKind, Record<string, unknown>>> = {
    'entra-sp': { clientSecretEnv: 'X' },
    vault: { product: 'azure-key-vault', clientSecretEnv: 'X' },
    'okta-app': { apiTokenEnv: 'X' },
    cicd: { product: 'github-actions', tokenEnv: 'X' },
    'gcp-sa': { product: 'gcp-iam', keyEnv: 'X' },
    runtime: { product: 'langsmith', apiKeyEnv: 'X' },
    mcp: {},
    code: { product: 'langchain' },
    agent365: { clientSecretEnv: 'X' },
    'entra-agent-id': { clientSecretEnv: 'X' },
    'entra-integrations': { clientSecretEnv: 'X' },
    'okta-integrations': { apiTokenEnv: 'X' },
    'github-integrations': { tokenEnv: 'X' },
};

/** Whether `candidate`, a source of `kind` so far, breaks a rule at `field` (the first path segment). Uses the configuration's schema. */
function breaksRule(kind: AnswerableKind, candidate: Record<string, unknown>, field: string): boolean {
    const parsed = SourceConfigSchema.safeParse({ kind, ...SHELL[kind], ...candidate });
    return !parsed.success && parsed.error.issues.some((i) => i.path[0] === field && i.code !== 'invalid_type');
}

const list = (text: string): string[] => text.split(',').map((s) => s.trim()).filter((s) => s !== '');

/**
 * The wizard. With `draft`, a question for an id that a grant creates (an
 * Entra application's client id) may be left blank: the answers then hold no
 * such id, and `init --draft` writes the access pack that creates it.
 */
export async function collectAnswers(io: PromptIo, opts: { readonly draft?: boolean; readonly defaultOutputDir?: string } = {}): Promise<InitAnswers> {
    /**
     * One answer: trimmed, never credential-shaped, and passing `rule` (which returns the rule's words, or null).
     * `isName` marks a field that holds a name somebody chose, where a long bare token is refused too.
     */
    async function ask(question: string, rule: (value: string) => string | null = () => null, isName = false): Promise<string> {
        let refusals = 0;
        for (;;) {
            const value = (await io.ask(`${question} `)).trim();
            let problem: string | null;
            if (looksLikeCredential(value) || (isName && looksLikeBareToken(value))) problem = SECRET_REFUSAL;
            else problem = rule(value);
            if (problem === null) return value;
            refusals += 1;
            io.say(problem);
            if (refusals >= MAX_REFUSALS) throw new InitAborted('the question was refused three times; nothing was written');
        }
    }
    const yes = async (question: string): Promise<boolean> =>
        /^y(es)?$/i.test(await ask(`${question} [y/N]`, (v) => (/^(y|yes|n|no|)$/i.test(v) ? null : 'Answer y or n.')));
    /** A field of a source, held to that field's rule in the configuration schema. `shape` turns the line into the field's value. */
    const field = (kind: AnswerableKind, sofar: Record<string, unknown>, name: string, question: string, rule: string, shape: (v: string) => unknown = (v) => v) =>
        ask(question, (v) => (v === '' || breaksRule(kind, { ...sofar, [name]: shape(v) }, name) ? rule : null));
    /** An application's client id: in a draft, blank while the application does not exist yet. */
    const clientIdOf = async (kind: AnswerableKind, sofar: Record<string, unknown>, question: string): Promise<string | undefined> => {
        if (opts.draft !== true) return field(kind, sofar, 'clientId', question, 'A GUID: 8-4-4-4-12 hexadecimal digits.');
        const v = await ask(`${question} (blank if the administrator has not created it yet)`, (value) =>
            value === '' || !breaksRule(kind, { ...sofar, clientId: value }, 'clientId') ? null : 'A GUID: 8-4-4-4-12 hexadecimal digits, or blank.',
        );
        return v === '' ? undefined : v;
    };

    io.say('scanent init: a configuration for one estate. No question asks for a secret; credentials go in environment variables, named as you go.');
    const estate = await ask('Estate name (lower-case letters, digits and hyphens, e.g. acme-prod):', (v) =>
        ScannerConfigSchema.shape.estate.safeParse(v).success ? null : 'Lower-case letters, digits and hyphens, starting with a letter or digit, at most 63 characters.',
        true,
    );

    const sources: SourceAnswer[] = [];
    const integrations: SourceAnswer[] = [];
    const guid = 'A GUID: 8-4-4-4-12 hexadecimal digits.';
    const organization = 'An organisation login: letters, digits and hyphens, at most 39 characters.';
    /** The questions of the integrations scanner's GitHub source, which names an organisation of its own. */
    const askGithubIntegrations = async () => {
        const g: Record<string, unknown> = {};
        g.organization = await field('github-integrations', g, 'organization', 'GitHub organisation (its login):', organization);
        integrations.push({ kind: 'github-integrations', ...g });
    };
    for (const kind of ANSWERABLE_KINDS) {
        // The integrations scanner's sources are offered with the agent scanner's that read the same product, below.
        if (INTEGRATION_KINDS.includes(kind) || ALONG_ENTRA_KINDS.includes(kind)) continue;
        if (!(await yes(KIND_QUESTION[kind]))) continue;
        const s: Record<string, unknown> = {};
        const alongEntra: SourceAnswer[] = [];
        if (kind === 'entra-sp') {
            s.directoryId = await field(kind, s, 'directoryId', 'Directory (tenant) ID:', guid);
            s.clientId = await clientIdOf(kind, s, 'Application (client) ID of the app registration the scanner reads with:');
            if (await yes(KIND_QUESTION['entra-integrations'])) {
                const same = await yes('Read them with the same app registration? It then also needs Directory.Read.All');
                const i: Record<string, unknown> = { directoryId: s.directoryId };
                // The same application holds the same secret: the two sources then name one variable.
                if (same) Object.assign(i, { clientId: s.clientId, clientSecretEnv: DEFAULT_ENTRA_SECRET_ENV });
                else i.clientId = await clientIdOf('entra-integrations', i, 'Application (client) ID of the app registration the integrations scanner reads with:');
                if (await yes("Also read each application's last sign-in? It needs AuditLog.Read.All and a licence that records sign-ins")) i.readSignInActivity = true;
                integrations.push({ kind: 'entra-integrations', ...i });
            }
            // The same directory, read with the same application and secret.
            for (const along of ALONG_ENTRA_KINDS) {
                if (await yes(KIND_QUESTION[along])) {
                    const a: Record<string, unknown> = { directoryId: s.directoryId, clientSecretEnv: DEFAULT_ENTRA_SECRET_ENV };
                    if (s.clientId !== undefined) a.clientId = s.clientId;
                    alongEntra.push({ kind: along, ...a });
                }
            }
        } else if (kind === 'vault') {
            s.vaultUrls = list(await field(kind, s, 'vaultUrls', 'Vault URLs, comma-separated (https://<name>.vault.azure.net):', 'One to twenty https URLs on vault.azure.net.', list));
            s.directoryTenantId = await field(kind, s, 'directoryTenantId', 'Directory (tenant) ID or verified domain:', 'A directory id or domain.');
            s.clientId = await clientIdOf(kind, s, 'Application (client) ID of the app registration the scanner reads with:');
        } else if (kind === 'okta-app') {
            s.orgUrl = await field(kind, s, 'orgUrl', 'Okta org URL (https://<org>.okta.com):', 'An https origin on okta.com or oktapreview.com.');
            // The same org, read with the same Read-only Administrator token by default.
            if (await yes(KIND_QUESTION['okta-integrations'])) integrations.push({ kind: 'okta-integrations', orgUrl: s.orgUrl });
        } else if (kind === 'cicd') {
            s.repositories = list(await field(kind, s, 'repositories', 'Repositories, comma-separated (owner/repo):', 'One to fifty owner/repo names, each once.', list));
            if (await yes(KIND_QUESTION['github-integrations'])) await askGithubIntegrations();
        } else if (kind === 'gcp-sa') {
            s.projects = list(await field(kind, s, 'projects', 'Google Cloud project ids, comma-separated:', 'One to fifty project ids, each once.', list));
        } else if (kind === 'runtime') {
            const endpointOf = (v: string) => (v === 'us' || v === 'eu' ? { cloud: v } : { selfHosted: v });
            s.endpoint = endpointOf(
                await field(kind, s, 'endpoint', 'LangSmith region (us or eu), or the https origin of a self-hosted LangSmith:', 'us, eu, or an https origin the scanner may reach.', endpointOf),
            );
            const workspace = await ask('Workspace ID (blank for a key scoped to one workspace):', (v) => (v === '' || !breaksRule(kind, { ...s, workspaceId: v }, 'workspaceId') ? null : guid));
            if (workspace !== '') s.workspaceId = workspace;
        } else if (kind === 'mcp') {
            const servers: Record<string, unknown>[] = [];
            for (;;) {
                const label = await ask(`MCP server ${servers.length + 1}: a short label${servers.length === 0 ? '' : ' (blank to finish)'}:`, (v) =>
                    (v === '' && servers.length > 0) || (v !== '' && !servers.some((x) => x.label === v) && ScannerConfigSchema.shape.estate.safeParse(v).success)
                        ? null
                        : 'Lower-case letters, digits and hyphens, each label once.',
                    true,
                );
                if (label === '') break;
                const url = await ask('Its endpoint URL (https):', (v) =>
                    v !== '' && !servers.some((x) => x.url === v) && !breaksRule(kind, { servers: [{ label, url: v }] }, 'servers') ? null : 'An https URL the scanner may reach, with no credentials, query or fragment, each URL once.',
                );
                const server: Record<string, unknown> = { label, url };
                if (await yes('Does it need a token to list its tools?')) {
                    server.readToken = true;
                    io.say(`The token is not asked for here: it goes in ${mcpTokenEnvName(label)}.`);
                }
                servers.push(server);
            }
            s.servers = servers;
        } else {
            const roots: Record<string, unknown>[] = [];
            for (;;) {
                const label = await ask(`Code root ${roots.length + 1}: a short label${roots.length === 0 ? '' : ' (blank to finish)'}:`, (v) =>
                    (v === '' && roots.length > 0) || (v !== '' && !roots.some((x) => x.label === v) && ScannerConfigSchema.shape.estate.safeParse(v).success)
                        ? null
                        : 'Lower-case letters, digits and hyphens, each label once.',
                    true,
                );
                if (label === '') break;
                const path = await ask('Its directory, as an absolute path where the scanner runs:', (v) =>
                    v !== '' && !breaksRule(kind, { roots: [{ label, path: v }] }, 'roots') ? null : 'An absolute path with no .. segment.',
                );
                roots.push({ label, path });
            }
            s.roots = roots;
        }
        if (kind !== 'mcp' && kind !== 'code') {
            io.say(`The credential is not asked for here: it goes in ${credentialVariable(ACCESS_GUIDE[kind])}.`);
        }
        sources.push({ kind, ...s }, ...alongEntra);
    }
    // No agent source: the integrations scanner can still run on its own, so each of its products is offered here.
    if (sources.length === 0) {
        io.say('No agent source was chosen. The integrations scanner can run on its own: what Entra, Okta and GitHub have granted to applications.');
        if (await yes(ALONE_QUESTION['entra-integrations'])) {
            const i: Record<string, unknown> = {};
            i.directoryId = await field('entra-integrations', i, 'directoryId', 'Directory (tenant) ID:', guid);
            i.clientId = await clientIdOf('entra-integrations', i, 'Application (client) ID of the app registration the integrations scanner reads with:');
            if (await yes("Also read each application's last sign-in? It needs AuditLog.Read.All and a licence that records sign-ins")) i.readSignInActivity = true;
            integrations.push({ kind: 'entra-integrations', ...i });
        }
        if (await yes(ALONE_QUESTION['okta-integrations'])) {
            const o: Record<string, unknown> = {};
            o.orgUrl = await field('okta-integrations', o, 'orgUrl', 'Okta org URL (https://<org>.okta.com):', 'An https origin on okta.com or oktapreview.com.');
            integrations.push({ kind: 'okta-integrations', ...o });
        }
        if (await yes(ALONE_QUESTION['github-integrations'])) await askGithubIntegrations();
    }
    if (sources.length === 0 && integrations.length === 0) throw new InitAborted('no source was chosen; nothing was written');
    const agentSourceChosen = sources.length > 0;
    for (const i of integrations) {
        const envField = i.kind === 'entra-integrations' ? 'clientSecretEnv' : i.kind === 'okta-integrations' ? 'apiTokenEnv' : 'tokenEnv';
        if ((i as Record<string, unknown>)[envField] === undefined) io.say(`The credential is not asked for here: it goes in ${credentialVariable(ACCESS_GUIDE[i.kind])}.`);
        sources.push(i);
    }

    const absolute = (v: string) => (v === '' || isAbsoluteCleanPath(v, { max: 1024 }) ? null : 'An absolute path with no .. segment.');
    const defaultOutputDir = opts.defaultOutputDir ?? DEFAULT_OUTPUT_DIR;
    const outputDir = (await ask(`Directory the results are written under [${defaultOutputDir}]:`, absolute)) || defaultOutputDir;
    const everyText = await ask(`Scan every how many hours, when run on a schedule? [${DEFAULT_EVERY_HOURS}]`, (v) =>
        v === '' || (/^\d{1,3}$/.test(v) && Number(v) >= 1 && Number(v) <= 720) ? null : 'A whole number from 1 to 720.',
    );
    const inventoryPath = await ask('Inventory file of the agents you already know (absolute path to a .json or .csv; blank for none):', (v) =>
        v === '' || (absolute(v) === null && /\.(json|csv)$/i.test(v)) ? null : 'An absolute path to a .json or a .csv file.',
    );

    let inflect: InitAnswers['inflect'] = null;
    const integrationsChosen = integrations.length > 0;
    // Each report goes to the tenant's ingest for it, with a key of its own. With integrations sources
    // alone there is only the integrations report, and posting it is asked about in its own words.
    if (await yes(agentSourceChosen ? 'Post results to an Inflect tenant?' : 'Post the integrations report to an Inflect tenant?')) {
        const shape = ScannerConfigSchema.shape;
        const inflectShape = shape.inflect.unwrap().shape;
        // Said BEFORE the tenant's questions: the next three ask about the tenant, and none of them is the key.
        if (agentSourceChosen) io.say(`The API key is not asked for here: it goes in ${DEFAULT_INGEST_KEY_ENV}.`);
        const baseUrl = await ask('Tenant base URL (https origin):', (v) => (inflectShape.baseUrl.safeParse(v).success ? null : 'An https origin, with no path.'));
        const tenantSlug = await ask('Tenant slug:', (v) => (inflectShape.tenantSlug.safeParse(v).success ? null : 'Lower-case letters, digits and hyphens.'), true);
        const agentId = await ask(
            "The scanner's agent id in the tenant's register (a name, not a key):",
            (v) => (shape.scanner.shape.agentId.safeParse(v).success ? null : 'Letters, digits, hyphens and underscores, at most 64 characters.'),
            true,
        );
        // The register is an agent source: it is offered only beside the agent scanner's.
        const readRegister = agentSourceChosen ? await yes("Also read the tenant's agent register?") : false;
        // The integrations report needs a second key, with admin:integrations_ingest: beside an agent
        // report, posting it is a choice; alone, it is the reason to post at all.
        let integrationsApiKeyEnv: string | undefined;
        if (integrationsChosen && (!agentSourceChosen || (await yes('Also post the integrations report? It needs a second API key, with admin:integrations_ingest')))) {
            integrationsApiKeyEnv =
                (await ask(
                    `The variable that will hold the integrations report's API key: a variable NAME, never the key [${DEFAULT_INTEGRATIONS_INGEST_KEY_ENV}]:`,
                    (v) =>
                        v === ''
                            ? null
                            : !inflectShape.integrationsApiKeyEnv.safeParse(v).success
                                ? 'An environment variable name: capital letters, digits and underscores, starting with a letter.'
                                : agentSourceChosen && v === DEFAULT_INGEST_KEY_ENV
                                    ? `A variable of its own, not ${DEFAULT_INGEST_KEY_ENV}: a key minted for one report does not post the other.`
                                    : null,
                    true,
                )) || DEFAULT_INTEGRATIONS_INGEST_KEY_ENV;
            io.say(`The API key is not asked for here: it goes in ${integrationsApiKeyEnv}.`);
        }
        // The agent-rules report, which an `mcp` source and a `code` source make, needs a key of its own too, with admin:agent_rules_ingest.
        let agentRulesApiKeyEnv: string | undefined;
        if (sources.some(runsAgentRules) && (await yes('Also post the agent-rules report? It needs a key of its own, with admin:agent_rules_ingest'))) {
            agentRulesApiKeyEnv =
                (await ask(
                    `The variable that will hold the agent-rules report's API key: a variable NAME, never the key [${DEFAULT_AGENT_RULES_INGEST_KEY_ENV}]:`,
                    (v) =>
                        v === ''
                            ? null
                            : !inflectShape.agentRulesApiKeyEnv.safeParse(v).success
                                ? 'An environment variable name: capital letters, digits and underscores, starting with a letter.'
                                : v === DEFAULT_INGEST_KEY_ENV || v === integrationsApiKeyEnv
                                    ? 'A variable of its own: a key minted for one report does not post another.'
                                    : null,
                    true,
                )) || DEFAULT_AGENT_RULES_INGEST_KEY_ENV;
            io.say(`The API key is not asked for here: it goes in ${agentRulesApiKeyEnv}.`);
        }
        inflect = {
            baseUrl,
            tenantSlug,
            agentId,
            readRegister,
            ...(integrationsApiKeyEnv === undefined ? {} : { integrationsApiKeyEnv }),
            ...(agentRulesApiKeyEnv === undefined ? {} : { agentRulesApiKeyEnv }),
        };
    }

    return {
        answers: INIT_ANSWERS_SCHEMA,
        estate,
        everyHours: everyText === '' ? DEFAULT_EVERY_HOURS : Number(everyText),
        outputDir,
        ...(inventoryPath === '' ? {} : { inventoryPath }),
        sources,
        inflect,
    };
}
