/**
 * APPLICATIONS THEIR OWN VENDOR PUBLISHES TO RUN AN AI MODEL ON WHAT THEY ARE
 * GRANTED (#133).
 *
 * The integrations scanner lists every application a directory has granted
 * access to. Some of those applications are AI agents installed as apps: a
 * GitHub App that runs a vendor's coding model on the organisation's
 * repositories. Nothing in a GitHub installation or an Entra service principal
 * says so, and the agent scanner's five model signs cannot apply to them (an
 * app lists no tool, no model endpoint and no code). So this is a LIST, kept
 * in this repository, of applications a vendor publishes for that purpose.
 *
 * It is a LABEL, never a sign and never a finding:
 *   • It makes nothing an agent in the agent scanner. `MODEL_SIGNS` stays at
 *     five: they are what a scan observed, and a list is what we assert.
 *   • It raises nothing and closes nothing. What an application may do is
 *     still judged from its grants, as for every other application.
 *   • Both the scanner's own files and Inflect read it, each from the vendor
 *     id it already holds, so neither takes the other's word for the label.
 *
 * An entry is keyed on the VENDOR'S OWN ID for the application, never on a
 * display name, which anyone installing an application can choose:
 *   • GitHub: the GitHub App's numeric id AND its slug, both of which GitHub
 *     writes into the installation; a match needs both, so a slip in either
 *     matches nothing.
 *   • Entra: the multi-tenant application (client) id, the same GUID in every
 *     directory the vendor's application is consented in.
 *   • Okta: none. An Okta app id is the org's own, not the vendor's.
 *
 * Adding an entry is a reviewed change that cites two public pages:
 *   • `record`: the application's own public page, which names its publisher
 *     (for GitHub, github.com/apps/<slug>, published by the vendor's account);
 *   • `vendorDoc`: the vendor's documentation saying the application runs its
 *     AI on what it is granted.
 * The test suite holds the shape; a person holds the citations.
 */

/** The list's own version: the date its entries were last reviewed. */
export const KNOWN_AI_AGENT_APPS_VERSION = '2026-12-13';

export type KnownAiAgentAppProvider = 'github' | 'entra';

export interface KnownAiAgentApp {
    readonly provider: KnownAiAgentAppProvider;
    /** GitHub: the App's numeric id, as decimal. Entra: the application (client) id, lower case. */
    readonly appId: string;
    /** GitHub only: the App's slug. */
    readonly slug: string | null;
    /** Who publishes it, as a person would name them. */
    readonly vendor: string;
    /** The AI product the vendor documents it as running. */
    readonly product: string;
    /** The application's own public page, naming its publisher. */
    readonly record: string;
    /** The vendor's documentation of what it does. */
    readonly vendorDoc: string;
}

export const KNOWN_AI_AGENT_APPS: readonly KnownAiAgentApp[] = Object.freeze([
    Object.freeze({
        provider: 'github',
        appId: '1236702',
        slug: 'claude',
        vendor: 'Anthropic',
        product: 'Claude Code',
        record: 'https://github.com/apps/claude',
        vendorDoc: 'https://code.claude.com/docs/en/github-actions',
    }),
    Object.freeze({
        provider: 'github',
        appId: '1144995',
        slug: 'chatgpt-codex-connector',
        vendor: 'OpenAI',
        product: 'Codex',
        record: 'https://github.com/apps/chatgpt-codex-connector',
        vendorDoc: 'https://learn.chatgpt.com/docs/third-party/github',
    }),
] satisfies readonly KnownAiAgentApp[]);

/** What a row is labelled with: who publishes it, and the AI product they document it as running. */
export interface KnownAiAgentLabel {
    readonly vendor: string;
    readonly product: string;
}

/**
 * The label for one application, from the vendor id the integrations report
 * (or a store of it) holds; null when the list does not name it, and always
 * null for Okta. `sourceKind` is the integrations source kind.
 */
export function knownAiAgentAppOf(
    sourceKind: string,
    appId: string | number | null | undefined,
    slug?: string | null,
): KnownAiAgentLabel | null {
    if (appId === null || appId === undefined) return null;
    const id = String(appId);
    let entry: KnownAiAgentApp | undefined;
    if (sourceKind === 'github-integrations') {
        if (slug === null || slug === undefined) return null;
        entry = KNOWN_AI_AGENT_APPS.find((e) => e.provider === 'github' && e.appId === id && e.slug === slug);
    } else if (sourceKind === 'entra-integrations') {
        const lower = id.toLowerCase();
        entry = KNOWN_AI_AGENT_APPS.find((e) => e.provider === 'entra' && e.appId === lower);
    }
    return entry === undefined ? null : { vendor: entry.vendor, product: entry.product };
}
