/**
 * THE HOSTS A CONFIGURATION REACHES — derived, offline, from the same
 * constants the declared surface is built from.
 *
 * A network team opening a firewall, a NetworkPolicy and the bundled egress
 * proxy's allowlist all need one list, and it must not fall behind the code.
 * `hostsFor` reads each fixed host from the constant its source exports and
 * each configured host from the configuration, and a test holds the result
 * equal to the hosts a full scan actually contacted.
 *
 * Every request is https, and every host is on port 443 unless a source
 * reaches a gateway on a port of its own; such an entry carries its port, and
 * `egress-allow` prints it as `host:port`.
 *
 * GROUPED BY SCANNER. Each entry names the scanner its source belongs to (the
 * `inflect` output is each report's scanner's: the agent scanner's when it
 * posts the agent report, the integrations scanner's when it posts the
 * integrations report), and
 * the `lines` format prints one group per scanner that reaches a host, under a
 * `# <scanner>` comment line. A host two scanners reach is listed under each.
 * `egress-allow` is one value for one proxy, so it stays one flat list.
 */
import { inflectPosts, type ScannerConfig } from './config';
import { egressAllowKey } from './egress-proxy';
import { SCANNER_OF_SOURCE, SCANNERS, type ScannerId } from './scanners';
import { GCP_RESOURCE_MANAGER_ORIGIN } from './http';
import { AZURE_LOGIN_ORIGIN, AZURE_RESOURCE_MANAGER_ORIGIN } from './sources/azure-key-vault';
import { GRAPH_ORIGIN } from './sources/entra';
import { GCP_IAM_ORIGIN, GOOGLE_OAUTH_ORIGIN } from './sources/gcp-service-accounts';
import { GITHUB_API_ORIGIN } from './sources/github-actions';
import { LANGSMITH_CLOUD_ORIGINS } from './sources/langsmith';

export interface HostEntry {
    /** The scanner whose source (or, for `inflect`, whose report) reaches the host. */
    readonly scanner: ScannerId;
    readonly host: string;
    /** 443 for every https host; another port only where a source's gateway listens on one. */
    readonly port: number;
    /** The source kind, or `inflect` for the ingest output. */
    readonly source: string;
    /** `preflight`: only `doctor` reaches it, for a write check; a scan never does. */
    readonly purpose: 'read' | 'token' | 'ingest' | 'preflight';
    /** `fixed`: the host is the product's own. `configured`: the configuration names it. */
    readonly named: 'fixed' | 'configured';
}

/** Whether the `inflect` output is in effect for a configuration with no flags: `outputs.ts`, rule 1. */
function postsToInflect(config: ScannerConfig): boolean {
    if (config.inflect === undefined) return false;
    return config.outputs === undefined || config.outputs.some((o) => o.kind === 'inflect');
}

/** Every host the configuration makes the scanner reach, one entry per (scanner, host, source, purpose), sorted. */
export function hostsFor(config: ScannerConfig): HostEntry[] {
    const out: HostEntry[] = [];
    const add = (origin: string, source: keyof typeof SCANNER_OF_SOURCE | 'inflect', purpose: HostEntry['purpose'], named: HostEntry['named'], ingestOf: ScannerId = 'agents') => {
        const url = new URL(origin);
        const host = url.hostname;
        const port = url.port === '' ? 443 : Number(url.port);
        const scanner: ScannerId = source === 'inflect' ? ingestOf : SCANNER_OF_SOURCE[source];
        if (!out.some((e) => e.scanner === scanner && e.host === host && e.port === port && e.source === source && e.purpose === purpose)) out.push({ scanner, host, port, source, purpose, named });
    };
    for (const s of config.sources) {
        switch (s.kind) {
            case 'entra-sp':
            case 'entra-integrations':
            case 'agent365':
            case 'entra-agent-id':
                add(AZURE_LOGIN_ORIGIN, s.kind, 'token', 'fixed');
                add(GRAPH_ORIGIN, s.kind, 'read', 'fixed');
                break;
            case 'vault':
                add(AZURE_LOGIN_ORIGIN, s.kind, 'token', 'fixed');
                for (const url of s.vaultUrls) add(url, s.kind, 'read', 'configured');
                if ((s.vaultResourceIds ?? []).length > 0) add(AZURE_RESOURCE_MANAGER_ORIGIN, s.kind, 'preflight', 'fixed');
                break;
            case 'okta-app':
            case 'okta-integrations':
                add(s.orgUrl, s.kind, 'read', 'configured');
                break;
            case 'cicd':
            case 'github-integrations':
                add(GITHUB_API_ORIGIN, s.kind, 'read', 'fixed');
                break;
            case 'gcp-sa':
                add(GOOGLE_OAUTH_ORIGIN, s.kind, 'token', 'fixed');
                add(GCP_IAM_ORIGIN, s.kind, 'read', 'fixed');
                add(GCP_RESOURCE_MANAGER_ORIGIN, s.kind, 'preflight', 'fixed');
                break;
            case 'runtime':
                if (s.product === 'openshell') add(s.endpoint, s.kind, 'read', 'configured');
                else if ('cloud' in s.endpoint) add(LANGSMITH_CLOUD_ORIGINS[s.endpoint.cloud], s.kind, 'read', 'fixed');
                else add(s.endpoint.selfHosted, s.kind, 'read', 'configured');
                break;
            case 'mcp':
                for (const server of s.servers) add(server.url, s.kind, 'read', 'configured');
                break;
            case 'inflect-register':
                if (config.inflect !== undefined) add(config.inflect.baseUrl, s.kind, 'read', 'configured');
                break;
            case 'code':
                break;
            default: {
                // Every kind has a case: a kind added without one does not compile.
                const unhandled: never = s;
                throw new Error(`no hosts for ${(unhandled as { kind: string }).kind}`);
            }
        }
    }
    if (config.inflect !== undefined && postsToInflect(config)) {
        const posts = inflectPosts(config);
        if (posts.agents) add(config.inflect.baseUrl, 'inflect', 'ingest', 'configured', 'agents');
        if (posts.integrations) add(config.inflect.baseUrl, 'inflect', 'ingest', 'configured', 'integrations');
    }
    const rank = (e: HostEntry): number => SCANNERS.indexOf(e.scanner);
    return out.sort((a, b) =>
        rank(a) !== rank(b)
            ? rank(a) - rank(b)
            : a.host < b.host
                ? -1
                : a.host > b.host
                    ? 1
                    : a.source < b.source
                        ? -1
                        : a.source > b.source
                            ? 1
                            : a.purpose < b.purpose
                                ? -1
                                : a.purpose > b.purpose
                                    ? 1
                                    : 0,
    );
}

/** The distinct host names, sorted. */
export function hostNames(entries: readonly HostEntry[]): string[] {
    return [...new Set(entries.map((e) => e.host))].sort();
}

/** The distinct `EGRESS_ALLOW` entries, sorted: the bare host for 443, `host:port` for any other port. */
export function egressAllowEntries(entries: readonly HostEntry[]): string[] {
    return [...new Set(entries.map((e) => egressAllowKey(e.host, e.port)))].sort();
}

/** The distinct `host:port` pairs, sorted. */
export function hostPorts(entries: readonly HostEntry[]): string[] {
    return [...new Set(entries.map((e) => `${e.host}:${e.port}`))].sort();
}

export type HostsFormat = 'lines' | 'json' | 'egress-allow';
export const HOSTS_FORMATS: readonly HostsFormat[] = ['lines', 'json', 'egress-allow'];

/** How the `lines` format heads each scanner's group. */
export const HOSTS_GROUP_HEADING: Readonly<Record<ScannerId, string>> = Object.freeze({
    agents: '# agent scanner',
    integrations: '# integrations scanner',
});

/**
 * What `scanent hosts` prints. `lines`: per scanner that reaches a host, a
 * `# <scanner>` line and then `host:port` per line, sorted; nothing at all
 * when no host is reached. `json`: every entry, with its scanner, the agent
 * scanner's first. `egress-allow`: the value `EGRESS_ALLOW` takes, one list.
 */
export function renderHosts(entries: readonly HostEntry[], format: HostsFormat): string {
    if (format === 'json') return `${JSON.stringify(entries, null, 2)}\n`;
    if (format === 'egress-allow') {
        const allow = egressAllowEntries(entries);
        return allow.length === 0 ? '' : `${allow.join(',')}\n`;
    }
    return SCANNERS.flatMap((scanner) => {
        const pairs = hostPorts(entries.filter((e) => e.scanner === scanner));
        return pairs.length === 0 ? [] : [`${HOSTS_GROUP_HEADING[scanner]}\n`, ...pairs.map((p) => `${p}\n`)];
    }).join('');
}
