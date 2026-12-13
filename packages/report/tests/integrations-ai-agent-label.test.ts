/**
 * The vendor AI label on an integrations row (#133): from the list of
 * applications a vendor publishes to run its AI, matched on the vendor's id,
 * through scoring, the results schema, the page and the CSV.
 */
import { KNOWN_AI_AGENT_APPS, KNOWN_AI_AGENT_APPS_VERSION } from '@rodnapamet/scanent-contract/known-ai-agent-apps';

import { csvCell } from '../src/render/csv';
import { htmlText } from '../src/render/escape';
import { INTEGRATIONS_CSV_COLUMNS, renderIntegrationsCsv } from '../src/render/integrations-csv';
import { integrationCells, integrationsSection } from '../src/render/integrations-page';
import { scoreIntegrationsLocally } from '../src/results/integrations';
import { LocalIntegrationsResultsSchema } from '../src/results/schema';
import type { LocalIntegrationsResults } from '../src/results/types';
import { githubInstallation, threeProductBody } from '../../contract/tests/helpers/integrations-bodies';

const listed = KNOWN_AI_AGENT_APPS.find((e) => e.provider === 'github');
if (listed === undefined) throw new Error('the list holds a GitHub App');

const agentInstallation = githubInstallation({
    id: 'github:acme:installation:77',
    appId: Number(listed.appId),
    appSlug: listed.slug,
    permissions: { read: true, grants: [{ name: 'contents', level: 'write' }, { name: 'pull_requests', level: 'write' }, { name: 'metadata', level: 'read' }], unreadable: 0 },
});

function score(apps = [agentInstallation]): LocalIntegrationsResults {
    const base = threeProductBody();
    const body = { ...base, applications: [...base.applications, ...apps] };
    return scoreIntegrationsLocally({ body, unusedDays: 90, report: { file: 'integrations.signed.json', sha256: 'a'.repeat(64) } });
}

describe('the vendor AI label', () => {
    it('labels the application the list names by id and slug, and no other', () => {
        const r = score();
        const labelled = r.applications.filter((a) => a.aiAgent != null);
        expect(labelled.map((a) => a.id)).toEqual(['github:acme:installation:77']);
        expect(labelled[0]?.aiAgent).toEqual({ vendor: listed.vendor, product: listed.product });
        // Every other row says the list was consulted and named it not: null, never absent.
        for (const a of r.applications.filter((x) => x.id !== 'github:acme:installation:77')) expect(a.aiAgent).toBeNull();
        expect(r.aiAgentList).toEqual({ version: KNOWN_AI_AGENT_APPS_VERSION, entries: KNOWN_AI_AGENT_APPS.length });
        expect(LocalIntegrationsResultsSchema.safeParse(r).success).toBe(true);
    });

    it('counts the labelled rows, and those of them with a high-privilege grant', () => {
        const r = score();
        const labelled = r.applications.filter((a) => a.aiAgent != null);
        expect(r.counts.aiAgents).toBe(1);
        expect(r.counts.aiAgentsHighPrivilege).toBe(labelled.filter((a) => a.privilege === 'HIGH').length);
    });

    it('does not label an installation that only shares the slug, or only the id', () => {
        const slugOnly = githubInstallation({ id: 'github:acme:installation:78', appId: 424242, appSlug: listed.slug });
        const idOnly = githubInstallation({ id: 'github:acme:installation:79', appId: Number(listed.appId), appSlug: 'look-alike' });
        const r = score([slugOnly, idOnly]);
        expect(r.counts.aiAgents).toBe(0);
        expect(r.applications.every((a) => a.aiAgent === null)).toBe(true);
    });

    it('raises no finding of its own: the findings are the same with the label as without', () => {
        const withAgent = score();
        const plain = score([githubInstallation({ ...agentInstallation, appId: 424242, appSlug: 'plain-app' })]);
        expect(withAgent.findings.map((f) => f.code)).toEqual(plain.findings.map((f) => f.code));
    });

    it('a file written before the list still parses, and one carrying half the label does not', () => {
        const r = score();
        const { aiAgentList: _list, counts, ...rest } = r;
        const { aiAgents: _a, aiAgentsHighPrivilege: _b, ...oldCounts } = counts;
        const old = { ...rest, counts: oldCounts, applications: r.applications.map(({ aiAgent: _x, ...a }) => a) };
        expect(LocalIntegrationsResultsSchema.safeParse(old).success).toBe(true);
        // The list without the rows' labels, or the counts without the list, is refused.
        expect(LocalIntegrationsResultsSchema.safeParse({ ...old, aiAgentList: r.aiAgentList }).success).toBe(false);
        expect(LocalIntegrationsResultsSchema.safeParse({ ...r, aiAgentList: undefined }).success).toBe(false);
        // Counts that disagree with the rows are refused.
        expect(LocalIntegrationsResultsSchema.safeParse({ ...r, counts: { ...r.counts, aiAgents: 2 } }).success).toBe(false);
    });

    it('says it on the page, with the list it came from', () => {
        const r = score();
        const row = r.applications.find((a) => a.id === 'github:acme:installation:77');
        if (row === undefined) throw new Error('row');
        expect(integrationCells(row, [])[0]).toContain(`AI agent: ${listed.product}, published by ${listed.vendor}`);
        const page = htmlText(integrationsSection(r));
        expect(page).toContain('Vendor AI agents');
        expect(page).toContain(`the list reviewed ${KNOWN_AI_AGENT_APPS_VERSION}`);
        expect(page).toContain('A label, not a finding');
    });

    it('says it in the CSV, and NOT_CHECKED for a row written before the list', () => {
        const r = score();
        const col = INTEGRATIONS_CSV_COLUMNS.indexOf('aiAgent');
        const lines = renderIntegrationsCsv(r).trim().split(/\r?\n/);
        expect(lines.some((l) => l.endsWith(csvCell(`${listed.product} (${listed.vendor})`)))).toBe(true);
        expect(col).toBe(INTEGRATIONS_CSV_COLUMNS.length - 1);
        const old = { ...r, aiAgentList: undefined, counts: { ...r.counts, aiAgents: undefined, aiAgentsHighPrivilege: undefined }, applications: r.applications.map(({ aiAgent: _x, ...a }) => a) };
        expect(renderIntegrationsCsv(old as LocalIntegrationsResults).trim().split(/\r?\n/).slice(1).every((l) => l.endsWith(csvCell('NOT_CHECKED')))).toBe(true);
    });
});
