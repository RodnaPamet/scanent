/**
 * `inventory-starter.csv` (#92), end to end over the fake estate.
 *
 *   1. A run writes the starter beside `agents.csv`: one row per principal no
 *      register and no inventory names, each with a non-empty name (the name
 *      the estate gives it, or its id without the kind), the owner a source
 *      read where one did, and `purpose` blank.
 *   2. The starter as written stops the next run: a blank `purpose` is refused,
 *      so an unreviewed starter never declares anything.
 *   3. Filled in, it loads as the next run's inventory: every principal it
 *      lists reads as registered, and that run's starter has no row.
 *   4. The observed names never reach the signed report: a report built from
 *      the same reads with the names removed is the same body.
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { csvFile } from '@scanent/report/render/csv';
import { INVENTORY_STARTER_COLUMNS, renderInventoryStarterCsv, starterNameFromId, starterSummaryFromCounts } from '@scanent/report/render/inventory-starter';
import { InventoryRefused } from '@scanent/report/results/inventory';
import type { LocalResults } from '@scanent/report/results/types';

import { parseScannerConfig } from '../src/config';
import { decodeCsvRecords, loadInventoryFile } from '../src/inventory-file';
import { scanAndDeliver } from '../src/outputs';
import { buildReportBody } from '../src/report';
import { observedNameOf, type SourceRead } from '../src/source';
import { ENTRA, ENTRA_MARKERS, langSmithFixture, LANGSMITH_US } from './helpers/agent-harness-source-fakes';
import { createEstateWorld, ESTATE_SOURCE_KINDS, ESTATE_SOURCES, estateConfig, estateEnv, PUBLIC_RESOLVER } from './helpers/estate-world';
import { capturedLog } from './helpers/output-fixtures';

const NOW = Date.parse('2026-10-19T03:00:00.000Z');
const SOURCES = ESTATE_SOURCE_KINDS.map((kind) => ESTATE_SOURCES[kind]);
const worldFor = () => createEstateWorld({ fakes: { langsmith: { [LANGSMITH_US]: langSmithFixture() } } });

let base: string;
beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), 'scanent-starter-'));
});
afterEach(() => rmSync(base, { recursive: true, force: true }));

interface Run {
    readonly runDir: string;
    readonly results: LocalResults;
    readonly starter: string[][];
}

async function run(name: string, extra: Record<string, unknown> = {}): Promise<Run> {
    const dir = join(base, name);
    mkdirSync(dir, { mode: 0o700 });
    const config = parseScannerConfig(estateConfig(SOURCES, { outputs: [{ kind: 'file', dir }], ...extra }));
    const result = await scanAndDeliver({
        config,
        env: estateEnv(),
        log: capturedLog().log,
        fetchImpl: worldFor().fetchImpl,
        resolveHost: PUBLIC_RESOLVER,
        now: () => NOW,
        outputs: [{ kind: 'file', dir }],
    });
    expect(result.ok).toBe(true);
    const latest = JSON.parse(readFileSync(join(dir, 'latest.json'), 'utf8')) as { dir: string };
    const runDir = join(dir, latest.dir);
    const results = JSON.parse(readFileSync(join(runDir, 'results.json'), 'utf8')) as LocalResults;
    const text = readFileSync(join(runDir, 'inventory-starter.csv'), 'utf8');
    // The file starts with the byte-order mark every CSV the scanner writes carries, which the loader skips.
    expect(text.charCodeAt(0)).toBe(0xfeff);
    const decoded = decodeCsvRecords(text.slice(1));
    if (!('records' in decoded)) throw new Error('the starter is not RFC 4180');
    return { runDir, results, starter: decoded.records };
}

describe('1. a run writes the starter', () => {
    it('one row per principal nothing names, named, with the observed owner and no purpose', async () => {
        const { results, starter } = await run('first');
        const [header, ...rows] = starter;
        expect(header).toEqual([...INVENTORY_STARTER_COLUMNS]);
        const unnamed = results.agents.filter((a) => a.registration.basis === 'NONE');
        expect(unnamed.length).toBeGreaterThan(3);
        expect(rows.map((r) => r[0])).toEqual(unnamed.map((a) => a.discoveredId));
        for (const [id, name, summary, owner, purpose] of rows) {
            const agent = unnamed.find((a) => a.discoveredId === id);
            expect(name.length).toBeGreaterThan(0);
            expect(name).toBe(agent?.observedName ?? starterNameFromId(id));
            // Never blank: the source's own line, else one built from what the scan counted.
            expect(summary.length).toBeGreaterThan(0);
            expect(summary).toBe(agent?.observedSummary ?? (agent === undefined ? '' : starterSummaryFromCounts(agent)));
            expect(owner).toBe(agent?.observedOwner === null || agent?.observedOwner === undefined ? '' : `${agent.observedOwner.kind} ${agent.observedOwner.ref}`);
            expect(purpose).toBe('');
        }
        // The Entra principal is named by its display name, read for the local files.
        expect(results.agents.find((a) => a.discoveredId === `entra:sp:${ENTRA.spSupport}`)?.observedName).toBe(ENTRA_MARKERS.servicePrincipalName);
        // At least one row is named by what the estate calls it, and not by its id.
        expect(rows.some(([id, name]) => name !== starterNameFromId(id))).toBe(true);
        // The Entra principal's summary is the source's own line, and says what it did not read.
        const entraSummary = results.agents.find((a) => a.discoveredId === `entra:sp:${ENTRA.spSupport}`)?.observedSummary ?? '';
        expect(entraSummary).toMatch(/^Application registered in this directory: presumably /);
        expect(entraSummary).toContain('permissions are not read');
        // A principal a register names is not in the starter.
        for (const a of results.agents.filter((x) => x.registration.basis !== 'NONE')) expect(rows.map((r) => r[0])).not.toContain(a.discoveredId);
    });

    it('the name the estate gives a principal is in the local files and not in the signed report', async () => {
        const { runDir } = await run('names');
        expect(readFileSync(join(runDir, 'agents.csv'), 'utf8')).toContain(ENTRA_MARKERS.servicePrincipalName);
        expect(readFileSync(join(runDir, 'results.json'), 'utf8')).toContain(ENTRA_MARKERS.servicePrincipalName);
        expect(readFileSync(join(runDir, 'report.signed.json'), 'utf8')).not.toContain(ENTRA_MARKERS.servicePrincipalName);
        // So is what it presumably does: in the results and the starter, never in the signed report.
        const results = JSON.parse(readFileSync(join(runDir, 'results.json'), 'utf8')) as {
            agents: { observedSummary?: string | null; registration: { basis: string } }[];
        };
        const withSummary = results.agents.filter((a) => typeof a.observedSummary === 'string');
        expect(withSummary.length).toBeGreaterThan(0);
        const signed = readFileSync(join(runDir, 'report.signed.json'), 'utf8');
        const starterText = readFileSync(join(runDir, 'inventory-starter.csv'), 'utf8');
        for (const a of withSummary) {
            expect(signed).not.toContain(a.observedSummary);
            // The starter lists only the principals nothing names.
            if (a.registration.basis === 'NONE') expect(starterText).toContain(a.observedSummary);
        }
        const manifest = JSON.parse(readFileSync(join(runDir, 'manifest.json'), 'utf8')) as { files: { name: string }[] };
        expect(manifest.files.map((f) => f.name)).toContain('inventory-starter.csv');
    });
});

describe('2. the starter as written is refused as an inventory', () => {
    it('a blank purpose stops the load, naming the row and the field', async () => {
        const { runDir } = await run('unreviewed');
        let thrown: unknown;
        try {
            loadInventoryFile(join(runDir, 'inventory-starter.csv'));
        } catch (err) {
            thrown = err;
        }
        expect(thrown).toBeInstanceOf(InventoryRefused);
        expect((thrown as Error).message).toMatch(/purpose/);
    });
});

describe('3. filled in, it is the next run\'s inventory', () => {
    it('every principal it lists reads as registered, and the next starter is empty', async () => {
        const first = await run('before');
        const [, ...rows] = first.starter;
        const filled = csvFile(
            INVENTORY_STARTER_COLUMNS,
            // The summary column is kept as written: the inventory reads it and ignores it.
            rows.map(([id, name, summary, owner]) => [id, name, summary, owner === '' ? 'platform-team' : owner, 'Reviewed in the pilot']),
        );
        const path = join(base, 'inventory.csv');
        writeFileSync(path, filled, { mode: 0o600 });

        const second = await run('after', { inventory: { path } });
        const listed = new Set(rows.map((r) => r[0]));
        for (const a of second.results.agents.filter((x) => listed.has(x.discoveredId))) {
            expect([a.discoveredId, a.registration.basis]).toEqual([a.discoveredId, 'DECLARED_INVENTORY']);
        }
        expect(second.starter).toEqual([[...INVENTORY_STARTER_COLUMNS]]);
        // The signed report of the two runs carries no inventory: the inventory never enters it.
        expect(readFileSync(join(second.runDir, 'report.signed.json'), 'utf8')).not.toContain('Reviewed in the pilot');
    });
});

describe('4. the signed report is built without the names', () => {
    it('the same reads, with and without observed names, build the same body', () => {
        const identity = { scanId: 'acme-prod-20261019T030000Z-00000000', asOf: new Date('2026-10-19T03:00:00.000Z'), scannerAgentId: 'agt_scanner_acme' };
        const reads: SourceRead[] = [
            {
                kind: 'entra-sp',
                status: 'COMPLETE',
                rows: 2,
                observations: [
                    { discoveredId: 'entra:sp:11111111-1111-4111-8111-111111111111', observedName: 'Invoice triage', owner: null, credentials: [], verdicts: [] },
                    { discoveredId: 'entra:sp:22222222-2222-4222-8222-222222222222', owner: null, credentials: [], verdicts: [] },
                ],
            },
        ];
        const stripped: SourceRead[] = reads.map((r) => ({ ...r, observations: r.observations.map(({ observedName: _n, ...o }) => o) }));
        expect(JSON.stringify(buildReportBody(identity, reads))).toBe(JSON.stringify(buildReportBody(identity, stripped)));
        expect(JSON.stringify(buildReportBody(identity, reads))).not.toContain('Invoice triage');
    });
});

describe('5. the pieces', () => {
    it('observedNameOf keeps a name a person can read and drops what is not one', () => {
        expect(observedNameOf('  Invoice\ttriage\n bot ')).toBe('Invoice triage bot');
        expect(observedNameOf('')).toBeUndefined();
        expect(observedNameOf('   ')).toBeUndefined();
        expect(observedNameOf(42)).toBeUndefined();
        expect(observedNameOf(null)).toBeUndefined();
        // A value with a secret's shape is dropped, never written.
        expect(observedNameOf(['ghp_', 'a'.repeat(36)].join(''))).toBeUndefined();
        // Bounded, and never half a surrogate pair.
        const long = `${'a'.repeat(254)}\u{1F600}tail`;
        const kept = observedNameOf(long) as string;
        expect(kept.length).toBeLessThanOrEqual(255);
        expect(/[\ud800-\udbff]$/.test(kept)).toBe(false);
    });

    it('a principal with no observed name is named by its id without the kind', () => {
        expect(starterNameFromId('github:workflow:acme/app/ci.yml')).toBe('acme/app/ci.yml');
        expect(starterNameFromId('code:app/agent.py#support')).toBe('app/agent.py#support');
        expect(starterNameFromId('plain')).toBe('plain');
    });

    it('an estate with nothing unnamed gets a header and no row', () => {
        expect(renderInventoryStarterCsv({ agents: [] })).toBe('﻿"discoveredId","name","summary","owner","purpose"\r\n');
    });
});
