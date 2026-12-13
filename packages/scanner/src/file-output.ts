/**
 * THE FILE OUTPUT — one run, one directory, written whole or not at all.
 *
 *   <dir>/latest.json                 a pointer to the newest run
 *   <dir>/runs/<scanId>/              report.signed.json, results.json,
 *                                     agents.csv, findings.csv, summary.html,
 *                                     report.pdf, manifest.json
 *                                     and, only for a run that configured an
 *                                     integrations source,
 *                                     report.integrations.signed.json,
 *                                     integrations.csv, integration-findings.csv
 *                                     and, only for a run that configured an
 *                                     mcp source,
 *                                     report.agent-rules.signed.json,
 *                                     agent-rule-findings.csv
 *
 * Which scanners ran follows from the sources configured. A run in which only
 * the integrations scanner ran holds its own files and the files every run has
 * (report.integrations.signed.json, results.json, integrations.csv,
 * integration-findings.csv, summary.html, report.pdf, manifest.json) and no
 * agent file at all: an empty agents.csv would read as an agent scan that
 * found nothing. Its pointer names the scanners that ran.
 *
 * A run is written under a temporary name and renamed into place, so a reader
 * never opens half a run and a failed write leaves nothing behind. Nothing
 * that exists is ever replaced except the pointer, and that is replaced by a
 * rename. No run is removed unless the configuration sets `retainRuns`: a tool
 * that deletes its own evidence unasked is worse than a volume that fills, and
 * a full volume fails loudly.
 *
 * NOTHING SECRET IS WRITTEN. Before the first byte, the results are walked
 * for a secret-shaped member, and so is the data the page carries (which also
 * holds the comparison with the previous run); each rendered text file is
 * checked as one text, and the PDF by every string written into it. A hit
 * refuses the whole run and names the member or the file, never the value
 * (`OutputRefusedLocally`).
 *
 * A share pack (`scanent share`) is written here too, beside the runs:
 *
 *   <dir>/shares/<scanId>[-without-local-names].zip   mode 0600, never replaced
 *
 * This is the only module of the scanner that writes a file.
 */
import { createHash } from 'crypto';
import { closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readdirSync, renameSync, rmSync, writeSync } from 'fs';
import { dirname, join } from 'path';

import { looksLikeSecret } from '@rodnapamet/scanent-contract/harness-contract';
import { firstSecretShapedMember } from '@rodnapamet/scanent-contract/harness-findings';
import { renderAgentRuleFindingsCsv } from '@scanent/report/render/agent-rules-csv';
import { renderAgentsCsv, renderFindingsCsv } from '@scanent/report/render/csv';
import { renderInventoryStarterCsv } from '@scanent/report/render/inventory-starter';
import { AGENT_RULES_RUN_FILE_NAMES, INTEGRATION_RUN_FILE_NAMES, INTEGRATIONS_ONLY_RUN_FILE_NAMES, RUN_FILE_NAMES } from '@scanent/report/render/files';
import { renderIntegrationsOnlyHtml, renderSummaryHtml } from '@scanent/report/render/html';
import { renderIntegrationFindingsCsv, renderIntegrationsCsv } from '@scanent/report/render/integrations-csv';
import { integrationsPageData } from '@scanent/report/render/integrations-page';
import { summaryPageData, type IntegrationsPreviousRun, type PreviousRun, type SummaryContext } from '@scanent/report/render/page-data';
import { renderResultsJson, stableJson } from '@scanent/report/render/results-json';
import type { IntegrationsOnlyResults, LocalResults } from '@scanent/report/results/types';

import { renderIntegrationsOnlyPdf, renderReportPdf, type RenderedPdf } from './report-pdf';

/** A scan id as `scan.ts` builds it: `<estate>-<UTC stamp>-<8 hex>`. The only name a run directory takes. */
export const SCAN_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}-(\d{8}T\d{6}Z)-[0-9a-f]{8}$/;

export const RUN_DIR_MODE = 0o750;
export const RUN_FILE_MODE = 0o640;
const STALE_TEMPORARY_MS = 24 * 3_600_000;

/** An output that was not written because something in it has a secret's shape. Paths and file names only. */
export class OutputRefusedLocally extends Error {
    constructor(readonly where: string) {
        super(`output refused: ${where} has the shape of a secret; nothing was written`);
        this.name = 'OutputRefusedLocally';
    }
}

/**
 * The run was written whole and is on disk, but `latest.json` could not be
 * replaced, so the pointer still names an earlier run (or is absent). The run
 * is kept: it is complete evidence, and removing it would lose more than a
 * stale pointer does. The message holds the scan id and a relative path only.
 */
export class PointerNotUpdated extends Error {
    constructor(readonly scanId: string, readonly code: string | null) {
        super(`results written to runs/${scanId}, but latest.json was not updated${code === null ? '' : ` (${code})`}; it does not name this run`);
        this.name = 'PointerNotUpdated';
    }
}

export interface RunFile {
    readonly name: string;
    /** Text, written as UTF-8, or bytes (the PDF), written as they are. */
    readonly content: string | Uint8Array;
}

/**
 * How each derived file is rendered. A TEST SEAM: production uses the report
 * package's renderers and this package's PDF. `pdf` absent is the real one.
 */
export interface RunRenderers {
    readonly results: (results: LocalResults) => string;
    readonly agents: (results: LocalResults) => string;
    readonly findings: (results: LocalResults) => string;
    readonly summary: (results: LocalResults, context?: SummaryContext) => string;
    readonly pdf?: (results: LocalResults, context?: SummaryContext) => RenderedPdf;
    /** The PDF of a run in which only the integrations scanner ran. Absent is the real one. */
    readonly integrationsOnlyPdf?: (results: IntegrationsOnlyResults, context?: Pick<SummaryContext, 'integrationsPrevious'>) => RenderedPdf;
}

const RENDERERS: RunRenderers = {
    results: renderResultsJson,
    agents: renderAgentsCsv,
    findings: renderFindingsCsv,
    summary: renderSummaryHtml,
    pdf: renderReportPdf,
};

/** The size of a file's content in bytes. */
export function contentBytes(content: string | Uint8Array): number {
    return typeof content === 'string' ? Buffer.byteLength(content, 'utf8') : content.byteLength;
}

/**
 * Refuse a text or a value that holds a secret's shape. `where` is what the
 * refusal names: a file name, or the output it would have gone to.
 */
export function assertNoSecretShape(value: unknown, where: string): void {
    if (typeof value === 'string') {
        if (looksLikeSecret(value)) throw new OutputRefusedLocally(where);
        return;
    }
    const member = firstSecretShapedMember(value);
    if (member !== null) throw new OutputRefusedLocally(`${where}: ${member}`);
}

/**
 * A file's text as the shape check reads it. A CSV's cells are separate
 * values, and two of them side by side can look like one secret (a URL with a
 * port, then a cell holding an `@`), so the separator between two cells is
 * read as a space; so is the separator between two strings of the page's
 * JSON data block. Everything inside a cell or a string is checked as written,
 * and every string of the data block is also checked on its own, as data.
 */
function textAsRead(file: { readonly name: string; readonly content: string }): string {
    if (file.name.endsWith('.csv')) return file.content.replace(/","/g, '" "');
    // The page's data block is JSON: two strings beside each other (`"…","…"`, `"…":"…"`) are two values, read apart as a CSV's cells are.
    if (file.name.endsWith('.html')) return file.content.replace(/"[,:]"/g, '" "');
    return file.content;
}

/**
 * The six files of one run, rendered and checked. The signed report is the
 * bytes `signReport` produced, which it already refused to sign with a
 * secret-shaped member; the five derived files are checked here, first as
 * data (the results, then the data the page carries), and then each as what
 * would be written: a text file as its text, the PDF as every string written
 * into it.
 *
 * `context` is what the run knew of the run before it; absent, the page has
 * no comparison section.
 */
export function renderRunFiles(
    raw: string,
    results: LocalResults,
    renderers: RunRenderers = RENDERERS,
    context: SummaryContext = {},
    /** The signed integrations report: given exactly when the results hold an integrations section. */
    integrationsRaw?: string,
    /** The signed agent-rules report: given exactly when the results hold an agent-rules section. */
    agentRulesRaw?: string,
): RunFile[] {
    if ((results.integrations === undefined) !== (integrationsRaw === undefined)) {
        throw new Error('the integrations report and the integrations results come together or not at all');
    }
    if ((results.agentRules === undefined) !== (agentRulesRaw === undefined)) {
        throw new Error('the agent-rules report and the agent-rules results come together or not at all');
    }
    assertNoSecretShape(results, RUN_FILE_NAMES.results);
    assertNoSecretShape(summaryPageData(results, context), RUN_FILE_NAMES.summary);
    if (results.integrations !== undefined) assertNoSecretShape(integrationsPageData(results.integrations), RUN_FILE_NAMES.summary);
    if (context.integrationsPrevious !== undefined && context.integrationsPrevious !== null) assertNoSecretShape(context.integrationsPrevious, RUN_FILE_NAMES.summary);
    const texts = [
        { name: RUN_FILE_NAMES.results, content: renderers.results(results) },
        { name: RUN_FILE_NAMES.agents, content: renderers.agents(results) },
        { name: RUN_FILE_NAMES.findings, content: renderers.findings(results) },
        { name: RUN_FILE_NAMES.inventoryStarter, content: renderInventoryStarterCsv(results) },
        { name: RUN_FILE_NAMES.summary, content: renderers.summary(results, context) },
    ];
    for (const file of texts) assertNoSecretShape(textAsRead(file), file.name);
    const pdf = (renderers.pdf ?? renderReportPdf)(results, context);
    assertNoSecretShape(pdf.text, RUN_FILE_NAMES.pdf);
    const agentFiles: RunFile[] = [{ name: RUN_FILE_NAMES.report, content: raw }, ...texts, { name: RUN_FILE_NAMES.pdf, content: pdf.bytes }];
    // The agent-surface rules' files, beside the agent scanner's: the rules run inside it.
    if (results.agentRules !== undefined && agentRulesRaw !== undefined) {
        const rulesCsv = { name: AGENT_RULES_RUN_FILE_NAMES.findings, content: renderAgentRuleFindingsCsv(results.agentRules) };
        assertNoSecretShape(textAsRead(rulesCsv), rulesCsv.name);
        agentFiles.push({ name: AGENT_RULES_RUN_FILE_NAMES.report, content: agentRulesRaw }, rulesCsv);
    }
    if (results.integrations === undefined || integrationsRaw === undefined) return agentFiles;
    // The integrations scanner's files, after the agent scanner's, each checked as every text file is.
    const integrationTexts = [
        { name: INTEGRATION_RUN_FILE_NAMES.applications, content: renderIntegrationsCsv(results.integrations) },
        { name: INTEGRATION_RUN_FILE_NAMES.findings, content: renderIntegrationFindingsCsv(results.integrations) },
    ];
    for (const file of integrationTexts) assertNoSecretShape(textAsRead(file), file.name);
    return [...agentFiles, { name: INTEGRATION_RUN_FILE_NAMES.report, content: integrationsRaw }, ...integrationTexts];
}

/**
 * The files of a run in which only the integrations scanner ran, rendered and
 * checked by the same rules: the data first (the results, the page's data and
 * the comparison), then each file as what would be written.
 */
export function renderIntegrationsOnlyRunFiles(
    integrationsRaw: string,
    results: IntegrationsOnlyResults,
    context: Pick<SummaryContext, 'integrationsPrevious'> = {},
    renderers: Pick<RunRenderers, 'integrationsOnlyPdf'> = {},
): RunFile[] {
    const names = INTEGRATIONS_ONLY_RUN_FILE_NAMES;
    assertNoSecretShape(results, names.results);
    assertNoSecretShape(integrationsPageData(results.integrations), names.summary);
    if (context.integrationsPrevious !== undefined && context.integrationsPrevious !== null) assertNoSecretShape(context.integrationsPrevious, names.summary);
    const texts = [
        { name: names.results, content: renderResultsJson(results) },
        { name: names.applications, content: renderIntegrationsCsv(results.integrations) },
        { name: names.findings, content: renderIntegrationFindingsCsv(results.integrations) },
        { name: names.summary, content: renderIntegrationsOnlyHtml(results, context) },
    ];
    for (const file of texts) assertNoSecretShape(textAsRead(file), file.name);
    const pdf = (renderers.integrationsOnlyPdf ?? renderIntegrationsOnlyPdf)(results, context);
    assertNoSecretShape(pdf.text, names.pdf);
    return [{ name: names.report, content: integrationsRaw }, ...texts, { name: names.pdf, content: pdf.bytes }];
}

export interface FileOutputDeps {
    /** Write one new file. A TEST SEAM: production creates it exclusively, writes, and syncs. */
    readonly writeFile?: (path: string, content: string | Uint8Array) => void;
    /** Make one directory, its parent existing. A TEST SEAM: production calls `mkdirSync`, never recursively. */
    readonly mkdir?: (path: string, mode: number) => void;
    readonly now?: () => number;
    readonly renderers?: RunRenderers;
}

/** Write one new file, creating it: a file that exists is refused (`EEXIST`) and left as it was. */
export function writeNewFile(path: string, content: string | Uint8Array): void {
    // `wx`: a file that exists is an error, never something to replace.
    const fd = openSync(path, 'wx', RUN_FILE_MODE);
    try {
        if (typeof content === 'string') writeSync(fd, content, null, 'utf8');
        else writeSync(fd, content);
        fsyncSync(fd);
    } finally {
        closeSync(fd);
    }
}

/** Where share packs go, under the output directory. */
export const SHARE_DIR = 'shares';
/** A share pack is for the person it is handed to, not for the group that reads the runs. */
export const SHARE_FILE_MODE = 0o600;
const SHARE_DIR_MODE = 0o700;
/** The only names a share pack takes: a scan id, perhaps a suffix, `.zip`. */
const SHARE_NAME = /^[a-z0-9][A-Za-z0-9-]{0,127}\.zip$/;

/** A pack that already exists: it is never replaced, so the operator removes it first. */
export class ShareExists extends Error {
    constructor(readonly path: string) {
        super(`${path} already exists; nothing was replaced. Remove it first to write it again`);
        this.name = 'ShareExists';
    }
}

/**
 * Write one share pack, `<dir>/shares/<name>`, mode 0600. A pack that exists
 * is refused, never replaced; a `shares` that is a link is refused. Returns
 * the path written.
 */
export function writeShareArchive(dir: string, name: string, bytes: Uint8Array): string {
    if (!SHARE_NAME.test(name)) throw new Error('not a share pack name; nothing was written');
    const shares = join(dir, SHARE_DIR);
    ensureDirectory(shares, (path) => mkdirSync(path, { mode: SHARE_DIR_MODE }));
    if (!isRealDirectory(shares)) throw new Error('shares is not a directory of this output; nothing was written');
    const path = join(shares, name);
    let fd: number;
    try {
        fd = openSync(path, 'wx', SHARE_FILE_MODE);
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'EEXIST') throw new ShareExists(path);
        throw err;
    }
    try {
        writeSync(fd, bytes);
        fsyncSync(fd);
    } catch (err) {
        closeSync(fd);
        rmSync(path, { force: true });
        throw err;
    }
    closeSync(fd);
    return path;
}

/** Sync a directory's entry list. Best effort: not every file system allows it. */
function syncDirectory(path: string): void {
    try {
        const fd = openSync(path, 'r');
        try {
            fsyncSync(fd);
        } finally {
            closeSync(fd);
        }
    } catch {
        // The rename already happened; a file system that cannot sync a directory still holds it.
    }
}

function isRealDirectory(path: string): boolean {
    try {
        return lstatSync(path).isDirectory();
    } catch {
        return false;
    }
}

/**
 * Make `path` and whichever of its parents are missing, ONE LEVEL AT A TIME.
 * Not `mkdirSync(…, { recursive: true })`: where a file system answers ENOENT
 * for a directory under a parent that exists (procfs does), the recursive form
 * never returns, and a scheduled scanner would stall for good. Made this way,
 * the refusal is thrown and the output fails loudly.
 */
function ensureDirectory(path: string, mkdir: (path: string, mode: number) => void): void {
    const missing: string[] = [];
    let at = path;
    while (!existsSync(at)) {
        missing.unshift(at);
        const parent = dirname(at);
        if (parent === at) break;
        at = parent;
    }
    for (const dir of missing) {
        try {
            mkdir(dir, RUN_DIR_MODE);
        } catch (err) {
            // Another run made it first: fine, when what is there is a directory.
            if ((err as NodeJS.ErrnoException).code !== 'EEXIST' || !isRealDirectory(dir)) throw err;
        }
    }
}

function removeStaleTemporaries(runs: string, now: number): void {
    for (const name of readdirSync(runs)) {
        if (!name.startsWith('.') || !name.endsWith('.tmp') || !SCAN_ID_PATTERN.test(name.slice(1, -4))) continue;
        const path = join(runs, name);
        try {
            const stat = lstatSync(path);
            if (stat.isDirectory() && now - stat.mtimeMs > STALE_TEMPORARY_MS) rmSync(path, { recursive: true, force: true });
        } catch {
            // Another run removed it first.
        }
    }
}

/**
 * Remove the oldest runs beyond `retainRuns`. Only a real directory whose
 * name is a scan id and that holds a manifest is ever removed, and never the
 * run just written.
 */
export function applyRetention(dir: string, retainRuns: number, keep: string): string[] {
    const runs = join(dir, 'runs');
    const candidates = readdirSync(runs)
        .filter((name) => SCAN_ID_PATTERN.test(name) && isRealDirectory(join(runs, name)) && existsSync(join(runs, name, RUN_FILE_NAMES.manifest)))
        .map((name) => ({ name, stamp: (SCAN_ID_PATTERN.exec(name) as RegExpExecArray)[1] }))
        // Newest first, by the UTC stamp in the name; the name breaks a tie.
        .sort((a, b) => (a.stamp === b.stamp ? (a.name < b.name ? 1 : -1) : a.stamp < b.stamp ? 1 : -1));
    const removed: string[] = [];
    for (const { name } of candidates.slice(retainRuns)) {
        if (name === keep) continue;
        rmSync(join(runs, name), { recursive: true, force: true });
        removed.push(name);
    }
    return removed;
}

export interface WrittenRun {
    readonly scanId: string;
    /** Relative to the output directory: `runs/<scanId>`. */
    readonly dir: string;
    readonly files: readonly string[];
    readonly removedRuns: readonly string[];
}

/**
 * Write one run. Throws, having written nothing that remains, when a file
 * would hold a secret's shape, when the run already exists, or when the file
 * system refuses the run. One failure leaves something behind, and says so:
 * when the run is in place and only the pointer could not be replaced, the run
 * stays and `PointerNotUpdated` names it.
 */
export function writeRun(
    output: { readonly dir: string; readonly retainRuns?: number },
    run:
        | {
              readonly raw: string;
              readonly results: LocalResults;
              /** The run the directory named as the latest before this one, compared or not; null when there was none. */
              readonly previous?: PreviousRun | null;
              /** The signed integrations report, for a run whose results hold an integrations section. */
              readonly integrationsRaw?: string;
              /** The previous run's integrations, compared or not, for a run whose results hold an integrations section. */
              readonly integrationsPrevious?: IntegrationsPreviousRun | null;
              /** The signed agent-rules report, for a run whose results hold an agent-rules section. */
              readonly agentRulesRaw?: string;
          }
        | {
              /** A run in which only the integrations scanner ran. */
              readonly results: IntegrationsOnlyResults;
              readonly integrationsRaw: string;
              readonly integrationsPrevious?: IntegrationsPreviousRun | null;
          },
    deps: FileOutputDeps = {},
): WrittenRun {
    const scanId = run.results.scan.id;
    if (!SCAN_ID_PATTERN.test(scanId)) throw new Error('the scan id is not a safe directory name; nothing was written');
    const now = (deps.now ?? Date.now)();
    const write = deps.writeFile ?? writeNewFile;

    // Everything is rendered and checked before the first byte is written.
    let files: RunFile[];
    let pointer: Record<string, unknown>;
    if ('raw' in run) {
        const context: SummaryContext = {
            ...(run.previous === undefined ? {} : { previous: run.previous }),
            ...(run.integrationsPrevious === undefined ? {} : { integrationsPrevious: run.integrationsPrevious }),
        };
        files = renderRunFiles(run.raw, run.results, deps.renderers, context, run.integrationsRaw, run.agentRulesRaw);
        pointer = {
            scanId,
            dir: `runs/${scanId}`,
            asOf: run.results.scan.asOf,
            complete: run.results.scan.complete,
            agentCount: run.results.estate.agentCount,
        };
    } else {
        const context = run.integrationsPrevious === undefined ? {} : { integrationsPrevious: run.integrationsPrevious };
        files = renderIntegrationsOnlyRunFiles(run.integrationsRaw, run.results, context, deps.renderers);
        // The pointer of a run with no agent scan names the scanners that ran, and carries no agent count.
        pointer = {
            scanId,
            dir: `runs/${scanId}`,
            asOf: run.results.scan.asOf,
            complete: run.results.integrations.complete,
            scanners: run.results.scanners,
            applicationCount: run.results.integrations.counts.applications,
        };
    }
    const manifest: RunFile = {
        name: RUN_FILE_NAMES.manifest,
        content: stableJson({
            manifest: 'scanent-run/1',
            scanId,
            files: files.map((f) => ({
                name: f.name,
                bytes: contentBytes(f.content),
                sha256: (typeof f.content === 'string' ? createHash('sha256').update(f.content, 'utf8') : createHash('sha256').update(f.content)).digest('hex'),
            })),
        }),
    };

    const runs = join(output.dir, 'runs');
    ensureDirectory(runs, deps.mkdir ?? ((path, mode) => mkdirSync(path, { mode })));
    // A `runs` that is a link is somebody else's directory: nothing is written through it.
    if (!isRealDirectory(runs)) throw new Error('runs is not a directory of this output; nothing was written');
    removeStaleTemporaries(runs, now);
    const target = join(runs, scanId);
    // A rename onto an empty directory would replace it, so the check is made here.
    if (existsSync(target)) throw new Error(`run ${scanId} already exists; nothing was replaced`);
    const temporary = join(runs, `.${scanId}.tmp`);
    mkdirSync(temporary, { mode: RUN_DIR_MODE });
    const pointerTemporary = join(output.dir, `latest.json.${scanId}.tmp`);
    try {
        for (const file of [...files, manifest]) write(join(temporary, file.name), file.content);
        renameSync(temporary, target);
        syncDirectory(runs);
    } catch (err) {
        rmSync(temporary, { recursive: true, force: true });
        throw err;
    }
    // The pointer: the one thing that is replaced, and by a rename.
    try {
        rmSync(pointerTemporary, { force: true });
        write(pointerTemporary, stableJson(pointer));
        renameSync(pointerTemporary, join(output.dir, 'latest.json'));
        syncDirectory(output.dir);
    } catch (err) {
        rmSync(pointerTemporary, { force: true });
        const code = (err as NodeJS.ErrnoException | null)?.code;
        throw new PointerNotUpdated(scanId, typeof code === 'string' && /^[A-Z0-9_]{1,32}$/.test(code) ? code : null);
    }
    const removedRuns = output.retainRuns === undefined ? [] : applyRetention(output.dir, output.retainRuns, scanId);
    return { scanId, dir: `runs/${scanId}`, files: [...files, manifest].map((f) => f.name), removedRuns };
}
