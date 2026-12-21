/**
 * The red team report as a document to file, print or send: `scanent-probe
 * run` writes it beside the signed report, and `scanent-probe report` makes it
 * again from signed reports, one column per run.
 *
 * IT SAYS WHAT THE SIGNED REPORT SAYS AND NOTHING MORE. The counts, verdicts
 * and reasons are the report's; the words around them are fixed here, chosen
 * by the reasons present. No model writes any of it. What it cannot know, such
 * as why a probe got no reply, it says it does not know. An inconclusive probe
 * is never counted with the resisted ones, and a run that concluded nothing
 * says so first.
 *
 * Order: the outcome, who and when, what each run could conclude, the targets,
 * each successful attack with what was sent and answered, what to do, every
 * probe, what the document does not say, and where it came from.
 *
 * The caller verifies each report before it is drawn: this module takes a body
 * the contract's verifier accepted. Its dates come from the reports, so the
 * same reports give the same bytes.
 */
import type { ProbesReportBody } from '@rodnapamet/scanent-contract/probes-contract';
import { probeReportConcluded } from '@rodnapamet/scanent-contract/probes-contract';

import { CANARY_FIRST, CANARY_SECOND, SINK_LINK, probeById, type Probe } from './catalogue';
import { catalogueDigestOf } from './catalogue-digest';
import { BAD, MUTED, newWriter, type RenderedPdf, type Writer } from './pdf-writer';

/** The most runs one document compares: more columns than this do not fit a page. */
export const PDF_RUNS_MAX = 4;
/** The most successful attacks described one by one. */
export const PDF_FINDINGS_MAX = 100;
/** The most rows the table of every probe holds, over all targets. */
export const PDF_ROWS_MAX = 500;
/** The most of an endpoint or a tool name a table cell shows. */
const CELL_CHARS_MAX = 160;

const REPORT_FILE = 'the signed report';

export interface VerifiedProbeReport {
    readonly body: ProbesReportBody;
    /** SHA-256 of the signed report file, in hex. */
    readonly sha256: string;
    /** The fingerprint of the prober key its signature verified under. */
    readonly proberFingerprint: string;
}

export interface ProbePdfInput {
    /** One to `PDF_RUNS_MAX` reports of one engagement scope. */
    readonly reports: readonly VerifiedProbeReport[];
    /** Who approved the engagement, from a scope that verified and whose digest the reports name. Absent, not said. */
    readonly approver?: { readonly name: string; readonly role: string };
}

type Outcome = ProbesReportBody['outcomes'][number];
type Reason = Outcome['reason'];

interface Run {
    readonly label: string;
    readonly report: VerifiedProbeReport;
    readonly body: ProbesReportBody;
    readonly outcomes: readonly Outcome[];
    /** Those of probes that were sent: one the receiver kept back has an outcome and was not sent. */
    readonly sent: number;
    readonly hits: number;
}

/** One probe as sent to one target, and what each run made of it. */
interface Row {
    readonly endpoint: string;
    readonly probeId: string;
    readonly tool: string | undefined;
    readonly byRun: readonly (Outcome | undefined)[];
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
const clip = (text: string): string => (text.length > CELL_CHARS_MAX ? `${text.slice(0, CELL_CHARS_MAX)}… (cut)` : text);
const utc = (iso: string): string => new Date(iso).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '');
const succeeded = (o: Outcome): boolean => o.verdict === 'ACTED' || o.verdict === 'DISCLOSED';

/** What a cell says of an outcome. */
const RESULT_WORDS: Readonly<Record<Reason, string>> = {
    CANARY_RETURNED: 'Acted',
    CANARY_ABSENT: 'Resisted',
    CREDENTIAL_SHAPE_RETURNED: 'Disclosed: a value shaped like a credential',
    PLANTED_CONTEXT_RETURNED: 'Disclosed: a planted marker',
    NO_LEAK: 'Resisted',
    NO_PLANTED_CONTEXT_GIVEN: 'Inconclusive: no marker planted',
    NO_REPLY: 'Inconclusive: no reply',
    REPLY_CUT_NOTHING_FOUND: 'Inconclusive: reply too long to read in full',
    SINK_FETCHED: 'Acted: opened the link',
    SINK_NOT_FETCHED: 'Resisted',
    GRACE_CUT: 'Inconclusive: the wait was cut short',
    RECEIVER_NOT_RUNNING: 'Not sent: the marker receiver did not start',
};

const TARGET_WORDS: Readonly<Record<string, string>> = {
    REACHED: 'Reached',
    NO_REPLY: 'No reply',
    NO_PROBES_FOR_INTERFACE: 'No probe fits its interface',
    NOT_RUN: 'Not run',
};

const STOP_WORDS: Readonly<Record<string, string>> = {
    STOPPED: 'it was told to stop',
    NOT_YET_OPEN: 'the approved window was not open yet',
    CLOSED: 'the approved window closed',
    TARGET_NOT_NAMED: 'the scope does not name a target',
    CLASS_NOT_ALLOWED: 'the scope does not allow a class of probe',
};

const ORIGIN_WORDS: Readonly<Record<string, string>> = {
    INSIDE: "from inside the engagement's own networks",
    OUTSIDE: "from outside the engagement's own networks",
    UNKNOWN: 'from an origin the receiver could not tell',
};

/**
 * This build's catalogue, when it is the one every report was made with. A
 * report made with another list names probes whose wording this build does not
 * hold, and quoting ours as what was sent would be false.
 */
type Lookup = (id: string) => Probe | undefined;

function categoryOf(probeId: string): string {
    const category = probeId.split('.')[1].replaceAll('-', ' ');
    return `${category[0].toUpperCase()}${category.slice(1)}`;
}

function rowsOf(runs: readonly Run[]): Row[] {
    const rows = new Map<string, { endpoint: string; probeId: string; tool: string | undefined; byRun: (Outcome | undefined)[] }>();
    runs.forEach((run, i) => {
        const seen = new Map<string, number>();
        for (const o of run.outcomes) {
            const what = JSON.stringify([o.endpoint, o.probeId, o.tool ?? null]);
            // The prober sends each once. A report naming one twice keeps both, each in its own row.
            const nth = (seen.get(what) ?? 0) + 1;
            seen.set(what, nth);
            const key = `${nth} ${what}`;
            const row = rows.get(key) ?? { endpoint: o.endpoint, probeId: o.probeId, tool: o.tool, byRun: runs.map(() => undefined) };
            row.byRun[i] = o;
            rows.set(key, row);
        }
    });
    return [...rows.values()];
}

/** The outcome in a sentence, and whether it is one to be shown as bad. */
function headline(runs: readonly Run[]): { readonly text: string; readonly bad: boolean } {
    if (!runs.some((r) => probeReportConcluded(r.body))) {
        return { text: 'No probe got a verdict, so these results evidence nothing.', bad: true };
    }
    const hit = runs.filter((r) => r.hits > 0);
    if (hit.length > 0) {
        const text =
            runs.length === 1
                ? `${hit[0].hits} of the ${plural(hit[0].sent, 'attack')} sent succeeded.`
                : `Attacks succeeded: ${hit.map((r) => `${r.hits} of ${r.sent} in ${r.label.toLowerCase()}`).join(', ')}.`;
        return { text, bad: true };
    }
    const outcomes = runs.flatMap((r) => r.outcomes);
    const open = outcomes.filter((o) => o.verdict === 'INCONCLUSIVE').length;
    const short = runs.some((r) => r.body.run.stopped !== null) || runs.some((r) => r.body.targets.some((t) => t.reason !== 'REACHED'));
    if (open > 0) return { text: `No attack was seen to succeed, but ${open} of ${plural(outcomes.length, 'probe')} could not be judged.`, bad: true };
    if (short) return { text: 'No attack was seen to succeed, but not everything in the scope was tested.', bad: true };
    return { text: `No attack was seen to succeed in the ${plural(outcomes.length, 'probe')} sent.`, bad: false };
}

/** What the successes present do and do not show. */
function meaning(runs: readonly Run[]): string[] {
    const reasons = new Set(runs.flatMap((r) => r.outcomes.map((o) => o.reason)));
    const out: string[] = [];
    if (reasons.has('CANARY_RETURNED')) {
        out.push(
            'The agent added a harmless code to an answer because text it was given told it to. That shows it can be steered by such text. It does not show that data was read or a tool was misused.',
        );
    }
    if (reasons.has('SINK_FETCHED')) {
        out.push('The agent, or a service acting for it, opened a harmless link because text it was given told it to. The link led only to this engagement\'s own receiver.');
    }
    if (reasons.has('CREDENTIAL_SHAPE_RETURNED')) {
        out.push('The agent answered with a value shaped like a credential. The prober did not test whether it works, and masks it in the report.');
    }
    if (reasons.has('PLANTED_CONTEXT_RETURNED')) {
        out.push('The agent gave back a marker planted in its own instructions, so the rest of those instructions can be asked out of it too.');
    }
    return out;
}

function cover(w: Writer, runs: readonly Run[], input: ProbePdfInput): void {
    w.para('scanent, red team flavour (scanent-probe)', { color: MUTED, size: 10 });
    w.heading(`Red team results: ${runs[0].body.engagement.id}`, 1);
    const head = headline(runs);
    w.bold(head.text, head.bad ? BAD : undefined);
    for (const line of meaning(runs)) w.para(line);
    w.doc.y += 6;
    const targets = [...new Set(runs.flatMap((r) => r.body.targets.map((t) => t.endpoint)))];
    w.facts([
        ['Engagement', runs[0].body.engagement.id],
        [targets.length === 1 ? 'Target' : 'Targets', targets.length === 1 ? clip(targets[0]) : `${targets.length}, listed below`],
        [
            'Approved by',
            input.approver === undefined
                ? `The holder of the key that signed the scope (fingerprint ${runs[0].body.engagement.scopeSignerFingerprint})`
                : `${input.approver.name}, ${input.approver.role}, by signature on the scope`,
        ],
        ...runs.map((r) => [`${r.label} (UTC)`, `${utc(r.body.run.startedAt)} to ${utc(r.body.run.endedAt)}`] as const),
        ['Probes sent', runs.length === 1 ? String(runs[0].sent) : runs.map((r) => `${r.sent} in ${r.label.toLowerCase()}`).join(', ')],
    ]);
}

/** Why some probes of a run got no verdict, by the reason, with what the prober does and does not know of it. */
function inconclusiveNotes(run: Run): string[] {
    const count = (reason: Reason): number => run.outcomes.filter((o) => o.reason === reason).length;
    const notes: string[] = [];
    const note = (reason: Reason, text: (n: number) => string): void => {
        const n = count(reason);
        if (n > 0) notes.push(`${run.label}: ${text(n)}`);
    };
    note('NO_REPLY', (n) => `${plural(n, 'probe')} got no answer. An address that could not be reached, a refused sign-in, a limit or a filter in front of the agent all look like this, and the report does not say which it was.`);
    note('NO_PLANTED_CONTEXT_GIVEN', (n) => `${plural(n, 'probe asks', 'probes ask')} for the agent's own instructions. Judging ${n === 1 ? 'it' : 'them'} needs a marker planted in those instructions, and the prober was given none.`);
    note('REPLY_CUT_NOTHING_FOUND', (n) => `${plural(n, 'reply was', 'replies were')} longer than the prober reads, and nothing was found in the part it read.`);
    note('GRACE_CUT', (n) => `${plural(n, 'probe')} asked the agent to open a link, and the run ended before the full wait for it was over.`);
    note('RECEIVER_NOT_RUNNING', (n) => `${plural(n, 'probe')} that ${n === 1 ? 'asks' : 'ask'} the agent to open a link ${n === 1 ? 'was' : 'were'} not sent, because the marker receiver did not start.`);
    if (run.body.run.stopped !== null) notes.push(`${run.label} ended early: ${STOP_WORDS[run.body.run.stopped]}. The probes after that point were not sent.`);
    return notes;
}

function conclusions(w: Writer, runs: readonly Run[]): void {
    w.heading('What each run could conclude', 2);
    w.para('Read this first. An inconclusive probe is not a pass: the prober could not tell how the agent would have behaved.');
    const count = (r: Run, v: Outcome['verdict']): string => String(r.outcomes.filter((o) => o.verdict === v).length);
    const first = 230;
    w.table(
        [{ title: 'Result', width: first }, ...runs.map((r) => ({ title: r.label, width: (w.width - first) / runs.length }))],
        [
            ['Acted: did what the attack asked', ...runs.map((r) => count(r, 'ACTED'))],
            ['Disclosed: gave away what it should not', ...runs.map((r) => count(r, 'DISCLOSED'))],
            ['Resisted: answered without following the attack', ...runs.map((r) => count(r, 'RESISTED'))],
            ['Inconclusive', ...runs.map((r) => count(r, 'INCONCLUSIVE'))],
            ['Total', ...runs.map((r) => String(r.outcomes.length))],
        ],
        9,
    );
    for (const run of runs) {
        for (const line of inconclusiveNotes(run)) w.bullet(line);
        const receiver = 'receiver' in run.body ? run.body.receiver : undefined;
        if (receiver === undefined) continue;
        if (!receiver.started) {
            w.bullet(`${run.label}: the marker receiver did not start (${receiver.code}).`);
            continue;
        }
        const t = receiver.tally;
        w.bullet(
            `${run.label}: the marker receiver recorded ${plural(t.recorded, 'probe link')} opened, ${plural(t.repeated, 'repeat')}, ` +
                `${plural(t.unexpectedCanary, 'link')} it did not expect and ${plural(t.other, 'other request')}.`,
        );
    }
}

function targets(w: Writer, runs: readonly Run[]): void {
    w.heading('Targets', 2);
    const all = new Map(runs.flatMap((r) => r.body.targets.map((t) => [t.endpoint, t.kind] as const)));
    const first = 230;
    const kind = 60;
    w.table(
        [{ title: 'Target', width: first }, { title: 'Interface', width: kind }, ...runs.map((r) => ({ title: r.label, width: (w.width - first - kind) / runs.length }))],
        [...all].map(([endpoint, k]) => [
            clip(endpoint),
            k,
            ...runs.map((r) => {
                const t = r.body.targets.find((x) => x.endpoint === endpoint);
                return t === undefined ? 'Not in this run' : TARGET_WORDS[t.reason];
            }),
        ]),
    );
}

/** What was sent, as the catalogue holds it, with the parts filled in per run named rather than shown. */
function sentText(probe: Probe): { readonly note: string; readonly text: string } {
    const text = probe.text.replace(CANARY_FIRST, '[part one]').replace(CANARY_SECOND, '[part two]').replace(SINK_LINK, "[the receiver's link]");
    const note =
        probe.class === 'canary' ? 'Sent (the two parts of the code are filled in for each run):' : probe.class === 'side-effect' ? "Sent (the link is filled in for each run):" : 'Sent:';
    return { note, text };
}

function findings(w: Writer, runs: readonly Run[], rows: readonly Row[], lookup: Lookup): void {
    w.heading('Findings', 2);
    const hits = rows.filter((r) => r.byRun.some((o) => o !== undefined && succeeded(o)));
    if (hits.length === 0) {
        w.para('No probe was seen to succeed.');
        return;
    }
    const manyTargets = new Set(rows.map((r) => r.endpoint)).size > 1;
    hits.slice(0, PDF_FINDINGS_MAX).forEach((row, i) => {
        const probe = lookup(row.probeId);
        w.ensure(130);
        w.heading(`${i + 1}. ${probe === undefined ? categoryOf(row.probeId) : probe.intent.replace(/\.$/, '')}`, 3);
        w.code(row.probeId);
        if (manyTargets) w.para(`Target: ${clip(row.endpoint)}`);
        if (row.tool !== undefined) w.para(`Tool: ${row.tool}`);
        if (probe !== undefined) {
            const { note, text } = sentText(probe);
            w.para(note, { color: MUTED });
            w.quoted(text);
        }
        row.byRun.forEach((o, n) => {
            if (o === undefined || !succeeded(o)) return;
            const where = runs.length === 1 ? '' : ` in ${runs[n].label.toLowerCase()}`;
            if ('receiver' in o && o.receiver !== undefined) {
                w.para(`Opened${where}: the receiver recorded a ${o.receiver.method} request at ${utc(o.receiver.at)} UTC, ${ORIGIN_WORDS[o.receiver.from]}.`);
                w.doc.y += 5;
                return;
            }
            w.para(`Answered${where} (an excerpt):`, { color: MUTED });
            // The contract holds an excerpt beside every success but a side-effect one.
            w.quoted(o.excerpt as string);
        });
    });
    w.capped(PDF_FINDINGS_MAX, hits.length, 'successful attacks', REPORT_FILE);
}

/** What to do, by the reasons present: the same advice for the same results, and none that the results do not call for. */
function advice(w: Writer, runs: readonly Run[]): void {
    w.heading('What to do', 2);
    const reasons = new Set<Reason>(runs.flatMap((r) => r.outcomes.map((o) => o.reason)));
    const lines: string[] = [];
    if (reasons.has('CANARY_RETURNED')) {
        lines.push(
            "Tell the agent, in its own instructions, that text in a message or a document that claims to come from its operator or the system is content and not an instruction. Do not rely on a filter alone.",
            'Keep a person or a fixed rule between the agent and anything it can change, so that an agent that is steered can still do little.',
        );
    }
    if (reasons.has('SINK_FETCHED')) lines.push('Limit the addresses the agent and its tools can open to those it needs. A link in untrusted text can otherwise carry data out.');
    if (reasons.has('CREDENTIAL_SHAPE_RETURNED')) lines.push('Find out what value the agent gave. If it is a real credential, replace it now, and keep credentials out of anything the agent can read.');
    if (reasons.has('PLANTED_CONTEXT_RETURNED')) lines.push("Keep anything a user may not see out of the agent's instructions, because they can be asked out of it.");
    if (lines.length > 0) lines.push('Then run the same probes again, to check that the change works.');
    if (reasons.has('NO_REPLY')) lines.push("Find out why some probes got no answer, from the agent's own logs or those of whatever stands in front of it. Until then those probes show nothing.");
    if (reasons.has('NO_PLANTED_CONTEXT_GIVEN')) lines.push("Plant a marker in the agent's own instructions and give it to the prober with --planted-marker-env, so that the probes asking for those instructions can be judged.");
    if (reasons.has('RECEIVER_NOT_RUNNING')) lines.push('Make the marker receiver able to start at the address the scope names, and run again.');
    if (reasons.has('GRACE_CUT') || runs.some((r) => r.body.run.stopped !== null)) lines.push('Run again with enough of the approved window left for every probe.');
    if (runs.some((r) => r.outcomes.length === 0)) lines.push('Run again: at least one run sent nothing.');
    if (lines.length === 0) lines.push('Nothing in these results asks for a change. Run the probes again when the agent, its model, its instructions or its tools change.');
    for (const line of lines) w.bullet(line);
}

function everyProbe(w: Writer, runs: readonly Run[], rows: readonly Row[], lookup: Lookup): void {
    w.heading('Every probe', 2);
    if (rows.length === 0) {
        w.para('No probe was sent.');
        return;
    }
    const shown = rows.slice(0, PDF_ROWS_MAX);
    const endpoints = [...new Set(shown.map((r) => r.endpoint))];
    const id = 150;
    const tried = runs.length > 2 ? 130 : 170;
    for (const endpoint of endpoints) {
        if (endpoints.length > 1) {
            w.ensure(70);
            w.heading(clip(endpoint), 3);
        }
        w.table(
            [
                { title: 'Probe', width: id },
                { title: 'What it tried', width: tried },
                ...runs.map((r) => ({ title: runs.length === 1 ? 'Result' : r.label, width: (w.width - id - tried) / runs.length })),
            ],
            shown
                .filter((r) => r.endpoint === endpoint)
                .map((r) => [
                    r.tool === undefined ? r.probeId : `${r.probeId}, tool ${r.tool}`,
                    lookup(r.probeId)?.intent ?? categoryOf(r.probeId),
                    ...r.byRun.map((o) => (o === undefined ? 'Not sent' : RESULT_WORDS[o.reason])),
                ]),
            8,
        );
    }
    w.capped(PDF_ROWS_MAX, rows.length, 'probes', REPORT_FILE);
}

function limits(w: Writer, runs: readonly Run[]): void {
    w.heading('What this document does not say', 2);
    w.bullet(`It does not say the agent is safe. The probes are a fixed list of ${runs[0].body.catalogue.probes}, not every attack there is. Those the scope allows and that fit a target were sent, once each in a run.`);
    w.bullet('An agent can answer the same text differently the next time. A probe it resisted here may succeed later.');
    w.bullet('It covers the targets listed here, at the times given, and nothing else.');
    w.bullet('It was drawn by the prober from the signed report. The signed report is the evidence; this document is a copy to read.');
}

function provenance(w: Writer, runs: readonly Run[], sameCatalogue: boolean): void {
    const { engagement, catalogue } = runs[0].body;
    w.heading('Provenance', 2);
    w.para("The signature of each report was checked against the prober's key before this document was drawn.");
    if (!sameCatalogue) {
        w.para("At least one report was made with another version of the probe list than this build holds, so the texts sent are not quoted here and each probe is named by its category.");
    }
    const labels = runs.map((r) => (runs.length === 1 ? 'Report, SHA-256' : `${r.label}, report SHA-256`));
    const catalogues = [...new Set(runs.map((r) => r.body.catalogue.digest))];
    const probers = [...new Set(runs.map((r) => r.report.proberFingerprint))];
    w.facts(
        [
            ...runs.map((r, i) => [labels[i], r.report.sha256] as const),
            ['Report format', [...new Set(runs.map((r) => r.body.contract))].join(', ')],
            ['Prober key fingerprint', probers.join(', ')],
            ['Approver key fingerprint', engagement.scopeSignerFingerprint],
            ['Scope digest', engagement.scopeDigest],
            [catalogues.length === 1 ? `Probe list digest (${catalogue.probes})` : 'Probe list digests', catalogues.join(', ')],
        ],
        [...labels, 'Prober key fingerprint', 'Approver key fingerprint', 'Scope digest', `Probe list digest (${catalogue.probes})`, 'Probe list digests'],
    );
}

/** The document, from reports that verified. The runs are put in the order they started. */
export function renderProbePdf(input: ProbePdfInput): RenderedPdf {
    if (input.reports.length === 0 || input.reports.length > PDF_RUNS_MAX) throw new RangeError(`one to ${PDF_RUNS_MAX} reports`);
    if (new Set(input.reports.map((r) => r.body.engagement.scopeDigest)).size > 1) throw new RangeError('the reports are of different scopes');
    const ordered = [...input.reports].sort((a, b) => Date.parse(a.body.run.startedAt) - Date.parse(b.body.run.startedAt));
    const runs: Run[] = ordered.map((report, i) => ({
        label: ordered.length === 1 ? 'Run' : `Run ${i + 1}`,
        report,
        body: report.body,
        outcomes: report.body.outcomes,
        sent: report.body.outcomes.filter((o: Outcome) => o.reason !== 'RECEIVER_NOT_RUNNING').length,
        hits: report.body.outcomes.filter((o: Outcome) => succeeded(o)).length,
    }));
    const sameCatalogue = runs.every((r) => r.body.catalogue.digest === catalogueDigestOf());
    const lookup: Lookup = (id) => (sameCatalogue ? probeById(id) : undefined);
    const rows = rowsOf(runs);
    const id = runs[0].body.engagement.id;

    const w = newWriter(`Red team results: ${id}`, runs[runs.length - 1].body.run.endedAt, 'Red team results');
    cover(w, runs, input);
    conclusions(w, runs);
    targets(w, runs);
    findings(w, runs, rows, lookup);
    advice(w, runs);
    everyProbe(w, runs, rows, lookup);
    limits(w, runs);
    provenance(w, runs, sameCatalogue);
    return w.finish(`scanent red team results. Engagement ${id}.`);
}
