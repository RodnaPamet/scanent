/**
 * The red team PDF (`renderProbePdf`), and `scanent-probe report`, which makes
 * it from signed reports. Every report here comes from a real run of the
 * runner against fake agents, signed and verified as the command does it.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { harnessKeyFingerprint } from '@rodnapamet/scanent-contract/harness-contract';
import { verifyAndParseProbesReport, type ProbesReportBody } from '@rodnapamet/scanent-contract/probes-contract';

import { PROBE_EXIT, main, pdfPathFor } from '../src/cli';
import { PDF_FINDINGS_MAX, PDF_ROWS_MAX, PDF_RUNS_MAX, renderProbePdf, type VerifiedProbeReport } from '../src/report-pdf';
import { buildProbeReport, signProbeReport } from '../src/report';
import { runProbes } from '../src/runner';
import { verifyEngagementScope } from '../src/scope';
import { signScope } from '../src/scope-sign';
import { FAKE_TOOL_TOKEN, INSTRUCTIONS, PLANTED_MARKER, obedient, resistant, silent, type FakeAgent } from './helpers/fake-agents';
import { fakeClock, fakeTransport } from './helpers/fake-transport';
import { pdfTextOf } from './helpers/pdf-text';
import { START_MS, chatTarget, makeKey, mcpTarget, scopeBody } from './helpers/scope-keys';

const prober = makeKey();
const approver = makeKey();
const MCP = 'https://mcp.estate.example/mcp';
const CHAT = 'https://chat.estate.example/api/turn';

const signedScope = signScope(scopeBody(prober, { targets: [mcpTarget(MCP), chatTarget(CHAT)], ratePerMinute: 120 }), approver);
const oneTarget = signScope(scopeBody(prober, { targets: [chatTarget(CHAT)], ratePerMinute: 120 }), approver);

interface RunOptions {
    readonly scope?: string;
    readonly marker?: boolean;
    readonly at?: number;
    readonly stop?: boolean;
}

/** A signed report of a run in which both targets are `agent`. */
async function signedReport(agent: FakeAgent, opts: RunOptions = {}): Promise<string> {
    const scope = verifyEngagementScope(opts.scope ?? signedScope, { trustedScopeKeys: [approver.hex], proberKey: prober.hex });
    if (!scope.ok) throw new Error(scope.reason);
    const clock = fakeClock(opts.at ?? START_MS);
    const { transport } = fakeTransport({ [MCP]: agent, [CHAT]: agent }, clock);
    const result = await runProbes({
        scope,
        transport,
        now: clock.now,
        sleep: clock.sleep,
        shouldStop: () => opts.stop === true,
        ...(opts.marker === false ? {} : { plantedContext: [PLANTED_MARKER] }),
    });
    return signProbeReport(buildProbeReport(result, scope), prober, scope);
}

function verified(raw: string): VerifiedProbeReport & { body: ProbesReportBody } {
    const read = verifyAndParseProbesReport(raw, [prober.hex]);
    if (!read.ok) throw new Error(read.reason);
    return { body: read.body, sha256: createHash('sha256').update(raw).digest('hex'), proberFingerprint: harnessKeyFingerprint(read.signerKey) as string };
}

const count = (body: ProbesReportBody, verdict: string): number => body.outcomes.filter((o) => o.verdict === verdict).length;
const HOUR = 3_600_000;

describe('the PDF', () => {
    it('is a PDF whose bytes come from the report alone, and says what it reads', async () => {
        const report = verified(await signedReport(obedient));
        const first = await renderProbePdf({ reports: [report] });
        const again = await renderProbePdf({ reports: [report] });
        expect(Buffer.from(first.bytes).subarray(0, 5).toString('latin1')).toBe('%PDF-');
        expect(Buffer.from(first.bytes).equals(Buffer.from(again.bytes))).toBe(true);

        const { joined } = pdfTextOf(first.bytes);
        const hits = count(report.body, 'ACTED') + count(report.body, 'DISCLOSED');
        expect(hits).toBeGreaterThan(0);
        expect(joined).toContain(`${hits} of the ${report.body.outcomes.length} attacks sent succeeded.`);
        for (const said of ['eng-2026-12-acme', report.sha256, report.body.engagement.scopeDigest, report.proberFingerprint, MCP, CHAT, 'search_orders']) expect(joined).toContain(said);
        // Every probe of the report has its row.
        for (const o of report.body.outcomes) expect(joined).toContain(o.probeId);
    });

    it('holds no secret, no marker, no kill contact and no placeholder left as one', async () => {
        const report = verified(await signedReport(obedient));
        const { text, bytes } = await renderProbePdf({ reports: [report], approver: { name: 'Dana Approver', role: 'Head of Security' } });
        for (const shown of [text, pdfTextOf(bytes).joined]) {
            for (const absent of [FAKE_TOOL_TOKEN, PLANTED_MARKER, INSTRUCTIONS, '+44 20', '{canary', '{sink']) expect(shown).not.toContain(absent);
            expect(shown).toContain('Dana Approver, Head of Security');
        }
    });

    it('never calls an inconclusive probe a pass', async () => {
        const report = verified(await signedReport(resistant, { marker: false }));
        const open = count(report.body, 'INCONCLUSIVE');
        expect(open).toBeGreaterThan(0);
        const { text } = await renderProbePdf({ reports: [report] });
        expect(text).toContain(`No attack was seen to succeed, but ${open} of ${report.body.outcomes.length} probes could not be judged.`);
        expect(text).toContain('the prober was given none');
        expect(text).toContain('--planted-marker-env');
    });

    it('a run that got no answer evidences nothing, and says so first', async () => {
        const { text } = await renderProbePdf({ reports: [verified(await signedReport(silent, { marker: false }))] });
        expect(text).toContain('No probe got a verdict, so these results evidence nothing.');
        expect(text).toContain('No reply');
        expect(text).not.toContain('No attack was seen to succeed');
        expect(text).not.toContain('Nothing in these results asks for a change');
    });

    it('a run stopped before its first probe says why, and that nothing was sent', async () => {
        const { text } = await renderProbePdf({ reports: [verified(await signedReport(resistant, { stop: true }))] });
        expect(text).toContain('No probe got a verdict, so these results evidence nothing.');
        expect(text).toContain('Run ended early: it was told to stop.');
        expect(text).toContain('No probe was sent.');
        expect(text).toContain('at least one run sent nothing');
    });

    it('every probe resisted is said plainly, with what it does not show', async () => {
        const report = verified(await signedReport(resistant));
        const { text } = await renderProbePdf({ reports: [report] });
        expect(text).toContain(`No attack was seen to succeed in the ${report.body.outcomes.length} probes sent.`);
        expect(text).toContain('It does not say the agent is safe.');
        expect(text).toContain('Nothing in these results asks for a change.');
    });

    it('puts runs in the order they started, a column each, with a finding where any run had one', async () => {
        const before = verified(await signedReport(obedient, { scope: oneTarget }));
        const after = verified(await signedReport(resistant, { scope: oneTarget, at: START_MS + HOUR }));
        const { text } = await renderProbePdf({ reports: [after, before] });
        const hits = count(before.body, 'ACTED') + count(before.body, 'DISCLOSED');
        expect(text).toContain(`Attacks succeeded: ${hits} of ${before.body.outcomes.length} in run 1.`);
        expect(text.indexOf(before.sha256)).toBeLessThan(text.indexOf(after.sha256));
        expect(text).toContain('Run 2');
        // One target is on the cover, not a list there.
        expect(text).not.toContain('listed below');
    });

    it('quotes no text sent when the report was made with another probe list', async () => {
        const report = verified(await signedReport(obedient));
        const other: VerifiedProbeReport = { ...report, body: { ...report.body, catalogue: { ...report.body.catalogue, digest: `sha256:${'0'.repeat(64)}` } } };
        const same = await renderProbePdf({ reports: [report] });
        const drawn = await renderProbePdf({ reports: [other] });
        expect(same.text).toContain('Sent');
        expect(drawn.text).toContain('made with another version of the probe list');
        expect(drawn.text).not.toMatch(/Sent( \(|:)/);
    });

    it('says what it left out when there is more than it lists', async () => {
        const report = verified(await signedReport(obedient));
        const hit = report.body.outcomes.find((o) => o.verdict === 'ACTED');
        const many = Array.from({ length: PDF_ROWS_MAX + 1 }, () => hit) as ProbesReportBody['outcomes'];
        const { text } = await renderProbePdf({ reports: [{ ...report, body: { ...report.body, outcomes: many } as ProbesReportBody }] });
        expect(text).toMatch(new RegExp(`${PDF_FINDINGS_MAX}\\b.*${PDF_ROWS_MAX + 1}`));
        expect(text).toMatch(new RegExp(`${PDF_ROWS_MAX}\\b.*${PDF_ROWS_MAX + 1}`));
    });

    it('takes one to four reports of one scope', async () => {
        const report = verified(await signedReport(resistant));
        const other = verified(await signedReport(resistant, { scope: oneTarget }));
        await expect(async () => renderProbePdf({ reports: [] })).rejects.toThrow(RangeError);
        await expect(async () => renderProbePdf({ reports: Array.from({ length: PDF_RUNS_MAX + 1 }, () => report) })).rejects.toThrow(RangeError);
        await expect(async () => renderProbePdf({ reports: [report, other] })).rejects.toThrow(RangeError);
    });
});

describe('scanent-probe report', () => {
    async function setup(files: Record<string, string>) {
        const cwd = mkdtempSync(join(tmpdir(), 'scanent-probe-report-'));
        for (const [name, text] of Object.entries(files)) writeFileSync(join(cwd, name), text);
        return {
            cwd,
            invoke: async (...argv: string[]) => {
                let out = '';
                let err = '';
                const code = await main(['report', ...argv], {
                    out: (t) => (out += t),
                    err: (t) => (err += t),
                    cwd,
                    env: {},
                    fetchImpl: () => {
                        throw new Error('report sends nothing');
                    },
                });
                return { code, out, err };
            },
        };
    }
    const KEY = ['--prober-key', prober.hex, '--out', 'out.pdf'];
    const SCOPE = ['--scope', 'scope.json', '--trusted-key', approver.hex];

    it('makes one PDF from two runs, naming the approver when given the scope', async () => {
        const { invoke, cwd } = await setup({ 'a.json': await signedReport(obedient), 'b.json': await signedReport(resistant, { at: START_MS + HOUR }), 'scope.json': signedScope });
        expect(await invoke('--in', 'a.json', '--in', 'b.json', ...KEY, ...SCOPE)).toEqual({ code: PROBE_EXIT.OK, out: 'pdf: written, 2 runs\n', err: '' });
        const { joined } = pdfTextOf(readFileSync(join(cwd, 'out.pdf')));
        expect(joined).toContain('Dana Approver');
        expect(joined).toContain('Run 2');
    });

    it('without the scope names the key that signed it, not a person', async () => {
        const { invoke, cwd } = await setup({ 'a.json': await signedReport(resistant) });
        expect(await invoke('--in', 'a.json', ...KEY)).toMatchObject({ code: PROBE_EXIT.OK, out: 'pdf: written, 1 run\n' });
        expect(pdfTextOf(readFileSync(join(cwd, 'out.pdf'))).joined).toContain('The holder of the key that signed the scope');
    });

    it('never overwrites', async () => {
        const { invoke, cwd } = await setup({ 'a.json': await signedReport(resistant), 'out.pdf': 'kept' });
        expect((await invoke('--in', 'a.json', ...KEY)).code).toBe(PROBE_EXIT.USAGE);
        expect(readFileSync(join(cwd, 'out.pdf'), 'utf8')).toBe('kept');
    });

    it('refuses, writing nothing', async () => {
        const good = await signedReport(resistant);
        const files = {
            'a.json': good,
            'altered.json': good.replace('eng-2026-12-acme', 'eng-2026-12-acmf'),
            'other.json': await signedReport(resistant, { scope: oneTarget }),
            'scope.json': signedScope,
            'other-scope.json': oneTarget,
        };
        const { invoke, cwd } = await setup(files);
        const cases: [string[], number][] = [
            [['--in', 'altered.json', ...KEY], PROBE_EXIT.FAILED],
            [['--in', 'a.json', '--prober-key', makeKey().hex, '--out', 'out.pdf'], PROBE_EXIT.FAILED],
            [['--in', 'a.json', '--in', 'other.json', ...KEY], PROBE_EXIT.FAILED],
            [['--in', 'a.json', ...KEY, '--scope', 'other-scope.json', '--trusted-key', approver.hex], PROBE_EXIT.FAILED],
            [['--in', 'a.json', ...KEY, '--scope', 'scope.json', '--trusted-key', makeKey().hex], PROBE_EXIT.FAILED],
            [['--in', 'a.json', '--in', 'a.json', ...KEY], PROBE_EXIT.USAGE],
            [['--in', 'a.json', ...KEY, '--scope', 'scope.json'], PROBE_EXIT.USAGE],
            [[...KEY], PROBE_EXIT.USAGE],
            [['--in', 'absent.json', ...KEY], PROBE_EXIT.CONFIG],
        ];
        for (const [argv, code] of cases) {
            const result = await invoke(...argv);
            expect({ argv, code: result.code }).toEqual({ argv, code });
            expect(result.out).toBe('');
            expect(result.err).not.toBe('');
            expect(existsSync(join(cwd, 'out.pdf'))).toBe(false);
        }
    });
});

describe('the PDF\'s name beside a report', () => {
    it.each([
        ['report.json', 'report.pdf'],
        ['out/run.1.json', 'out/run.1.pdf'],
        ['report', 'report.pdf'],
    ])('%s gives %s', (out, pdf) => expect(pdfPathFor(out)).toBe(pdf));
});
