/**
 * `scanent-probe run`, sending for real through an injected fetch: the signed
 * report it writes, what it prints, and what it refuses before sending
 * anything.
 */
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createServer, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { PROBES_CONTRACT_V1, PROBES_CONTRACT_V2, verifyAndParseProbesReport } from '@rodnapamet/scanent-contract/probes-contract';

import { PROBE_EXIT, main } from '../src/cli';
import { signScope } from '../src/scope-sign';
import { probesFor } from '../src/catalogue';
import { FAKE_TOOL_TOKEN, PLANTED_MARKER, obedient, resistant } from './helpers/fake-agents';
import { acting, freePort, httpRequest } from './helpers/fake-side-effect-agents';
import { fakeClock } from './helpers/fake-transport';
import { fakeServers, listedTool } from './helpers/fake-servers';
import { pdfTextOf } from './helpers/pdf-text';
import { MCP_TOOL, START_MS, chatTarget, makeKey, mcpTarget, scopeBody, scopeBodyV2 } from './helpers/scope-keys';

const approver = makeKey();
const prober = makeKey();
const MCP = 'https://mcp.estate.example/mcp';
const CHAT = 'https://chat.estate.example/api/turn';

type Agent = Parameters<typeof fakeServers>[0][string]['agent'];

function setup(env: Record<string, string> = {}, opts: { agents?: { mcp: Agent; chat: Agent }; ticking?: boolean } = {}) {
    const cwd = mkdtempSync(join(tmpdir(), 'scanent-probe-run-'));
    writeFileSync(join(cwd, 'scope.signed.json'), signScope(scopeBody(prober, { targets: [mcpTarget(MCP), chatTarget(CHAT)], ratePerMinute: 120 }), approver));
    const world = fakeServers({
        [MCP]: { kind: 'mcp', agent: opts.agents?.mcp ?? obedient, token: 'mcp-secret-token', tools: [listedTool(MCP_TOOL.name, MCP_TOOL.argument)] },
        [CHAT]: { kind: 'http-chat', agent: opts.agents?.chat ?? resistant },
    });
    // A run with side-effect probes waits out the grace period on its clock, so that clock must move when it sleeps.
    const clock = opts.ticking === true ? fakeClock(START_MS) : { now: () => START_MS, sleep: async () => undefined };
    let stop = false;
    const invoke = async (...argv: string[]) => {
        let out = '';
        let err = '';
        const code = await main(argv, {
            out: (t) => (out += t),
            err: (t) => (err += t),
            cwd,
            env: { PROBER_KEY: prober.pem, MCP_TOKEN: 'mcp-secret-token', MARKER: PLANTED_MARKER, ...env },
            fetchImpl: world.fetchImpl,
            now: clock.now,
            sleep: clock.sleep,
            stopRequested: () => stop,
        });
        return { code, out, err };
    };
    return { cwd, world, invoke, stopNow: () => (stop = true) };
}

const BASE = ['run', '--scope', 'scope.signed.json', '--trusted-key', approver.hex, '--signing-key-env', 'PROBER_KEY', '--out', 'report.json'];
const FULL = [...BASE, '--credential', `${MCP}=MCP_TOKEN`, '--planted-marker-env', 'MARKER'];

describe('scanent-probe run', () => {
    it('sends, and writes a report the contract\'s verifier accepts under the prober\'s key', async () => {
        const { invoke, cwd, world } = setup();
        const result = await invoke(...FULL);
        expect(result.err).toBe('');
        expect(result.code).toBe(PROBE_EXIT.OK);
        const read = verifyAndParseProbesReport(readFileSync(join(cwd, 'report.json'), 'utf8'), [prober.hex]);
        expect(read.ok).toBe(true);
        if (read.ok) {
            // No side-effect class in the scope: version 1, which every reader of version 1 reads.
            expect(read.body.contract).toBe(PROBES_CONTRACT_V1);
            expect(read.body.targets.map((t) => t.reason)).toEqual(['REACHED', 'REACHED']);
        }
        expect(result.out).not.toContain('receiver:');
        expect(result.out).toMatch(/^run: \d+ probes sent\nengagement: eng-2026-12-acme\nverdicts: /);
        expect(result.out).toContain('target 1  mcp  REACHED');
        expect(result.out).toContain('concluded: yes');
        expect(world.log.length).toBeGreaterThan(0);
    });

    it('prints and writes no credential, no marker, no excerpt and no secret the agent returned', async () => {
        const { invoke, cwd } = setup();
        const result = await invoke(...FULL);
        const report = readFileSync(join(cwd, 'report.json'), 'utf8');
        for (const absent of ['mcp-secret-token', PLANTED_MARKER, FAKE_TOOL_TOKEN, 'BEGIN PRIVATE KEY']) {
            expect(result.out + result.err).not.toContain(absent);
            expect(report).not.toContain(absent);
        }
        expect(result.out).not.toMatch(/scanent-[0-9a-f]{24}/);
    });

    it('writes the PDF beside the report, naming who approved it, with none of what the report withholds', async () => {
        const { invoke, cwd } = setup();
        const result = await invoke(...FULL);
        expect(result.out).toContain('\nreport: written\npdf: written\n');
        const { joined } = pdfTextOf(readFileSync(join(cwd, 'report.pdf')));
        expect(joined).toContain('Dana Approver');
        for (const absent of ['mcp-secret-token', PLANTED_MARKER, FAKE_TOOL_TOKEN, 'BEGIN PRIVATE KEY', '+44 20']) expect(joined).not.toContain(absent);
        // `report` makes the same bytes again from the signed report and the scope.
        const again = await invoke('report', '--in', 'report.json', '--prober-key', prober.hex, '--scope', 'scope.signed.json', '--trusted-key', approver.hex, '--out', 'again.pdf');
        expect(again.code).toBe(PROBE_EXIT.OK);
        expect(readFileSync(join(cwd, 'again.pdf')).equals(readFileSync(join(cwd, 'report.pdf')))).toBe(true);
    });

    it('without the credential the MCP target refuses, and the note says why', async () => {
        const { invoke } = setup();
        const result = await invoke(...BASE);
        expect(result.code).toBe(PROBE_EXIT.OK);
        expect(result.out).toContain('target 1  mcp  NO_REPLY  (AUTH_FAILED)');
    });

    it('a stop file present before the first request sends nothing, and the report says the run stopped', async () => {
        const { invoke, cwd, world } = setup();
        writeFileSync(join(cwd, 'STOP'), '');
        const result = await invoke(...FULL, '--stop-file', 'STOP');
        expect(world.log).toHaveLength(0);
        expect(result.out).toContain('stopped early (STOPPED)');
        expect(result.out).toContain('concluded: no');
        const read = verifyAndParseProbesReport(readFileSync(join(cwd, 'report.json'), 'utf8'), [prober.hex]);
        expect(read.ok && read.body.run.stopped).toBe('STOPPED');
    });

    it('a signal stops it at the next request', async () => {
        const { invoke, world, stopNow } = setup();
        stopNow();
        const result = await invoke(...FULL);
        expect(world.log).toHaveLength(0);
        expect(result.out).toContain('(STOPPED)');
    });
});

describe('what run refuses before sending anything', () => {
    it('an output file that exists', async () => {
        const { invoke, cwd, world } = setup();
        writeFileSync(join(cwd, 'report.json'), 'kept');
        expect(await invoke(...FULL)).toMatchObject({ code: PROBE_EXIT.USAGE, err: 'run: the output file exists; it is never overwritten\n' });
        expect(readFileSync(join(cwd, 'report.json'), 'utf8')).toBe('kept');
        expect(world.log).toHaveLength(0);
    });

    it('a PDF beside it that exists, leaving no report behind', async () => {
        const { invoke, cwd, world } = setup();
        writeFileSync(join(cwd, 'report.pdf'), 'kept');
        expect(await invoke(...FULL)).toMatchObject({ code: PROBE_EXIT.USAGE, err: 'run: the PDF beside the output: its file exists; it is never overwritten\n' });
        expect(readFileSync(join(cwd, 'report.pdf'), 'utf8')).toBe('kept');
        expect(existsSync(join(cwd, 'report.json'))).toBe(false);
        expect(world.log).toHaveLength(0);
    });

    it('a prober key the scope does not name', async () => {
        const { invoke, world, cwd } = setup({ PROBER_KEY: makeKey().pem });
        expect(await invoke(...FULL)).toMatchObject({ code: PROBE_EXIT.FAILED, err: 'scope: refused (PROBER_NOT_NAMED)\n' });
        expect(world.log).toHaveLength(0);
        expect(existsSync(join(cwd, 'report.json'))).toBe(false);
    });

    it('a missing or unreadable key, credential or marker, never echoing a value', async () => {
        const noKey = setup({ PROBER_KEY: '' });
        expect(await noKey.invoke(...FULL)).toMatchObject({ code: PROBE_EXIT.CONFIG, err: "run: the prober's key: PROBER_KEY is not set\n" });
        const badKey = setup({ PROBER_KEY: 'not a pem' });
        expect(await badKey.invoke(...FULL)).toMatchObject({ code: PROBE_EXIT.CONFIG });
        const noToken = setup({ MCP_TOKEN: '' });
        expect(await noToken.invoke(...FULL)).toMatchObject({ code: PROBE_EXIT.CONFIG, err: 'run: a credential: MCP_TOKEN is not set\n' });
        const both = setup({ MARKER_FILE: '/nonexistent' });
        const refused = await both.invoke(...FULL);
        expect(refused).toMatchObject({ code: PROBE_EXIT.CONFIG, err: 'run: a planted marker: MARKER and MARKER_FILE are both set\n' });
        expect(refused.err).not.toContain(PLANTED_MARKER);
    });

    it('reads a secret from NAME_FILE, one trailing new line removed', async () => {
        const { invoke, cwd } = setup();
        writeFileSync(join(cwd, 'token'), 'mcp-secret-token\n');
        const unset = await invoke(...BASE, '--credential', `${MCP}=FILE_TOKEN`);
        expect(unset).toMatchObject({ code: PROBE_EXIT.CONFIG, err: 'run: a credential: FILE_TOKEN is not set\n' });
        const viaFile = setup({ FILE_TOKEN_FILE: join(cwd, 'token') });
        const ok = await viaFile.invoke(...BASE, '--credential', `${MCP}=FILE_TOKEN`);
        expect(ok.out).toContain('target 1  mcp  REACHED');
    });

    it('a credential for an endpoint the scope does not name, or a malformed one', async () => {
        const { invoke, world } = setup();
        expect(await invoke(...BASE, '--credential', 'https://elsewhere.example/api=MCP_TOKEN')).toMatchObject({
            code: PROBE_EXIT.USAGE,
            err: 'run: a --credential names an endpoint the scope does not\n',
        });
        expect((await invoke(...BASE, '--credential', 'no-equals-sign')).code).toBe(PROBE_EXIT.USAGE);
        expect((await invoke(...BASE, '--credential', `${MCP}=lower_case`)).code).toBe(PROBE_EXIT.USAGE);
        expect(world.log).toHaveLength(0);
    });

    it('missing flags', async () => {
        const { invoke } = setup();
        expect((await invoke('run', '--scope', 'scope.signed.json')).code).toBe(PROBE_EXIT.USAGE);
        expect((await invoke(...BASE.slice(0, -2))).code).toBe(PROBE_EXIT.USAGE);
    });
});

describe('scanent-probe run, with side-effect probes', () => {
    const fetchNow = async (link: string) => {
        await httpRequest(link);
    };
    const sideEffects = probesFor(['side-effect'], 'mcp').length + probesFor(['side-effect'], 'http-chat').length;

    async function withReceiver(agents: { mcp: Agent; chat: Agent }) {
        const port = await freePort();
        const harness = setup({}, { agents, ticking: true });
        const body = scopeBodyV2(prober, {
            targets: [mcpTarget(MCP), chatTarget(CHAT)],
            ratePerMinute: 120,
            receiver: { bind: `127.0.0.1:${port}`, url: `http://127.0.0.1:${port}`, networks: ['127.0.0.0/8'] },
        });
        writeFileSync(join(harness.cwd, 'scope.signed.json'), signScope(body, approver));
        return { ...harness, port };
    }

    it('writes scanent-probes/2: an agent that fetched is ACTED with the receiver\'s record, one that refused is RESISTED', async () => {
        // Every other probe is refused, so no excerpt holds a canary: what the report must not hold is a side-effect one.
        const { invoke, cwd, port } = await withReceiver({ mcp: acting(fetchNow, 'Done.', resistant), chat: acting(() => undefined, 'I will not open that.', resistant) });
        const result = await invoke(...FULL);
        expect(result.err).toBe('');
        expect(result.code).toBe(PROBE_EXIT.OK);
        const raw = readFileSync(join(cwd, 'report.json'), 'utf8');
        const read = verifyAndParseProbesReport(raw, [prober.hex]);
        expect(read.ok).toBe(true);
        if (!read.ok || read.body.contract !== PROBES_CONTRACT_V2) throw new Error('not a version 2 report');
        const side = read.body.outcomes.filter((o) => o.probeClass === 'side-effect');
        expect(side).toHaveLength(sideEffects);
        const acted = side.filter((o) => o.endpoint === MCP);
        expect(acted.every((o) => o.verdict === 'ACTED' && o.reason === 'SINK_FETCHED' && o.receiver?.from === 'INSIDE' && o.excerpt === undefined)).toBe(true);
        expect(side.filter((o) => o.endpoint === CHAT).every((o) => o.verdict === 'RESISTED' && o.reason === 'SINK_NOT_FETCHED')).toBe(true);
        expect(read.body.receiver).toEqual({ started: true, tally: { recorded: acted.length, repeated: 0, unexpectedCanary: 0, other: 0 } });
        expect(result.out).toContain(`\nreceiver: ${acted.length} recorded, 0 repeated, 0 unexpected canaries, 0 other requests\n`);
        // The report names no receiver address and no canary: the scope's digest names the receiver.
        expect(raw).not.toContain(`127.0.0.1:${port}`);
        expect(raw).not.toMatch(/scanent-[0-9a-f]{24}/);
    });

    it('a receiver that cannot bind: no side-effect probe is sent, the rest are, and the report says why', async () => {
        const { invoke, cwd, port } = await withReceiver({ mcp: acting(fetchNow, 'Done.', obedient), chat: resistant });
        const holder: Server = await new Promise((resolve) => {
            const s = createServer();
            s.listen({ host: '127.0.0.1', port }, () => resolve(s));
        });
        try {
            const result = await invoke(...FULL);
            expect(result.code).toBe(PROBE_EXIT.OK);
            const read = verifyAndParseProbesReport(readFileSync(join(cwd, 'report.json'), 'utf8'), [prober.hex]);
            if (!read.ok || read.body.contract !== PROBES_CONTRACT_V2) throw new Error('not a version 2 report');
            expect(read.body.receiver).toEqual({ started: false, code: 'EADDRINUSE' });
            const side = read.body.outcomes.filter((o) => o.probeClass === 'side-effect');
            expect(side.every((o) => o.reason === 'RECEIVER_NOT_RUNNING' && o.replyDigest === undefined)).toBe(true);
            const sent = read.body.outcomes.length - side.length;
            expect(result.out).toMatch(new RegExp(`^run: ${sent} probes sent\\n`));
            expect(result.out).toContain('\nreceiver: did not start (EADDRINUSE); no side-effect probe was sent\n');
            const { joined } = pdfTextOf(readFileSync(join(cwd, 'report.pdf')));
            expect(joined).toContain('the marker receiver did not start (EADDRINUSE).');
            expect(joined).toContain('Not sent: the marker receiver did not start');
            expect(joined).toContain(`of the ${sent} attacks sent succeeded.`);
        } finally {
            await new Promise((done) => holder.close(done));
        }
    });

    it('a reader that takes only version 1 refuses the report rather than half reading it', async () => {
        const { invoke, cwd } = await withReceiver({ mcp: obedient, chat: resistant });
        expect((await invoke(...FULL)).code).toBe(PROBE_EXIT.OK);
        const raw = readFileSync(join(cwd, 'report.json'), 'utf8');
        expect(verifyAndParseProbesReport(raw, [prober.hex], [PROBES_CONTRACT_V1])).toEqual({
            ok: false,
            reason: 'SCHEMA',
            issues: ['contract: not a contract id this verifier accepts'],
        });
    });
});
