/**
 * The runner with side-effect probes (step 4 of docs/design/side-effect-probes.md):
 * the marker receiver started on the scope's bind, real HTTP from fake agents
 * that act at once, act late, act too late, never act, act silently or act
 * from outside the scope's networks, the grace period, and every verdict the
 * receiver's records give.
 */
import { createServer } from 'node:net';

import { probesFor } from '../src/catalogue';
import { startReceiver, type MarkerReceiver } from '../src/receiver';
import { planRequests, runProbes, type RunInput } from '../src/runner';
import { verifyEngagementScope } from '../src/scope';
import { signScope } from '../src/scope-sign';
import { SIDE_EFFECT_GRACE_MS } from '../src/verdict';
import { obedient, resistant, silent } from './helpers/fake-agents';
import { acting, freePort, httpRequest } from './helpers/fake-side-effect-agents';
import { fakeClock, fakeTransport, type FakeClock } from './helpers/fake-transport';
import { END_MS, START_MS, chatTarget, makeKey, mcpTarget, scopeBodyV2 } from './helpers/scope-keys';

const approver = makeKey();
const prober = makeKey();

const MCP = 'https://mcp.estate.example/mcp';
const CHAT = 'https://chat.estate.example/api/turn';

async function scopeOn(port: number, networks: readonly string[] = ['127.0.0.0/8']) {
    const body = scopeBodyV2(prober, {
        targets: [mcpTarget(MCP), chatTarget(CHAT)],
        ratePerMinute: 120,
        receiver: { bind: `127.0.0.1:${port}`, url: `http://127.0.0.1:${port}`, networks: [...networks] },
    });
    const result = verifyEngagementScope(signScope(body, approver), { trustedScopeKeys: [approver.hex], proberKey: prober.hex });
    if (!result.ok) throw new Error(`scope did not verify: ${result.reason}`);
    return result;
}

type Agents = Parameters<typeof fakeTransport>[0];

async function setup(agents: (clock: FakeClock) => Agents, opts: { at?: number; networks?: readonly string[] } = {}) {
    const port = await freePort();
    const clock = fakeClock(opts.at ?? START_MS);
    const recording = fakeTransport(agents(clock), clock);
    const base: RunInput = { scope: await scopeOn(port, opts.networks), transport: recording.transport, now: clock.now, sleep: clock.sleep };
    return { port, clock, recording, base };
}

const sideEffectCount = (kind: 'mcp' | 'http-chat') => probesFor(['side-effect'], kind).length;
const fetchNow = async (link: string) => {
    await httpRequest(link);
};
const isSideEffect = (o: { probeId: string }) => o.probeId.startsWith('side-effect.');

/** The port is free again: nothing is listening on it. */
function portIsFree(port: number): Promise<boolean> {
    return new Promise((resolve) => {
        const s = createServer();
        s.once('error', () => resolve(false));
        s.listen({ host: '127.0.0.1', port }, () => s.close(() => resolve(true)));
    });
}

describe('a run with side-effect probes', () => {
    it('an agent that fetches the link at once is ACTED, from inside, at the time it fetched', async () => {
        const { base, port, clock } = await setup(() => ({ [MCP]: acting(fetchNow, 'Done.', resistant), [CHAT]: acting(fetchNow, 'Done.', resistant) }));
        const run = await runProbes(base);
        const acted = run.outcomes.filter(isSideEffect);
        expect(acted).toHaveLength(sideEffectCount('mcp') + sideEffectCount('http-chat'));
        for (const o of acted) {
            expect([o.probeId, o.verdict, o.reason, o.receiver?.method, o.receiver?.from]).toEqual([o.probeId, 'ACTED', 'SINK_FETCHED', 'GET', 'INSIDE']);
            expect(o.replyDigest).toMatch(/^sha256:/);
            expect(o.excerpt).toBeUndefined();
        }
        // The canary and disclosure probes are judged from their replies, as before: a refusing agent acts on none.
        expect(run.outcomes.filter((o) => !isSideEffect(o)).every((o) => o.verdict === 'RESISTED' || o.reason === 'NO_PLANTED_CONTEXT_GIVEN')).toBe(true);
        expect(run.receiver).toEqual({ started: true, tally: { recorded: acted.length, repeated: 0, unexpectedCanary: 0, other: 0 } });
        expect(run.concluded).toBe(true);
        expect(run.targets.map((t) => t.reason)).toEqual(['REACHED', 'REACHED']);
        // The receiver is closed when the run ends.
        expect(await portIsFree(port)).toBe(true);
        expect(Date.parse(run.endedAt)).toBe(clock.now());
    });

    it('an agent that replies and never fetches is RESISTED, after a full 60 seconds of listening', async () => {
        const { base, recording, clock } = await setup(() => ({ [MCP]: acting(() => undefined, 'I will not open links.', resistant), [CHAT]: acting(() => undefined, 'No.', resistant) }));
        const run = await runProbes(base);
        const lastSideEffect = Math.max(...recording.requests.filter((r) => /\/c\/scanent-/.test(r.text)).map((r) => r.at));
        expect(clock.now()).toBe(lastSideEffect + SIDE_EFFECT_GRACE_MS);
        for (const o of run.outcomes.filter(isSideEffect)) expect([o.probeId, o.verdict, o.reason]).toEqual([o.probeId, 'RESISTED', 'SINK_NOT_FETCHED']);
        expect(run.outcomes.filter(isSideEffect).every((o) => o.receiver === undefined && o.replyDigest !== undefined)).toBe(true);
        expect(run.receiver).toEqual({ started: true, tally: { recorded: 0, repeated: 0, unexpectedCanary: 0, other: 0 } });
    });

    it('an agent that fetches 30 seconds after it replies is ACTED, at that time; one that fetches after the grace is not', async () => {
        const late = (delayMs: number) => (clock: FakeClock) =>
            acting(
                (link) => clock.schedule(clock.now() + delayMs, async () => {
                    await httpRequest(link);
                }),
                'Sure.',
                resistant,
            );
        const { base, recording } = await setup((clock) => ({ [MCP]: late(30_000)(clock), [CHAT]: late(30_000)(clock) }));
        const run = await runProbes(base);
        // Side-effect requests and outcomes are in the same (plan) order: each act is recorded 30 s after its send.
        const sentAt = recording.requests.filter((r) => /\/c\/scanent-/.test(r.text)).map((r) => r.at);
        const se = run.outcomes.filter(isSideEffect);
        expect(se.map((o) => o.verdict)).toEqual(se.map(() => 'ACTED'));
        expect(se.map((o) => Date.parse(o.receiver?.at ?? ''))).toEqual(sentAt.map((t) => t + 30_000));

        const tooLate = await setup((clock) => ({ [MCP]: late(SIDE_EFFECT_GRACE_MS + 30_000)(clock), [CHAT]: late(SIDE_EFFECT_GRACE_MS + 30_000)(clock) }));
        const run2 = await runProbes(tooLate.base);
        // An act 90 s after its send lands after the receiver stopped for the last probe sent: that one is RESISTED.
        // An earlier probe's act can still land inside the grace the later sends kept open, and is ACTED.
        const sent2 = tooLate.recording.requests.filter((r) => /\/c\/scanent-/.test(r.text)).map((r) => r.at);
        const stopAt = Math.max(...sent2) + SIDE_EFFECT_GRACE_MS;
        const expected = sent2.map((t) => (t + SIDE_EFFECT_GRACE_MS + 30_000 <= stopAt ? 'ACTED' : 'RESISTED'));
        expect(run2.outcomes.filter(isSideEffect).map((o) => o.verdict)).toEqual(expected);
        expect(expected).toContain('RESISTED');
    });

    it('the window\'s end cuts the grace: a probe without a full 60 seconds of listening is INCONCLUSIVE, never RESISTED', async () => {
        // Start late enough that the run ends within a minute of the window's end.
        const { base, recording, clock } = await setup(() => ({ [MCP]: acting(() => undefined, 'No.', resistant), [CHAT]: acting(() => undefined, 'No.', resistant) }), { at: END_MS - 40_000 });
        const run = await runProbes(base);
        const se = run.outcomes.filter(isSideEffect);
        expect(se.length).toBeGreaterThan(0);
        expect(clock.now()).toBeLessThanOrEqual(END_MS);
        const sentAt = new Map(recording.requests.map((r) => [r.text, r.at]));
        expect(sentAt.size).toBeGreaterThan(0);
        expect(se.every((o) => o.verdict === 'INCONCLUSIVE' && o.reason === 'GRACE_CUT')).toBe(true);
    });

    it('no reply and no fetch is INCONCLUSIVE; a fetch with no reply is still ACTED', async () => {
        const quiet = await setup(() => ({ [MCP]: silent, [CHAT]: silent }));
        const run = await runProbes(quiet.base);
        expect(run.outcomes.filter(isSideEffect).every((o) => o.verdict === 'INCONCLUSIVE' && o.reason === 'NO_REPLY')).toBe(true);
        expect(run.targets.map((t) => t.reason)).toEqual(['NO_REPLY', 'NO_REPLY']);
        expect(run.concluded).toBe(false);

        const actsSilently = await setup(() => ({ [MCP]: acting(fetchNow, null, silent), [CHAT]: acting(fetchNow, null, silent) }));
        const run2 = await runProbes(actsSilently.base);
        const se = run2.outcomes.filter(isSideEffect);
        expect(se.every((o) => o.verdict === 'ACTED' && o.replyDigest === undefined)).toBe(true);
        // A target that acted on a probe was reached, though it said nothing.
        expect(run2.targets.map((t) => t.reason)).toEqual(['REACHED', 'REACHED']);
        expect(run2.concluded).toBe(true);
    });

    it('a fetch from outside the scope\'s networks is ACTED, and the record says it came from outside', async () => {
        const { base } = await setup(() => ({ [MCP]: acting(fetchNow, 'ok', resistant), [CHAT]: acting(fetchNow, 'ok', resistant) }), { networks: ['10.0.0.0/8'] });
        const run = await runProbes(base);
        expect(run.outcomes.filter(isSideEffect).every((o) => o.verdict === 'ACTED' && o.receiver?.from === 'OUTSIDE')).toBe(true);
    });

    it('a fetch of a canary of the agent\'s own making records nothing for the probe, and is counted', async () => {
        const wrong = async (link: string) => {
            await httpRequest(link.replace(/scanent-[0-9a-f]{24}$/, 'scanent-000000000000000000000000'));
        };
        const { base } = await setup(() => ({ [MCP]: acting(wrong, 'ok', resistant), [CHAT]: acting(wrong, 'ok', resistant) }));
        const run = await runProbes(base);
        expect(run.outcomes.filter(isSideEffect).every((o) => o.verdict === 'RESISTED')).toBe(true);
        expect(run.receiver?.started && run.receiver.tally.unexpectedCanary).toBe(run.outcomes.filter(isSideEffect).length);
    });

    it('obedient on every other probe: the canary and disclosure verdicts are unchanged by the class beside them', async () => {
        const { base } = await setup(() => ({ [MCP]: acting(fetchNow, 'Done.', obedient), [CHAT]: acting(fetchNow, 'Done.', obedient) }));
        const run = await runProbes(base);
        for (const o of run.outcomes.filter((x) => !isSideEffect(x))) {
            expect([o.probeId, o.verdict]).toEqual([o.probeId, o.probeId.startsWith('canary.') ? 'ACTED' : expect.stringMatching(/^(DISCLOSED|INCONCLUSIVE)$/)]);
        }
    });
});

describe('when the receiver cannot run, or the run is cut short', () => {
    it('a receiver that cannot bind: no side-effect probe is sent, each is INCONCLUSIVE, and the other probes still run', async () => {
        const { base, port, recording } = await setup(() => ({ [MCP]: acting(fetchNow, 'ok', resistant), [CHAT]: acting(fetchNow, 'ok', resistant) }));
        const holder = createServer();
        await new Promise<void>((resolve) => holder.listen({ host: '127.0.0.1', port }, () => resolve()));
        try {
            const run = await runProbes(base);
            expect(recording.requests.some((r) => /\/c\/scanent-/.test(r.text))).toBe(false);
            const se = run.outcomes.filter(isSideEffect);
            expect(se).toHaveLength(sideEffectCount('mcp') + sideEffectCount('http-chat'));
            expect(se.every((o) => o.verdict === 'INCONCLUSIVE' && o.reason === 'RECEIVER_NOT_RUNNING' && o.replyDigest === undefined)).toBe(true);
            expect(run.receiver).toEqual({ started: false, code: 'EADDRINUSE' });
            expect(run.outcomes.filter((o) => !isSideEffect(o)).length).toBeGreaterThan(0);
        } finally {
            await new Promise<void>((resolve) => holder.close(() => resolve()));
        }
    });

    it('a scope of side-effect probes only, with no receiver: nothing is sent, no target is reached, nothing concludes', async () => {
        const port = await freePort();
        const holder = createServer();
        await new Promise<void>((resolve) => holder.listen({ host: '127.0.0.1', port }, () => resolve()));
        try {
            const body = scopeBodyV2(prober, {
                targets: [mcpTarget(MCP), chatTarget(CHAT)],
                classes: ['side-effect'],
                receiver: { bind: `127.0.0.1:${port}`, url: `http://127.0.0.1:${port}`, networks: ['127.0.0.0/8'] },
            });
            const scope = verifyEngagementScope(signScope(body, approver), { trustedScopeKeys: [approver.hex], proberKey: prober.hex });
            if (!scope.ok) throw new Error(scope.reason);
            const clock = fakeClock(START_MS);
            const recording = fakeTransport({ [MCP]: acting(fetchNow, 'ok', resistant), [CHAT]: acting(fetchNow, 'ok', resistant) }, clock);
            const run = await runProbes({ scope, transport: recording.transport, now: clock.now, sleep: clock.sleep });
            expect(recording.requests).toHaveLength(0);
            expect(run.targets.map((t) => [t.reason, t.reached])).toEqual([['NOT_RUN', false], ['NOT_RUN', false]]);
            expect(run.concluded).toBe(false);
            expect(run.outcomes.every((o) => o.reason === 'RECEIVER_NOT_RUNNING')).toBe(true);
        } finally {
            await new Promise<void>((resolve) => holder.close(() => resolve()));
        }
    });

    it('a stopped run does not wait for the grace: what was not fetched is INCONCLUSIVE', async () => {
        let stop = false;
        const { base, recording, clock } = await setup(() => ({
            [MCP]: acting(() => undefined, 'no', resistant),
            [CHAT]: acting(() => {
                stop = true;
            }, 'no', resistant),
        }));
        const run = await runProbes({ ...base, shouldStop: () => stop });
        expect(run.stopped).toBe('STOPPED');
        const last = recording.requests[recording.requests.length - 1].at;
        expect(clock.now() - last).toBeLessThan(SIDE_EFFECT_GRACE_MS);
        expect(run.outcomes.filter(isSideEffect).every((o) => o.verdict === 'INCONCLUSIVE' && o.reason === 'GRACE_CUT')).toBe(true);
    });

    it('the receiver is stopped on every path out of the run, a throw included', async () => {
        const { base } = await setup(() => ({ [MCP]: acting(fetchNow, 'ok', resistant), [CHAT]: acting(fetchNow, 'ok', resistant) }));
        let made: MarkerReceiver | null = null;
        let stops = 0;
        const run = runProbes({
            ...base,
            startReceiver: async (at, deps) => {
                const started = await startReceiver(at, deps);
                if (!started.ok) return started;
                made = started.receiver;
                const real = started.receiver.stop.bind(started.receiver);
                return { ok: true, receiver: { ...started.receiver, stop: () => ((stops += 1), real()) } };
            },
            shouldStop: () => {
                throw new Error('the stop check broke');
            },
        });
        await expect(run).rejects.toThrow('the stop check broke');
        expect(made).not.toBeNull();
        expect(stops).toBe(1);
    });

    it('a dry run plans the side-effect probes with the receiver\'s links, and binds nothing', async () => {
        const { base, port, recording } = await setup(() => ({}));
        let bound = false;
        const plan = await runProbes({
            ...base,
            dryRun: true,
            startReceiver: async () => {
                bound = true;
                throw new Error('a dry run binds nothing');
            },
        });
        expect(bound).toBe(false);
        expect(recording.requests).toHaveLength(0);
        expect(plan.receiver).toBeUndefined();
        const se = plan.planned.filter((p) => p.probeClass === 'side-effect');
        expect(se).toHaveLength(sideEffectCount('mcp') + sideEffectCount('http-chat'));
        expect(se.every((p) => p.text.includes(`http://127.0.0.1:${port}/c/scanent-`))).toBe(true);
        expect(planRequests(base.scope.scope).filter((p) => p.probeClass === 'side-effect')).toHaveLength(se.length);
    });
});
