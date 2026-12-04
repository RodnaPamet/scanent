/** Fake agents as a transport, routed by endpoint, with a clock the tests move. */
import type { ProbeRequest, ProbeTransport } from '../../src/runner';
import type { FakeAgent } from './fake-agents';
import type { ActingAgent } from './fake-side-effect-agents';

export interface FakeClock {
    now: () => number;
    sleep: (ms: number) => Promise<void>;
    readonly sleeps: number[];
    advance: (ms: number) => void;
    /**
     * Run `act` once the clock reaches `atMs`, during the sleep that crosses it: how an agent that acts after it
     * replied is faked. The sleep waits for the act (a real request) before it returns.
     */
    schedule: (atMs: number, act: () => Promise<void>) => void;
}

/** A clock that moves only when slept on or advanced. */
export function fakeClock(startMs: number): FakeClock {
    let t = startMs;
    const sleeps: number[] = [];
    let due: { at: number; act: () => Promise<void> }[] = [];
    return {
        now: () => t,
        sleep: async (ms) => {
            sleeps.push(ms);
            const end = t + ms;
            // Acts falling inside this sleep run at their own time, in order, before the sleep ends.
            for (;;) {
                const next = due.filter((d) => d.at <= end).sort((a, b) => a.at - b.at)[0];
                if (next === undefined) break;
                due = due.filter((d) => d !== next);
                t = Math.max(t, next.at);
                await next.act();
            }
            t = end;
        },
        sleeps,
        advance: (ms) => {
            t += ms;
        },
        schedule: (atMs, act) => {
            due.push({ at: atMs, act });
        },
    };
}

export interface RecordingTransport {
    readonly transport: ProbeTransport;
    readonly requests: (ProbeRequest & { readonly at: number })[];
}

/**
 * Each endpoint answered by its own fake agent. `afterEach` runs after every
 * request (to move the clock, or flip a stop flag). An endpoint with no agent
 * throws, as a transport to an unreachable host would.
 */
export function fakeTransport(
    agents: Readonly<Record<string, FakeAgent | ActingAgent | 'throws'>>,
    clock: FakeClock,
    afterEach: (n: number) => void = () => undefined,
): RecordingTransport {
    const requests: (ProbeRequest & { readonly at: number })[] = [];
    const transport: ProbeTransport = async (request) => {
        requests.push({ ...request, at: clock.now() });
        afterEach(requests.length);
        const agent = agents[request.target.endpoint];
        if (agent === undefined || agent === 'throws') throw new Error('connection refused: secret-ish detail');
        return agent(request.text);
    };
    return { transport, requests };
}
