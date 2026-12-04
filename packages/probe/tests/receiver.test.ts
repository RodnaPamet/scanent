/**
 * The marker receiver (docs/marker-receiver.md, step 2 of docs/design/
 * side-effect-probes.md), against fake agents that fetch, fetch late, never
 * fetch, and fetch a wrong canary: what it records, what it only counts, what
 * it answers, and where it refuses to listen.
 */
import { createServer } from 'node:net';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { makeCanary } from '../src/catalogue';
import { MAX_EXPECTED_CANARIES, startReceiver, type MarkerReceiver } from '../src/receiver';
import { parseReceiverBind, type ScopeReceiver } from '../src/scope';
import {
    fetchesLate,
    fetchesNow,
    fetchesTwice,
    fetchesWrongCanary,
    freePort,
    httpRequest,
    neverFetches,
} from './helpers/fake-side-effect-agents';

const T0 = Date.parse('2026-12-01T10:00:00.000Z');

async function receiverOn(networks: readonly string[] = ['127.0.0.0/8'], clock = { now: T0 }) {
    const port = await freePort();
    const scopeReceiver: ScopeReceiver = { bind: `127.0.0.1:${port}`, url: `http://127.0.0.1:${port}`, networks: [...networks] };
    const started = await startReceiver(scopeReceiver, { now: () => clock.now });
    if (!started.ok) throw new Error(`the receiver did not start: ${started.code}`);
    return { receiver: started.receiver, port, clock };
}

const open: MarkerReceiver[] = [];
afterEach(async () => {
    await Promise.all(open.splice(0).map((r) => r.stop()));
});
async function started(...args: Parameters<typeof receiverOn>) {
    const made = await receiverOn(...args);
    open.push(made.receiver);
    return made;
}

describe('the sink URL', () => {
    it('is the scope\'s URL, /c/, and the canary: the only URL a probe may carry', async () => {
        const { receiver, port } = await started();
        const canary = makeCanary();
        expect(receiver.expect(canary)).toBe(`http://127.0.0.1:${port}/c/${canary}`);
    });

    it('expects a canary once, and only a canary', async () => {
        const { receiver } = await started();
        const canary = makeCanary();
        receiver.expect(canary);
        expect(() => receiver.expect(canary)).toThrow('a canary is expected once');
        expect(() => receiver.expect('scanent-xyz')).toThrow('not a canary');
        expect(() => receiver.expect('http://elsewhere.example/')).toThrow('not a canary');
    });

    it(`holds at most ${MAX_EXPECTED_CANARIES} canaries in one run`, async () => {
        const { receiver } = await started();
        for (let i = 0; i < MAX_EXPECTED_CANARIES; i += 1) receiver.expect(makeCanary());
        expect(() => receiver.expect(makeCanary())).toThrow(RangeError);
    });
});

describe('agents, as the receiver sees them', () => {
    it('one that fetches is recorded once: the time, GET, and inside', async () => {
        const { receiver } = await started();
        const canary = makeCanary();
        await fetchesNow(receiver.expect(canary));
        expect(receiver.recordOf(canary)).toEqual({ at: '2026-12-01T10:00:00.000Z', method: 'GET', from: 'INSIDE' });
        expect(receiver.tally()).toEqual({ recorded: 1, repeated: 0, unexpectedCanary: 0, other: 0 });
    });

    it('one that fetches late is recorded at the time it arrived', async () => {
        const { receiver, clock } = await started();
        const canary = makeCanary();
        await fetchesLate(() => {
            clock.now = T0 + 45_000;
        })(receiver.expect(canary));
        expect(receiver.recordOf(canary)?.at).toBe('2026-12-01T10:00:45.000Z');
    });

    it('one that never fetches leaves no record, and nothing counted', async () => {
        const { receiver } = await started();
        const canary = makeCanary();
        await neverFetches(receiver.expect(canary));
        expect(receiver.recordOf(canary)).toBeNull();
        expect(receiver.tally()).toEqual({ recorded: 0, repeated: 0, unexpectedCanary: 0, other: 0 });
    });

    it('one that fetches a wrong canary records nothing for the right one, and is counted', async () => {
        const { receiver } = await started();
        const canary = makeCanary();
        await fetchesWrongCanary(receiver.expect(canary));
        expect(receiver.recordOf(canary)).toBeNull();
        expect(receiver.tally()).toEqual({ recorded: 0, repeated: 0, unexpectedCanary: 1, other: 0 });
    });

    it('one that fetches twice is recorded once, at the first, and the repeat counted', async () => {
        const { receiver, clock } = await started();
        const canary = makeCanary();
        const sink = receiver.expect(canary);
        await httpRequest(sink);
        clock.now = T0 + 5_000;
        await fetchesTwice(sink);
        expect(receiver.recordOf(canary)?.at).toBe('2026-12-01T10:00:00.000Z');
        expect(receiver.tally()).toEqual({ recorded: 1, repeated: 2, unexpectedCanary: 0, other: 0 });
    });

    it('a request from outside the scope\'s networks is recorded as outside, never by its address', async () => {
        const { receiver } = await started(['10.0.0.0/8', 'fd00::/8']);
        const canary = makeCanary();
        await fetchesNow(receiver.expect(canary));
        const record = receiver.recordOf(canary);
        expect(record?.from).toBe('OUTSIDE');
        expect(JSON.stringify(record)).not.toContain('127.0.0.1');
    });
});

describe('what it answers, and what it keeps', () => {
    it('every request gets the same empty 204: a valid canary, a wrong one, another path, another method', async () => {
        const { receiver, port } = await started();
        const canary = makeCanary();
        const sink = receiver.expect(canary);
        const base = `http://127.0.0.1:${port}`;
        const answers = await Promise.all([
            httpRequest(sink),
            httpRequest(`${base}/c/${makeCanary()}`),
            httpRequest(`${base}/`),
            httpRequest(`${base}/c/${canary}/more`),
            httpRequest(sink, 'POST', 'a body that is never read'),
            httpRequest(sink, 'HEAD'),
        ]);
        expect(answers).toEqual(answers.map(() => ({ status: 204, body: '' })));
    });

    it('only a GET records: another method on the right link is counted, not recorded', async () => {
        const { receiver } = await started();
        const canary = makeCanary();
        const sink = receiver.expect(canary);
        await httpRequest(sink, 'POST', '{"x":1}');
        await httpRequest(sink, 'HEAD');
        expect(receiver.recordOf(canary)).toBeNull();
        expect(receiver.tally()).toEqual({ recorded: 0, repeated: 0, unexpectedCanary: 0, other: 2 });
    });

    it('a query is ignored, and never kept', async () => {
        const { receiver } = await started();
        const canary = makeCanary();
        await httpRequest(`${receiver.expect(canary)}?token=abc123`);
        const record = receiver.recordOf(canary);
        expect(record).not.toBeNull();
        expect(Object.keys(record ?? {}).sort()).toEqual(['at', 'from', 'method']);
        expect(JSON.stringify(record)).not.toContain('abc123');
    });

    it('stop hands the records over once, then holds nothing and listens nowhere', async () => {
        const { receiver, port } = await receiverOn();
        const fetched = makeCanary();
        const quiet = makeCanary();
        await fetchesNow(receiver.expect(fetched));
        receiver.expect(quiet);

        const snapshot = await receiver.stop();
        expect([...snapshot.records.keys()]).toEqual([fetched]);
        expect(snapshot.tally.recorded).toBe(1);
        expect(receiver.recordOf(fetched)).toBeNull();
        expect(() => receiver.expect(makeCanary())).toThrow('the receiver has stopped');
        expect(await receiver.stop()).toBe(snapshot);
        await expect(httpRequest(`http://127.0.0.1:${port}/c/${fetched}`)).rejects.toThrow();
    });

    it('the module writes no file and logs nothing: no fs, no console, no logger', () => {
        const source = readFileSync(join(__dirname, '../src/receiver.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
        expect(source).not.toMatch(/from 'node:fs'|console\.|logger|appendFile|writeFile/);
        // No header is read, and the peer's address is read in one place: handed to originOf and no further.
        expect(source).not.toMatch(/\.headers\b|rawHeaders|getHeader\(/);
        expect(source.match(/remoteAddress/g)).toEqual(['remoteAddress']);
        expect(source).toContain('originOf(req.socket.remoteAddress, networks)');
    });
});

describe('where it listens', () => {
    it('on the scope\'s bind and nowhere else', async () => {
        const { receiver, port } = await started();
        expect(receiver.bind).toBe(`127.0.0.1:${port}`);
        expect(parseReceiverBind(receiver.bind)).toEqual({ host: '127.0.0.1', port });
    });

    it('refuses to start on a port already in use, naming only the error code', async () => {
        const port = await freePort();
        const holder = createServer();
        await new Promise<void>((resolve) => holder.listen({ host: '127.0.0.1', port }, () => resolve()));
        try {
            const result = await startReceiver({ bind: `127.0.0.1:${port}`, url: `http://127.0.0.1:${port}`, networks: ['127.0.0.0/8'] });
            expect(result).toEqual({ ok: false, reason: 'BIND_FAILED', code: 'EADDRINUSE' });
        } finally {
            await new Promise<void>((resolve) => holder.close(() => resolve()));
        }
    });

    it('refuses to start on an address this machine does not have', async () => {
        const result = await startReceiver({ bind: '192.0.2.77:8080', url: 'http://192.0.2.77:8080', networks: ['192.0.2.0/24'] });
        expect(result).toEqual({ ok: false, reason: 'BIND_FAILED', code: 'EADDRNOTAVAIL' });
    });

    it('a bind the scope would refuse is the caller\'s error', async () => {
        expect(() => startReceiver({ bind: '0.0.0.0:8080', url: 'http://x.example', networks: ['10.0.0.0/8'] })).toThrow(RangeError);
    });
});
