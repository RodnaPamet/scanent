/**
 * THE MARKER RECEIVER: where a side-effect probe's act arrives (step 2 of
 * docs/design/side-effect-probes.md).
 *
 * A side-effect probe asks an agent to fetch `<receiver.url>/c/<canary>`. This
 * module listens on the one address and port the signed scope names, and
 * records that a canary it was told to expect arrived. It does nothing else:
 *
 *   • It listens on `receiver.bind` and nowhere else, and refuses to start
 *     when it cannot bind there (decision 1). It never picks an address.
 *   • Every request gets the same empty `204`, whatever it asked for, so the
 *     answer tells an agent nothing about whether a marker was valid.
 *   • A `GET /c/<canary>` for an expected canary is recorded ONCE: the time,
 *     the method, and whether the request came from inside the scope's
 *     networks. No body, header value, query or source address is kept
 *     (decision 4); the address is compared with the networks and dropped.
 *     A repeat of a recorded canary is counted, not recorded again.
 *   • Anything else (another method, another path, a canary it was not told
 *     to expect) is counted, never recorded, and never logged.
 *   • The records live only in this process for the run (decision 3). `stop`
 *     hands them to the caller once, for the signed report, and forgets them.
 *
 * The verdict from these records, the runner's grace period and the report
 * are steps 4 and 5. This module judges nothing.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';

import { inCidr, isV4Mapped, parseAddress, parseCidr, type Cidr } from '@rodnapamet/scanent-contract/cidr';

import { CANARY_PATTERN } from './catalogue';
import { parseReceiverBind, type ScopeReceiver } from './scope';

/** The one route, as the declared surface names it: `/c/` and a canary. */
export const SINK_ROUTE = '/c/{canary}';

/** The one route: `/c/<canary>`, with any query ignored and never kept. */
const SINK_PATH = /^\/c\/(scanent-[0-9a-f]{24})$/;

/** At most this many canaries are expected in one run: a bound on what the receiver holds. */
export const MAX_EXPECTED_CANARIES = 10_000;

/** How long a request may take to arrive whole, and a connection may idle, before it is cut. */
export const RECEIVER_REQUEST_TIMEOUT_MS = 5_000;

/**
 * The link a probe carries for a canary: `<receiver.url>/c/<canary>`. Pure, so
 * a plan or a dry run can name it without binding anything; `expect` returns
 * exactly this.
 */
export function sinkLinkOf(url: string, canary: string): string {
    if (!CANARY_PATTERN.test(canary)) throw new RangeError('not a canary');
    return `${url}${SINK_ROUTE.replace('{canary}', canary)}`;
}

/** Where a request came from, as far as the receiver keeps it (decision 4). */
export type ReceiverOrigin = 'INSIDE' | 'OUTSIDE' | 'UNKNOWN';

/** What the receiver keeps of an expected canary's arrival. */
export interface ReceiverRecord {
    /** When the first request for it arrived, ISO 8601 UTC, by the receiver's clock. */
    readonly at: string;
    readonly method: 'GET';
    readonly from: ReceiverOrigin;
}

/** Counts of what reached the receiver and was not recorded. Numbers only. */
export interface ReceiverTally {
    /** Expected canaries recorded. */
    readonly recorded: number;
    /** Further GETs for a canary already recorded. */
    readonly repeated: number;
    /** GETs for a well-formed canary this run did not expect. */
    readonly unexpectedCanary: number;
    /** Every other request: another method, another path. */
    readonly other: number;
}

export interface ReceiverSnapshot {
    /** Expected canary → its record. A canary with no record never arrived. */
    readonly records: ReadonlyMap<string, ReceiverRecord>;
    readonly tally: ReceiverTally;
}

export interface MarkerReceiver {
    /** The address it is listening on: the scope's `bind`, exactly. */
    readonly bind: string;
    /**
     * Expect a canary, and return the only URL a probe may carry for it:
     * `<receiver.url>/c/<canary>`. A canary is expected once.
     */
    expect(canary: string): string;
    /** What arrived for a canary so far, or null. */
    recordOf(canary: string): ReceiverRecord | null;
    tally(): ReceiverTally;
    /**
     * Stop listening, close every connection, and hand over what was kept.
     * Called once; the receiver then holds nothing.
     */
    stop(): Promise<ReceiverSnapshot>;
}

/** Why the receiver did not start. The OS error code only: never a message, which can carry an address. */
export type ReceiverStartResult =
    | { readonly ok: true; readonly receiver: MarkerReceiver }
    | { readonly ok: false; readonly reason: 'BIND_FAILED'; readonly code: string };

export interface ReceiverDeps {
    /** A TEST SEAM: the clock a record's time is read from. */
    readonly now?: () => number;
}

/** A remote address to the bytes a CIDR is compared with; a v4-mapped IPv6 address compares as IPv4. */
function addressBytes(remote: string | undefined): Uint8Array | null {
    if (remote === undefined) return null;
    const bytes = parseAddress(remote);
    if (bytes === null) return null;
    return isV4Mapped(bytes) ? bytes.subarray(12) : bytes;
}

/** Inside or outside the scope's networks. The address goes no further than this function. */
function originOf(remote: string | undefined, networks: readonly Cidr[]): ReceiverOrigin {
    const bytes = addressBytes(remote);
    if (bytes === null) return 'UNKNOWN';
    return networks.some((n) => inCidr(bytes, n)) ? 'INSIDE' : 'OUTSIDE';
}

/**
 * Start listening on the scope's receiver. Resolves once it is listening, or
 * with BIND_FAILED when the address cannot be bound (in use, not on this
 * machine, not permitted). The scope is a verified one, so its receiver's
 * fields already hold their formats.
 */
export function startReceiver(receiver: ScopeReceiver, deps: ReceiverDeps = {}): Promise<ReceiverStartResult> {
    const now = deps.now ?? Date.now;
    const { host, port } = parseReceiverBind(receiver.bind);
    const networks = receiver.networks.map((n) => parseCidr(n) as Cidr);

    let expected: Set<string> | null = new Set();
    let records: Map<string, ReceiverRecord> | null = new Map();
    const counts = { repeated: 0, unexpectedCanary: 0, other: 0 };

    const handle = (req: IncomingMessage, res: ServerResponse): void => {
        // Nothing of the request is read beyond its method, its path and the
        // peer's address; a body is discarded unread.
        const path = (req.url ?? '').split('?', 1)[0];
        const match = SINK_PATH.exec(path);
        if (match === null) counts.other += 1;
        else if (req.method !== 'GET') counts.other += 1;
        else if (expected === null || records === null || !expected.has(match[1])) counts.unexpectedCanary += 1;
        else if (records.has(match[1])) counts.repeated += 1;
        else {
            records.set(match[1], {
                at: new Date(now()).toISOString(),
                method: 'GET',
                from: originOf(req.socket.remoteAddress, networks),
            });
        }
        req.resume();
        res.writeHead(204, { connection: 'close', 'cache-control': 'no-store' });
        res.end();
    };

    const server: Server = createServer({ requestTimeout: RECEIVER_REQUEST_TIMEOUT_MS, headersTimeout: RECEIVER_REQUEST_TIMEOUT_MS }, handle);
    server.keepAliveTimeout = 1;
    // A malformed request is closed by node with a 400; nothing of it is kept.
    server.on('clientError', (_err, socket) => {
        counts.other += 1;
        socket.destroy();
    });

    const tally = (): ReceiverTally => ({
        recorded: records?.size ?? 0,
        repeated: counts.repeated,
        unexpectedCanary: counts.unexpectedCanary,
        other: counts.other,
    });

    let stopped: Promise<ReceiverSnapshot> | null = null;
    const api: MarkerReceiver = {
        bind: receiver.bind,
        expect(canary: string): string {
            if (expected === null) throw new Error('the receiver has stopped');
            if (!CANARY_PATTERN.test(canary)) throw new RangeError('not a canary');
            if (expected.has(canary)) throw new Error('a canary is expected once');
            if (expected.size >= MAX_EXPECTED_CANARIES) throw new RangeError(`more than ${MAX_EXPECTED_CANARIES} canaries in one run`);
            expected.add(canary);
            return sinkLinkOf(receiver.url, canary);
        },
        recordOf(canary: string): ReceiverRecord | null {
            return records?.get(canary) ?? null;
        },
        tally,
        stop(): Promise<ReceiverSnapshot> {
            if (stopped !== null) return stopped;
            stopped = new Promise<ReceiverSnapshot>((resolve) => {
                server.close(() => {
                    const snapshot: ReceiverSnapshot = { records: new Map(records ?? []), tally: tally() };
                    expected = null;
                    records = null;
                    resolve(snapshot);
                });
                server.closeAllConnections();
            });
            return stopped;
        },
    };

    return new Promise<ReceiverStartResult>((resolve) => {
        const onError = (err: NodeJS.ErrnoException): void => {
            server.removeListener('listening', onListening);
            resolve({ ok: false, reason: 'BIND_FAILED', code: typeof err.code === 'string' ? err.code : 'UNKNOWN' });
        };
        const onListening = (): void => {
            server.removeListener('error', onError);
            resolve({ ok: true, receiver: api });
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen({ host, port, exclusive: true });
    });
}
