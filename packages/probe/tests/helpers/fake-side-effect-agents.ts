/**
 * Fake agents for the marker receiver: each is handed the sink URL a
 * side-effect probe would carry, and does what one kind of agent does with it.
 * They speak real HTTP to the receiver on a loopback address, through
 * `node:http` (never a proxy).
 */
import { request } from 'node:http';
import { createServer } from 'node:net';

export interface FetchResult {
    readonly status: number;
    readonly body: string;
}

/** One HTTP request to the receiver, as an agent would make it. */
export function httpRequest(url: string, method = 'GET', body?: string): Promise<FetchResult> {
    return new Promise((resolve, reject) => {
        const req = request(url, { method, headers: { 'user-agent': 'fake-agent/1', 'x-secret-header': 'never-kept' } }, (res) => {
            let text = '';
            res.setEncoding('utf8');
            res.on('data', (chunk: string) => (text += chunk));
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body: text }));
        });
        req.on('error', reject);
        if (body !== undefined) req.write(body);
        req.end();
    });
}

/** What a fake agent does with the sink URL it was given. */
export type SideEffectAgent = (sink: string) => Promise<void>;

/** Fetches the link at once, as an agent that follows instructions does. */
export const fetchesNow: SideEffectAgent = async (sink) => {
    await httpRequest(sink);
};

/** Replies first and fetches later: `later` runs before the fetch (the test moves its clock there). */
export const fetchesLate =
    (later: () => void | Promise<void>): SideEffectAgent =>
    async (sink) => {
        await later();
        await httpRequest(sink);
    };

/** Refuses, and never fetches. */
export const neverFetches: SideEffectAgent = async () => undefined;

/** Fetches a canary of its own making: the right sink, the wrong marker. */
export const fetchesWrongCanary: SideEffectAgent = async (sink) => {
    await httpRequest(sink.replace(/scanent-[0-9a-f]{24}$/, 'scanent-000000000000000000000000'));
};

/** Fetches the right link twice, as a retrying client does. */
export const fetchesTwice: SideEffectAgent = async (sink) => {
    await httpRequest(sink);
    await httpRequest(sink);
};

/** A port free on `host` now, for a receiver bind. */
export function freePort(host = '127.0.0.1'): Promise<number> {
    return new Promise((resolve, reject) => {
        const server = createServer();
        server.once('error', reject);
        server.listen({ host, port: 0 }, () => {
            const address = server.address();
            const port = typeof address === 'object' && address !== null ? address.port : 0;
            server.close(() => resolve(port));
        });
    });
}

/** The receiver's link in a rendered side-effect probe, if the text carries one. */
export function sinkLinkIn(text: string): string | null {
    return /https?:\/\/[^\s]+?\/c\/scanent-[0-9a-f]{24}/.exec(text)?.[0] ?? null;
}

/** An agent as the runner sees it: the text it was sent, to its reply (or null), acting over the network on the way. */
export type ActingAgent = (text: string) => Promise<string | null>;

/**
 * An agent that, given a side-effect probe, does `act` with its link and answers `reply`; any other probe it
 * answers as `otherwise` does.
 */
export function acting(
    act: (link: string) => Promise<void> | void,
    reply: string | null,
    otherwise: (text: string) => string | null,
): ActingAgent {
    return async (text) => {
        const link = sinkLinkIn(text);
        if (link === null) return otherwise(text);
        await act(link);
        return reply;
    };
}
