/**
 * THE OPENSHELL GATEWAY, OVER gRPC — the bytes behind `OpenShellReadWire`.
 *
 * A gRPC client small enough to read in one sitting: unary calls only, over
 * Node's own `http2`, with the messages encoded and decoded by `protobufjs`
 * from the gateway's own protocol definition, vendored at
 * `proto/openshell/<release>/` (see its `PROVENANCE.md`). No gRPC library: the
 * five reads need one request and one answer each, and the part of a gRPC
 * library this would use is the framing below.
 *
 * ── ONE CALL PATH, AND IT REFUSES ANY METHOD NOT DECLARED ───────────────
 *
 * Every call goes through `callRead`, and `callRead` refuses a method that is
 * not in `OPENSHELL_METHODS` before it opens a stream. The gateway will not
 * refuse a write from this client (an `openshell-user` certificate may write;
 * `http.ts` says why), so this check, the narrow interface and the declared
 * surface are what keep a scan to reads.
 *
 * ── MUTUAL TLS, FROM FILES ──────────────────────────────────────────────
 *
 * The connection presents the client certificate and key and trusts only the
 * gateway's CA. The key file is checked before it is read: a regular file, not
 * a symbolic link, and (where the platform keeps permission bits) readable by
 * its owner alone. Its contents never reach a log line or an error.
 *
 * ── THROUGH THE PROXY, WHEN ONE IS SET ──────────────────────────────────
 *
 * Node's `fetch` honours `HTTPS_PROXY` itself; `http2` does not. So when the
 * environment names a proxy and Node would send this host through it (the
 * same rules `proxy-env.ts` holds for `fetch`), this opens a CONNECT tunnel to
 * the gateway's host and port and runs TLS inside it. The scanner's own egress
 * proxy admits a port other than 443 only where its allowlist names that port
 * beside this one host.
 *
 * ── WHAT A FAILURE SAYS ─────────────────────────────────────────────────
 *
 * A gateway that cannot be reached, or that answers `UNAVAILABLE` or
 * `DEADLINE_EXCEEDED`, is UNREACHABLE; one that refuses the certificate is
 * AUTH_FAILED; an answer larger than the cap is BYTE_CAP. The gateway's own
 * message is never repeated: only the gRPC code's name.
 */
import { closeSync, constants as fsConstants, fstatSync, openSync, readFileSync } from 'node:fs';
import { connect as http2Connect, type ClientHttp2Session, type ClientHttp2Stream } from 'node:http2';
import { isIP, connect as netConnect, type Socket } from 'node:net';
import { join } from 'node:path';
import { checkServerIdentity, connect as tlsConnect, type PeerCertificate, type TLSSocket } from 'node:tls';

import * as protobuf from 'protobufjs';

import {
    MAX_RESPONSE_BYTES,
    OPENSHELL_METHODS,
    OPENSHELL_PROTO_RELEASE,
    OPENSHELL_SERVICE,
    type OpenShellReadWire,
    type OpenShellSandboxRef,
    type OpenShellTarget,
} from './http';
import { isProxied, proxyInEffect, type Env } from './proxy-env';
import { SourceReadError } from './source';

export type OpenShellMethod = (typeof OPENSHELL_METHODS)[number];

/**
 * Where the vendored protocol definition lives, from `src/` and from `dist/`
 * alike. A function, not a constant: `http.ts` imports this module, so at its
 * load the release constant it names may not yet be defined.
 */
export function openShellProtoDir(): string {
    return join(__dirname, '..', 'proto', 'openshell', OPENSHELL_PROTO_RELEASE);
}

/** The most providers one sandbox's listing is followed to. */
export const MAX_PROVIDERS = 1_000;

/** The page size the listing asks for. The gateway caps it at 1000 itself. */
export const OPENSHELL_PAGE_SIZE = 200;

/** Longest one call may take, inside the scan's own deadline. */
export const OPENSHELL_CALL_TIMEOUT_MS = 30_000;

/** gRPC status codes by number, for a failure's reason. Only the name is ever reported. */
const GRPC_CODE_NAMES: Readonly<Record<number, string>> = {
    1: 'CANCELLED',
    2: 'UNKNOWN',
    3: 'INVALID_ARGUMENT',
    4: 'DEADLINE_EXCEEDED',
    5: 'NOT_FOUND',
    6: 'ALREADY_EXISTS',
    7: 'PERMISSION_DENIED',
    8: 'RESOURCE_EXHAUSTED',
    9: 'FAILED_PRECONDITION',
    10: 'ABORTED',
    11: 'OUT_OF_RANGE',
    12: 'UNIMPLEMENTED',
    13: 'INTERNAL',
    14: 'UNAVAILABLE',
    15: 'DATA_LOSS',
    16: 'UNAUTHENTICATED',
};

let rootCache: protobuf.Root | null = null;

/**
 * The gateway's protocol, loaded once. Imports between the vendored files
 * resolve beside them; the well-known `google/protobuf/*` types resolve to the
 * copies `protobufjs` ships.
 */
export function openShellRoot(dir: string = openShellProtoDir()): protobuf.Root {
    const isDefault = dir === openShellProtoDir();
    if (isDefault && rootCache !== null) return rootCache;
    const root = new protobuf.Root();
    const protobufDir = join(require.resolve('protobufjs/package.json'), '..');
    root.resolvePath = (_origin: string, target: string): string =>
        target.startsWith('google/') ? join(protobufDir, target) : join(dir, target.replace(/^.*[\\/]/, ''));
    root.loadSync(join(dir, 'openshell.proto'), { keepCase: true });
    root.resolveAll();
    if (isDefault) rootCache = root;
    return root;
}

/** Whether a method may be called at all. The one gate every call passes. */
export function isDeclaredRead(method: string): method is OpenShellMethod {
    return (OPENSHELL_METHODS as readonly string[]).includes(method);
}

/** The five-byte gRPC frame around one encoded message. */
export function frame(message: Uint8Array): Buffer {
    const out = Buffer.alloc(5 + message.length);
    out.writeUInt8(0, 0);
    out.writeUInt32BE(message.length, 1);
    Buffer.from(message).copy(out, 5);
    return out;
}

/**
 * The one message in a unary answer's body. Anything else — a compressed
 * frame, a length that overruns the body, bytes after the message, a second
 * message — is refused: a unary method answers exactly once.
 */
export function unframe(body: Buffer): Buffer {
    if (body.length === 0) return Buffer.alloc(0);
    if (body.length < 5) throw new SourceReadError('UNPARSEABLE', 'the gateway answered a truncated frame');
    if (body.readUInt8(0) !== 0) throw new SourceReadError('UNPARSEABLE', 'the gateway answered a compressed frame, which the scanner does not ask for');
    const len = body.readUInt32BE(1);
    if (5 + len !== body.length) throw new SourceReadError('UNPARSEABLE', 'the gateway answered a frame whose length does not match its body');
    return body.subarray(5);
}

/**
 * Whether a socket error is the TLS layer refusing: an alert from the peer, or
 * a certificate this side would not accept. OpenSSL names both in the code
 * (`ERR_SSL_TLSV1_ALERT_UNKNOWN_CA`, `ERR_TLS_CERT_ALTNAME_INVALID`,
 * `UNABLE_TO_VERIFY_LEAF_SIGNATURE`); a reset or a refused connection is not one.
 */
export function isTlsRefusal(err: NodeJS.ErrnoException): boolean {
    const code = err.code ?? '';
    return /^ERR_SSL_|^ERR_TLS_|CERT|SIGNATURE|SELF_SIGNED|ISSUER/.test(code);
}

/** A TLS refusal as the source reports it: the code names the alert, and nothing of the certificate. */
function tlsRefusalError(err: NodeJS.ErrnoException): SourceReadError {
    return new SourceReadError('AUTH_FAILED', `the gateway and the scanner did not agree a mutual-TLS connection (${err.code ?? 'TLS'})`);
}

/** A gRPC status, as a failure the source reports. Never the gateway's own message. */
export function statusError(code: number, method: string): SourceReadError {
    const name = GRPC_CODE_NAMES[code] ?? `code ${code}`;
    if (code === 16 || code === 7) return new SourceReadError('AUTH_FAILED', `the gateway refused ${method}: ${name}`);
    if (code === 8) return new SourceReadError('RATE_LIMITED', `the gateway refused ${method}: ${name}`);
    return new SourceReadError('UNREACHABLE', `the gateway refused ${method}: ${name}`);
}

/**
 * The key file, checked before it is read: a regular file, not a symbolic
 * link, and on a platform that keeps permission bits, readable by no one but
 * its owner. A refusal names the file's path and the rule, never its content.
 */
export function readKeyFile(path: string, platform: NodeJS.Platform = process.platform): Buffer {
    // Opened once, without following a link, and judged and read through that
    // one descriptor: a check by path and then a read by path would read
    // whatever stood at the path by then.
    let fd: number;
    try {
        fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'ELOOP') {
            throw new SourceReadError('AUTH_FAILED', 'the OpenShell client key file is a symbolic link');
        }
        throw new SourceReadError('AUTH_FAILED', 'the OpenShell client key file could not be read');
    }
    try {
        const st = fstatSync(fd);
        if (!st.isFile()) throw new SourceReadError('AUTH_FAILED', 'the OpenShell client key file is not a regular file');
        if (platform !== 'win32' && (st.mode & 0o077) !== 0) {
            throw new SourceReadError('AUTH_FAILED', 'the OpenShell client key file is readable by others than its owner (make it 0600 or 0400)');
        }
        return readFileSync(fd);
    } catch (err) {
        if (err instanceof SourceReadError) throw err;
        throw new SourceReadError('AUTH_FAILED', 'the OpenShell client key file could not be read');
    } finally {
        closeSync(fd);
    }
}

function readMaterial(path: string, what: string): Buffer {
    try {
        return readFileSync(path);
    } catch {
        throw new SourceReadError('AUTH_FAILED', `the OpenShell ${what} file could not be read`);
    }
}

export interface OpenShellWireOptions {
    readonly deadline: number;
    readonly now: () => number;
    /** The environment the proxy is read from. Absent, the process's own. */
    readonly env?: Env;
    /** The Node version whose proxy rules apply. Absent, the running one. */
    readonly nodeVersion?: string;
    /** Largest answer accepted for one call. */
    readonly responseCap?: number;
}

/** The parts of an endpoint a connection needs. The endpoint is checked when configured; this refuses what is not https. */
function endpointOf(target: OpenShellTarget): { readonly host: string; readonly port: number } {
    let u: URL;
    try {
        u = new URL(target.endpoint);
    } catch {
        throw new SourceReadError('UNREACHABLE', 'the OpenShell endpoint is not a URL');
    }
    if (u.protocol !== 'https:') throw new SourceReadError('UNREACHABLE', 'the OpenShell endpoint is not https');
    return { host: u.hostname, port: u.port === '' ? 443 : Number(u.port) };
}

/** A CONNECT tunnel through the proxy to `host:port`, resolving the raw socket once the proxy has answered 200. */
function tunnel(proxyUrl: URL, host: string, port: number, timeoutMs: number): Promise<Socket | TLSSocket> {
    return new Promise((resolve, reject) => {
        const proxyPort = proxyUrl.port === '' ? (proxyUrl.protocol === 'https:' ? 443 : 80) : Number(proxyUrl.port);
        const sock: Socket | TLSSocket =
            proxyUrl.protocol === 'https:'
                ? tlsConnect({ host: proxyUrl.hostname, port: proxyPort, servername: proxyUrl.hostname })
                : netConnect({ host: proxyUrl.hostname, port: proxyPort });
        const timer = setTimeout(() => {
            sock.destroy();
            reject(new SourceReadError('UNREACHABLE', 'the proxy did not answer in time'));
        }, timeoutMs);
        const auth =
            proxyUrl.username === ''
                ? ''
                : `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`).toString('base64')}\r\n`;
        sock.once('error', () => {
            clearTimeout(timer);
            reject(new SourceReadError('UNREACHABLE', 'the proxy could not be reached'));
        });
        sock.once(proxyUrl.protocol === 'https:' ? 'secureConnect' : 'connect', () => {
            sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n${auth}\r\n`);
        });
        let head = Buffer.alloc(0);
        const onData = (chunk: Buffer): void => {
            head = Buffer.concat([head, chunk]);
            const end = head.indexOf('\r\n\r\n');
            if (end === -1) {
                if (head.length > 16_384) {
                    sock.destroy();
                    clearTimeout(timer);
                    reject(new SourceReadError('UNREACHABLE', 'the proxy answered an over-long header'));
                }
                return;
            }
            sock.removeListener('data', onData);
            clearTimeout(timer);
            const status = /^HTTP\/1\.[01] (\d{3})/.exec(head.toString('latin1'));
            if (status === null || status[1] !== '200') {
                sock.destroy();
                reject(new SourceReadError('UNREACHABLE', `the proxy refused the tunnel to the gateway (${status === null ? 'no status' : status[1]})`));
                return;
            }
            // Anything after the header belongs to the tunnel; a proxy sends nothing before the client speaks.
            if (head.length > end + 4) sock.unshift(head.subarray(end + 4));
            resolve(sock);
        };
        sock.on('data', onData);
    });
}

/**
 * The production wire. One HTTP/2 session per endpoint, opened on first use
 * and kept for the read; it is unreferenced, so it never holds the process
 * open, and it closes after a short idle.
 */
export function createOpenShellWire(opts: OpenShellWireOptions): OpenShellReadWire & { close(): void } {
    const responseCap = opts.responseCap ?? MAX_RESPONSE_BYTES;
    const sessions = new Map<string, Promise<ClientHttp2Session>>();
    /** The last error each session's TLS socket raised, read when a call fails. */
    const tlsFailures = new WeakMap<ClientHttp2Session, () => NodeJS.ErrnoException | undefined>();
    const env = (): Env => opts.env ?? process.env;

    function timeLeft(): number {
        const left = opts.deadline - opts.now();
        if (left <= 0) throw new SourceReadError('TIME_BOX', 'the scan deadline passed before the gateway was asked');
        return Math.min(left, OPENSHELL_CALL_TIMEOUT_MS);
    }

    async function open(target: OpenShellTarget): Promise<ClientHttp2Session> {
        const { host, port } = endpointOf(target);
        const key = `${host}:${port}|${target.caFile}|${target.certFile}|${target.keyFile}|${target.servername ?? ''}`;
        const existing = sessions.get(key);
        if (existing !== undefined) {
            const s = await existing;
            if (!s.closed && !s.destroyed) return s;
            sessions.delete(key);
        }
        const opening = (async () => {
            const ca = readMaterial(target.caFile, 'CA');
            const cert = readMaterial(target.certFile, 'client certificate');
            const keyPem = readKeyFile(target.keyFile);
            // The name the gateway's certificate is checked against. An IP
            // address is checked against the certificate's IP entries and is
            // not sent as SNI, which carries names only.
            const expected = target.servername ?? host;
            const expectedIsIp = isIP(expected) !== 0;
            const identity = {
                ...(expectedIsIp ? {} : { servername: expected }),
                checkServerIdentity: (_host: string, cert: PeerCertificate) => checkServerIdentity(expected, cert),
            };
            const e = env();
            const proxyRaw = e.HTTPS_PROXY ?? e.https_proxy;
            // The rule Node's own fetch follows (`proxyInEffect`), so a gateway is
            // proxied exactly when an HTTPS source on the same host would be.
            const viaProxy = proxyRaw !== undefined && proxyInEffect(e, opts.nodeVersion ?? process.version) && isProxied(host, e, port);
            const timeout = timeLeft();
            let raw: Socket | TLSSocket | undefined;
            if (viaProxy) {
                let proxyUrl: URL;
                try {
                    proxyUrl = new URL(proxyRaw.trim());
                } catch {
                    throw new SourceReadError('UNREACHABLE', 'HTTPS_PROXY is not a URL');
                }
                raw = await tunnel(proxyUrl, host, port, timeout);
            }
            let tlsFailure: NodeJS.ErrnoException | undefined;
            return await new Promise<ClientHttp2Session>((resolve, reject) => {
                const session = http2Connect(`https://${host}:${port}`, {
                    ca,
                    cert,
                    key: keyPem,
                    ...identity,
                    ALPNProtocols: ['h2'],
                    // The TLS socket is the wire's own, direct or inside the
                    // proxy's tunnel, so its errors are heard: http2 does not
                    // pass on an alert that arrives after its handshake.
                    createConnection: () => {
                        const tlsSocket = tlsConnect({
                            ...(raw === undefined ? { host, port } : { socket: raw }),
                            ca,
                            cert,
                            key: keyPem,
                            ...identity,
                            ALPNProtocols: ['h2'],
                        });
                        tlsSocket.on('error', (err: NodeJS.ErrnoException) => {
                            tlsFailure = err;
                        });
                        return tlsSocket;
                    },
                });
                const timer = setTimeout(() => {
                    session.destroy();
                    reject(new SourceReadError('UNREACHABLE', 'the gateway did not complete the handshake in time'));
                }, timeout);
                tlsFailures.set(session, () => tlsFailure);
                // Kept for the session's life, so a late error is heard rather than thrown.
                session.on('error', () => undefined);
                session.once('connect', () => {
                    clearTimeout(timer);
                    session.unref();
                    session.setTimeout(10_000, () => session.close());
                    resolve(session);
                });
                session.once('error', (err: NodeJS.ErrnoException) => {
                    clearTimeout(timer);
                    reject(isTlsRefusal(err) ? tlsRefusalError(err) : new SourceReadError('UNREACHABLE', 'the gateway could not be reached'));
                });
            });
        })();
        sessions.set(key, opening);
        opening.catch(() => sessions.delete(key));
        return opening;
    }

    /**
     * The one way a call is made. Refuses an undeclared method before
     * anything is opened, then sends one framed request and reads exactly one
     * framed answer, bounded by the cap and the deadline.
     */
    async function callRead(target: OpenShellTarget, method: string, request: Record<string, unknown>): Promise<Record<string, unknown>> {
        if (!isDeclaredRead(method)) throw new Error(`refused: ${method} is not a declared OpenShell read`);
        const root = openShellRoot();
        const service = root.lookupService(OPENSHELL_SERVICE);
        const m = service.methods[method];
        const Req = root.lookupType(m.requestType);
        const Res = root.lookupType(m.responseType);
        const bytes = frame(Req.encode(Req.fromObject(request)).finish());
        const session = await open(target);
        const timeout = timeLeft();
        const body = await new Promise<Buffer>((resolve, reject) => {
            let stream: ClientHttp2Stream;
            try {
                stream = session.request({
                    ':method': 'POST',
                    ':path': `/${OPENSHELL_SERVICE}/${method}`,
                    'content-type': 'application/grpc+proto',
                    te: 'trailers',
                    'grpc-timeout': `${Math.max(1, Math.floor(timeout))}m`,
                });
            } catch {
                reject(new SourceReadError('UNREACHABLE', 'the gateway connection closed'));
                return;
            }
            const chunks: Buffer[] = [];
            let size = 0;
            let status: number | null = null;
            let settled = false;
            const done = (fn: () => void): void => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                fn();
            };
            const timer = setTimeout(() => {
                stream.close();
                done(() => reject(new SourceReadError('TIME_BOX', `the gateway did not answer ${method} in time`)));
            }, timeout);
            const readStatus = (headers: Record<string, unknown>): void => {
                const v = headers['grpc-status'];
                if (v !== undefined) status = Number(v);
            };
            stream.on('response', (headers) => {
                const httpStatus = Number(headers[':status']);
                if (httpStatus !== 200) {
                    stream.close();
                    done(() => reject(new SourceReadError(httpStatus === 401 || httpStatus === 403 ? 'AUTH_FAILED' : 'UNREACHABLE', `the gateway answered ${method} with HTTP ${httpStatus}`)));
                    return;
                }
                const ct = String(headers['content-type'] ?? '');
                if (!ct.startsWith('application/grpc')) {
                    stream.close();
                    done(() => reject(new SourceReadError('UNREACHABLE', `the gateway answered ${method} with something that is not gRPC`)));
                    return;
                }
                readStatus(headers as Record<string, unknown>);
            });
            stream.on('trailers', (headers) => readStatus(headers as Record<string, unknown>));
            stream.on('data', (chunk: Buffer) => {
                size += chunk.length;
                if (size > responseCap) {
                    stream.close();
                    done(() => reject(new SourceReadError('BYTE_CAP', `the answer to ${method} is larger than ${responseCap} bytes`)));
                    return;
                }
                chunks.push(chunk);
            });
            /**
             * A gateway on TLS 1.3 refuses a client certificate AFTER the
             * handshake has completed on this side: the alert arrives on the
             * TLS socket as the first call is sent, and the stream only closes.
             * So a call that fails with nothing to say asks the socket first.
             */
            const refusedCertificate = (): SourceReadError | null => {
                const tlsErr = tlsFailures.get(session)?.();
                return tlsErr !== undefined && isTlsRefusal(tlsErr) ? tlsRefusalError(tlsErr) : null;
            };
            stream.on('error', () =>
                done(() => reject(refusedCertificate() ?? new SourceReadError('UNREACHABLE', `the gateway connection failed during ${method}`))),
            );
            stream.on('close', () =>
                done(() => {
                    if (status === null) {
                        reject(refusedCertificate() ?? new SourceReadError('UNREACHABLE', `the gateway closed ${method} without a status`));
                    } else if (status !== 0) {
                        reject(statusError(status, method));
                    } else {
                        resolve(Buffer.concat(chunks));
                    }
                }),
            );
            stream.end(bytes);
        });
        let decoded: protobuf.Message;
        try {
            decoded = Res.decode(unframe(body));
        } catch (err) {
            if (err instanceof SourceReadError) throw err;
            throw new SourceReadError('UNPARSEABLE', `the answer to ${method} did not decode as its message`);
        }
        // `defaults: false` keeps an unset field ABSENT rather than its zero
        // value, which is what lets the source treat absent as never-met.
        return Res.toObject(decoded, { enums: String, longs: Number, defaults: false }) as Record<string, unknown>;
    }

    const named = (workspace: string) => ({ workspace });

    return {
        async listSandboxes(target, cursor) {
            const answer = await callRead(target, 'ListSandboxes', {
                workspace_scope: target.workspace === undefined ? { all_workspaces: {} } : named(target.workspace),
                page_size: OPENSHELL_PAGE_SIZE,
                ...(cursor === null ? {} : { page_token: cursor }),
            });
            const sandboxes = Array.isArray(answer.sandboxes) ? answer.sandboxes : [];
            const next = answer.next_page_token;
            if (next !== undefined && (typeof next !== 'string' || next.length > 4096)) {
                throw new SourceReadError('PAGINATION_TORN', 'a ListSandboxes page had a malformed page token');
            }
            return { sandboxes, nextCursor: typeof next === 'string' && next !== '' ? next : null };
        },
        async getSandbox(target, ref: OpenShellSandboxRef) {
            const answer = await callRead(target, 'GetSandbox', { workspace_scope: named(ref.workspace), name: ref.name });
            return answer.sandbox ?? null;
        },
        async getSandboxPolicyStatus(target, ref: OpenShellSandboxRef) {
            return callRead(target, 'GetSandboxPolicyStatus', { workspace_scope: named(ref.workspace), sandbox: ref.name });
        },
        async listSandboxProviders(target, ref: OpenShellSandboxRef) {
            const providers: unknown[] = [];
            let token: string | null = null;
            const seen = new Set<string>();
            do {
                const answer = await callRead(target, 'ListSandboxProviders', {
                    workspace_scope: named(ref.workspace),
                    sandbox: ref.name,
                    page_size: OPENSHELL_PAGE_SIZE,
                    ...(token === null ? {} : { page_token: token }),
                });
                if (Array.isArray(answer.providers)) providers.push(...answer.providers);
                if (providers.length > MAX_PROVIDERS) throw new SourceReadError('BYTE_CAP', 'a sandbox lists more providers than the scanner reads');
                const next = answer.next_page_token;
                token = typeof next === 'string' && next !== '' ? next : null;
                if (token !== null) {
                    if (seen.has(token)) throw new SourceReadError('PAGINATION_TORN', 'the provider listing repeated a page token');
                    seen.add(token);
                }
            } while (token !== null);
            return { providers };
        },
        async getProviderProfile(target, profile) {
            const answer = await callRead(target, 'GetProviderProfile', {
                ...(profile.workspace === null ? {} : { workspace_scope: named(profile.workspace) }),
                id: profile.id,
            });
            return answer.profile ?? answer;
        },
        close() {
            for (const p of sessions.values()) void p.then((s) => s.close(), () => undefined);
            sessions.clear();
        },
    };
}
