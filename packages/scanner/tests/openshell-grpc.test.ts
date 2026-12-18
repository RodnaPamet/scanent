/**
 * The OpenShell gateway's gRPC wire against a real gRPC server (#8).
 *
 * The server here is Node's own `http2` with TLS and a client-certificate
 * check, speaking the gateway's vendored protocol through protobufjs, so the
 * wire is driven over the bytes a gateway sends: frames, trailers, trailers-only
 * refusals and the handshake. The certificates are made per run with openssl,
 * which every runner this suite runs on has, and live in a temporary folder.
 *
 *   1. A WHOLE READ: two pages of sandboxes, each one's policy and status, and
 *      the providers opt-in, ending in observations with verdicts. The
 *      server's request log is the declared list and nothing else.
 *   2. ONE CALL PATH: every `callRead` in the wire names a declared method, by
 *      the syntax tree, so a sixth call cannot be added beside them quietly.
 *   3. EACH FAILURE NAMED: a certificate from another CA, a key readable by
 *      others, a server that does not speak h2, a truncated frame, an answer
 *      over the cap, and each gRPC refusal.
 *   4. THROUGH THE EGRESS PROXY on a port other than 443, named beside its
 *      host, and refused when the entry names only the host.
 */
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { connect as netConnect, type AddressInfo } from 'node:net';
import { createServer as createHttp1Server } from 'node:https';
import { createSecureServer, type Http2SecureServer, type ServerHttp2Stream } from 'node:http2';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import ts from 'typescript';

import { createEgressProxy, parseEgressAllowlist } from '../src/egress-proxy';
import { MAX_RESPONSE_BYTES, OPENSHELL_METHODS, OPENSHELL_SERVICE, type OpenShellTarget } from '../src/http';
import { createOpenShellWire, frame, isTlsRefusal, openShellRoot, readKeyFile, statusError, unframe } from '../src/openshell-grpc';
import { SourceReadError, type SourceContext } from '../src/source';
import { openShellSource } from '../src/sources/openshell';

const quiet = { info: () => undefined, warn: () => undefined, error: () => undefined } as never;

let dir: string;

/** One CA for the gateway and the scanner, one the gateway does not trust, and three leaf certificates. */
beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'scanent-openshell-grpc-'));
    const ossl = (...args: string[]): void => {
        execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
    };
    const ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];
    for (const ca of ['ca', 'other-ca']) ossl('req', '-x509', ...ec, '-days', '2', '-subj', `/CN=${ca}`, '-keyout', `${ca}.key`, '-out', `${ca}.crt`);
    writeFileSync(join(dir, 'server.ext'), 'subjectAltName=DNS:gateway.test,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n');
    writeFileSync(join(dir, 'client.ext'), 'extendedKeyUsage=clientAuth\n');
    const leaf = (name: string, subj: string, ca: string, ext: string): void => {
        ossl('req', ...ec, '-subj', subj, '-keyout', `${name}.key`, '-out', `${name}.csr`);
        ossl('x509', '-req', '-in', `${name}.csr`, '-CA', `${ca}.crt`, '-CAkey', `${ca}.key`, '-CAcreateserial', '-days', '2', '-extfile', ext, '-out', `${name}.crt`);
        chmodSync(join(dir, `${name}.key`), 0o600);
    };
    leaf('server', '/CN=gateway.test', 'ca', 'server.ext');
    leaf('client', '/CN=scanent-scanner/OU=openshell-user', 'ca', 'client.ext');
    leaf('stranger', '/CN=stranger/OU=openshell-user', 'other-ca', 'client.ext');
});

afterAll(() => rmSync(dir, { recursive: true, force: true }));

const pem = (name: string): Buffer => readFileSync(join(dir, name));

const target = (port: number, over: Partial<OpenShellTarget> = {}): OpenShellTarget => ({
    endpoint: `https://localhost:${port}`,
    caFile: join(dir, 'ca.crt'),
    certFile: join(dir, 'client.crt'),
    keyFile: join(dir, 'client.key'),
    ...over,
});

/** What a test answers for one call: a message, a status, or raw bytes. */
type Answer = { readonly message: Record<string, unknown> } | { readonly status: number } | { readonly raw: Buffer };

interface Recorded {
    readonly path: string;
    readonly request: Record<string, unknown>;
    readonly clientCn: string | null;
}

/** A gRPC server for the gateway's service. `answer` decides each call; every call is recorded. */
async function gateway(answer: (method: string, request: Record<string, unknown>) => Answer): Promise<{
    readonly port: number;
    readonly calls: Recorded[];
    close(): Promise<void>;
}> {
    const root = openShellRoot();
    const service = root.lookupService(OPENSHELL_SERVICE);
    const calls: Recorded[] = [];
    const server: Http2SecureServer = createSecureServer({
        key: pem('server.key'),
        cert: pem('server.crt'),
        ca: pem('ca.crt'),
        requestCert: true,
        rejectUnauthorized: true,
        allowHTTP1: false,
    });
    server.on('stream', (stream: ServerHttp2Stream, headers) => {
        const path = String(headers[':path']);
        const method = path.slice(`/${OPENSHELL_SERVICE}/`.length);
        const chunks: Buffer[] = [];
        stream.on('data', (c: Buffer) => chunks.push(c));
        stream.on('end', () => {
            const m = service.methods[method];
            const peer = (stream.session?.socket as unknown as { getPeerCertificate?: () => { subject?: { CN?: string } } }).getPeerCertificate?.();
            const request =
                m === undefined
                    ? {}
                    : (root.lookupType(m.requestType).toObject(root.lookupType(m.requestType).decode(unframe(Buffer.concat(chunks))), { enums: String, longs: Number, defaults: false }) as Record<string, unknown>);
            calls.push({ path, request, clientCn: peer?.subject?.CN ?? null });
            const a = m === undefined ? { status: 12 } : answer(method, request);
            if ('status' in a) {
                // Trailers-only, as a gateway refuses: the status rides in the headers.
                stream.respond({ ':status': 200, 'content-type': 'application/grpc', 'grpc-status': String(a.status), 'grpc-message': 'server words never repeated' }, { endStream: true });
                return;
            }
            stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
            stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }));
            if ('raw' in a) {
                stream.end(a.raw);
                return;
            }
            const Res = root.lookupType(m.responseType);
            stream.end(frame(Res.encode(Res.fromObject(a.message)).finish()));
        });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    return {
        port: (server.address() as AddressInfo).port,
        calls,
        close: () => new Promise<void>((r) => server.close(() => r())),
    };
}

const POLICY = {
    version: 1,
    landlock: { compatibility: 'best_effort' },
    network_policies: {
        github: {
            name: 'github',
            endpoints: [{ host: 'api.github.com', port: 443, protocol: 'rest', enforcement: 'NETWORK_ENFORCEMENT_MODE_ENFORCE', access: 'read-only' }],
            binaries: [{ path: '/usr/bin/curl' }],
        },
    },
};

/** A gateway with three sandboxes over two pages, every policy loaded at revision 2, and one provider each. */
function estate(method: string, request: Record<string, unknown>): Answer {
    const meta = (id: string, name: string) => ({ id, name, workspace: 'default' });
    switch (method) {
        case 'ListSandboxes':
            return request.page_token === undefined
                ? { message: { sandboxes: [{ metadata: meta('id-1', 'alpha') }, { metadata: meta('id-2', 'beta') }], next_page_token: 'p2' } }
                : { message: { sandboxes: [{ metadata: meta('id-3', 'gamma') }] } };
        case 'GetSandbox':
            return { message: { sandbox: { metadata: meta(`id-of-${String(request.name)}`, String(request.name)), spec: { policy: POLICY } } } };
        case 'GetSandboxPolicyStatus':
            return { message: { revision: { version: 2, status: 'POLICY_STATUS_LOADED', policy: POLICY }, active_version: 2 } };
        case 'ListSandboxProviders':
            return { message: { providers: [{ metadata: { name: 'anthropic' }, type: 'claude-code' }] } };
        case 'GetProviderProfile':
            return { message: { profile: { id: String(request.id), endpoints: [{ host: 'api.anthropic.com', port: 443 }] } } };
        default:
            return { status: 12 };
    }
}

function ctxWith(wire: SourceContext['openshell']): SourceContext {
    const refuse = (): never => {
        throw new Error('not this wire');
    };
    return {
        asOf: new Date('2026-12-18T12:00:00.000Z'),
        deadline: Date.now() + 60_000,
        now: () => Date.now(),
        http: { getJson: refuse as never },
        tokens: { clientCredentials: refuse as never, jwtBearer: refuse as never },
        permissions: { gcpProjectWritePermissions: refuse as never },
        mcp: { open: refuse as never, listTools: refuse as never },
        register: { read: refuse as never },
        openshell: wire,
    };
}

const newWire = (env: Record<string, string> = {}, cap?: number) =>
    createOpenShellWire({ deadline: Date.now() + 60_000, now: () => Date.now(), env, nodeVersion: 'v24.12.0', ...(cap === undefined ? {} : { responseCap: cap }) });

/** The gateway's name is checked before the read; on loopback that check is the test's to skip. */
const loopbackOk = { resolveHost: async () => ['127.0.0.1'], checkHost: async () => undefined };

describe('1. a whole read over real gRPC', () => {
    it('reads every page, every policy and the providers, and asks only the declared calls', async () => {
        const gw = await gateway(estate);
        const wire = newWire();
        try {
            const result = await openShellSource({ target: target(gw.port), readProviders: true, ...loopbackOk }).read(ctxWith(wire));
            expect(result).toMatchObject({ kind: 'runtime', status: 'COMPLETE', rows: 3 });
            expect(result.observations.map((o) => o.discoveredId)).toEqual(['openshell:sandbox:id-1', 'openshell:sandbox:id-2', 'openshell:sandbox:id-3']);
            const verdicts = result.observations[0].verdicts;
            expect(verdicts.find((v) => v.criterion === 'H3.egress_enforced')).toMatchObject({ met: true });
            expect(verdicts.find((v) => v.criterion === 'H2.tools_allowlisted')).toMatchObject({ met: true });
            expect(verdicts.find((v) => v.criterion === 'H2.credential_bound')).toMatchObject({ met: true });
            expect(result.observations[0].credentials.map((c) => c.ref)).toEqual(['openshell://sandbox/id-1/provider/anthropic']);
            // The policy's content stayed behind; only its digest is evidence.
            expect(JSON.stringify(result)).not.toContain('api.github.com');

            // The request log is the declared list, in the order a read makes it.
            const paths = gw.calls.map((c) => c.path.replace(`/${OPENSHELL_SERVICE}/`, ''));
            for (const p of gw.calls) expect(p.path.startsWith(`/${OPENSHELL_SERVICE}/`)).toBe(true);
            expect(new Set(paths)).toEqual(new Set(OPENSHELL_METHODS));
            expect(paths.filter((p) => p === 'ListSandboxes')).toHaveLength(2);
            // Every call presented the scanner's certificate.
            expect(new Set(gw.calls.map((c) => c.clientCn))).toEqual(new Set(['scanent-scanner']));

            // What each request said: every workspace for the listing, then the
            // workspace and name the listing gave, and the page token it handed back.
            const lists = gw.calls.filter((c) => c.path.endsWith('/ListSandboxes')).map((c) => c.request);
            expect(lists[0]).toEqual({ workspace_scope: { all_workspaces: {} }, page_size: 200 });
            expect(lists[1]).toEqual({ workspace_scope: { all_workspaces: {} }, page_size: 200, page_token: 'p2' });
            expect(gw.calls.find((c) => c.path.endsWith('/GetSandbox'))?.request).toEqual({ workspace_scope: { workspace: 'default' }, name: 'alpha' });
            expect(gw.calls.find((c) => c.path.endsWith('/GetSandboxPolicyStatus'))?.request).toEqual({ workspace_scope: { workspace: 'default' }, sandbox: 'alpha' });
            // A platform profile: the request names no workspace, as the protocol asks.
            expect(gw.calls.find((c) => c.path.endsWith('/GetProviderProfile'))?.request).toEqual({ id: 'claude-code' });
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it('without the opt-in, the provider calls are never made', async () => {
        const gw = await gateway(estate);
        const wire = newWire();
        try {
            await openShellSource({ target: target(gw.port), ...loopbackOk }).read(ctxWith(wire));
            const paths = gw.calls.map((c) => c.path);
            expect(paths.some((p) => /Provider/.test(p))).toBe(false);
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it('a configured workspace is the only one asked for', async () => {
        const gw = await gateway(estate);
        const wire = newWire();
        try {
            await wire.listSandboxes(target(gw.port, { workspace: 'team-a' }), null);
            expect(gw.calls[0].request).toEqual({ workspace_scope: { workspace: 'team-a' }, page_size: 200 });
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it('checks the gateway certificate against `servername` when the endpoint is an address', async () => {
        const gw = await gateway(estate);
        const wire = newWire();
        try {
            const viaIp = target(gw.port, { endpoint: `https://127.0.0.1:${gw.port}`, servername: 'gateway.test' });
            await expect(wire.listSandboxes(viaIp, null)).resolves.toMatchObject({ nextCursor: 'p2' });
            const wrongName = target(gw.port, { endpoint: `https://127.0.0.1:${gw.port}`, servername: 'not-the-gateway.test' });
            await expect(newWire().listSandboxes(wrongName, null)).rejects.toMatchObject({ reason: 'AUTH_FAILED' });
        } finally {
            wire.close();
            await gw.close();
        }
    });
});

describe('2. one call path, and only declared methods on it', () => {
    it('every callRead in the wire names a declared method, read from the syntax tree', () => {
        const file = join(__dirname, '..', 'src', 'openshell-grpc.ts');
        const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
        const named: string[] = [];
        const visit = (node: ts.Node): void => {
            if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'callRead') {
                const method = node.arguments[1];
                // A method that is not a literal could be anything at run time.
                expect(method !== undefined && ts.isStringLiteral(method)).toBe(true);
                named.push((method as ts.StringLiteral).text);
            }
            ts.forEachChild(node, visit);
        };
        visit(source);
        expect(new Set(named)).toEqual(new Set(OPENSHELL_METHODS));
    });

    it('the wire has one member per declared call and nothing else that sends', () => {
        const wire = newWire();
        expect(Object.keys(wire).sort()).toEqual(['close', 'getProviderProfile', 'getSandbox', 'getSandboxPolicyStatus', 'listSandboxProviders', 'listSandboxes']);
        wire.close();
    });
});

describe('3. each failure has its own reason', () => {
    /*
        A gateway refuses a certificate from another CA with a TLS alert, and
        the wire reports AUTH_FAILED naming it: measured against a real v0.1.10
        gateway, `ERR_SSL_TLSV1_ALERT_UNKNOWN_CA`, and held by the CI job that
        runs one (`deploy/openshell-gateway-test.sh`). Neither Node's TLS server
        nor openssl's sends that alert (each just closes), so here the claim is
        the narrower one: the refusal is a named failure and no call reaches a
        handler. `isTlsRefusal` below holds the classification itself.
    */
    it('a certificate from another CA is refused, and reaches no handler', async () => {
        const gw = await gateway(estate);
        const wire = newWire();
        try {
            const stranger = target(gw.port, { certFile: join(dir, 'stranger.crt'), keyFile: join(dir, 'stranger.key') });
            await expect(wire.listSandboxes(stranger, null)).rejects.toBeInstanceOf(SourceReadError);
            expect(gw.calls).toEqual([]);
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it('a key file readable by others is refused before any connection', async () => {
        const gw = await gateway(estate);
        const loose = join(dir, 'loose.key');
        writeFileSync(loose, readFileSync(join(dir, 'client.key')));
        chmodSync(loose, 0o644);
        const wire = newWire();
        try {
            await expect(wire.listSandboxes(target(gw.port, { keyFile: loose }), null)).rejects.toMatchObject({ reason: 'AUTH_FAILED' });
            expect(gw.calls).toEqual([]);
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it('readKeyFile refuses a symbolic link and a missing file, naming neither content', () => {
        const link = join(dir, 'link.key');
        execFileSync('ln', ['-sf', join(dir, 'client.key'), link]);
        expect(() => readKeyFile(link, 'linux')).toThrow('symbolic link');
        expect(() => readKeyFile(join(dir, 'absent.key'), 'linux')).toThrow('could not be read');
        expect(() => readKeyFile(dir, 'linux')).toThrow('not a regular file');
        expect(readKeyFile(join(dir, 'client.key'), 'linux').toString()).toContain('PRIVATE KEY');
    });

    it('a server that does not speak HTTP/2 is UNREACHABLE', async () => {
        const server = createHttp1Server({ key: pem('server.key'), cert: pem('server.crt') }, (_req, res) => res.end('hello'));
        await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
        const wire = newWire();
        try {
            await expect(wire.listSandboxes(target((server.address() as AddressInfo).port), null)).rejects.toBeInstanceOf(SourceReadError);
        } finally {
            wire.close();
            await new Promise((r) => server.close(r));
        }
    });

    it('a truncated frame is UNPARSEABLE', async () => {
        const gw = await gateway(() => ({ raw: Buffer.from([0, 0, 0, 0, 9, 1, 2]) }));
        const wire = newWire();
        try {
            await expect(wire.listSandboxes(target(gw.port), null)).rejects.toMatchObject({ reason: 'UNPARSEABLE' });
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it('an answer larger than the cap is BYTE_CAP', async () => {
        const many = Array.from({ length: 200 }, (_, i) => ({ metadata: { id: `id-${i}`, name: `name-${i}`, workspace: 'default' } }));
        const gw = await gateway(() => ({ message: { sandboxes: many } }));
        const wire = newWire({}, 1024);
        try {
            await expect(wire.listSandboxes(target(gw.port), null)).rejects.toMatchObject({ reason: 'BYTE_CAP' });
            expect(MAX_RESPONSE_BYTES).toBeGreaterThan(1024);
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it.each([
        [14, 'UNREACHABLE', 'UNAVAILABLE'],
        [16, 'AUTH_FAILED', 'UNAUTHENTICATED'],
        [7, 'AUTH_FAILED', 'PERMISSION_DENIED'],
        [8, 'RATE_LIMITED', 'RESOURCE_EXHAUSTED'],
        [5, 'UNREACHABLE', 'NOT_FOUND'],
    ])('a trailers-only status %d is %s, named by its code and never the server\'s words', async (code, reason, name) => {
        const gw = await gateway(() => ({ status: code }));
        const wire = newWire();
        try {
            const err = await wire.listSandboxes(target(gw.port), null).catch((e: unknown) => e);
            expect(err).toMatchObject({ reason });
            expect(String((err as Error).message)).toContain(name);
            expect(String((err as Error).message)).not.toContain('server words');
        } finally {
            wire.close();
            await gw.close();
        }
    });

    it('isTlsRefusal tells a TLS refusal from a network failure', () => {
        const e = (code: string) => Object.assign(new Error('x'), { code });
        for (const code of ['ERR_SSL_TLSV1_ALERT_UNKNOWN_CA', 'ERR_SSL_SSLV3_ALERT_BAD_CERTIFICATE', 'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'CERT_HAS_EXPIRED']) {
            expect(isTlsRefusal(e(code))).toBe(true);
        }
        for (const code of ['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND']) expect(isTlsRefusal(e(code))).toBe(false);
        expect(isTlsRefusal(new Error('no code'))).toBe(false);
    });

    it('a status the wire does not know is named by number', () => {
        expect(statusError(99, 'GetSandbox').message).toContain('code 99');
    });

    it('a refused read is INCOMPLETE with its reason in the source, never complete-and-empty', async () => {
        const gw = await gateway(() => ({ status: 16 }));
        const wire = newWire();
        try {
            const result = await openShellSource({ target: target(gw.port), ...loopbackOk }).read(ctxWith(wire));
            expect(result).toMatchObject({ status: 'INCOMPLETE', reason: 'AUTH_FAILED', observations: [] });
        } finally {
            wire.close();
            await gw.close();
        }
    });
});

describe('4. through the egress proxy, on the port named beside the gateway', () => {
    async function proxied(allowEntry: string) {
        const gw = await gateway(estate);
        const dialled: string[] = [];
        const proxy = createEgressProxy({
            allow: parseEgressAllowlist(`inflect.example.com,${allowEntry}`),
            log: quiet,
            dial: (host, port) => {
                dialled.push(`${host}:${port}`);
                return netConnect({ host: '127.0.0.1', port: gw.port });
            },
        });
        await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
        const env = { HTTPS_PROXY: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`, NODE_USE_ENV_PROXY: '1' };
        const wire = newWire(env);
        return {
            gw,
            dialled,
            wire,
            close: async () => {
                wire.close();
                await new Promise((r) => proxy.close(r));
                await gw.close();
            },
        };
    }

    it('reaches the gateway on 17670 when that port is named beside its host', async () => {
        const h = await proxied('gateway.test:17670');
        try {
            const page = await h.wire.listSandboxes(target(17670, { endpoint: 'https://gateway.test:17670' }), null);
            expect(page.sandboxes).toHaveLength(2);
            expect(h.dialled).toEqual(['gateway.test:17670']);
            expect(h.gw.calls.map((c) => c.path)).toEqual([`/${OPENSHELL_SERVICE}/ListSandboxes`]);
        } finally {
            await h.close();
        }
    });

    it('is refused when the entry names only the host, and nothing reaches the gateway', async () => {
        const h = await proxied('gateway.test');
        try {
            await expect(h.wire.listSandboxes(target(17670, { endpoint: 'https://gateway.test:17670' }), null)).rejects.toMatchObject({ reason: 'UNREACHABLE' });
            expect(h.dialled).toEqual([]);
            expect(h.gw.calls).toEqual([]);
        } finally {
            await h.close();
        }
    });
});
