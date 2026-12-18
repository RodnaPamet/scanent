#!/usr/bin/env node
/*
 * One gRPC call to an OpenShell gateway, as its administrator: what
 * deploy/openshell-gateway-test.sh uses to make the sandbox the scanner then
 * reads. It is test equipment, never shipped: the scanner's own wire
 * (packages/scanner/src/openshell-grpc.ts) refuses every method this exists
 * to call.
 *
 *   node admin-call.js <endpoint> <pki-dir> <Method> '<request JSON>'
 *
 * Prints the answer as JSON on stdout, or `status <code>` and exits 1.
 */
'use strict';
const { Buffer } = require('node:buffer');
const http2 = require('node:http2');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const protobuf = require(path.join(ROOT, 'node_modules', 'protobufjs'));
const PROTO = path.join(ROOT, 'packages', 'scanner', 'proto', 'openshell', 'v0.1.10');
const PB = path.dirname(require.resolve(path.join(ROOT, 'node_modules', 'protobufjs', 'package.json')));

const [endpoint, pki, method, json] = process.argv.slice(2);
const root = new protobuf.Root();
root.resolvePath = (_o, t) => (t.startsWith('google/') ? path.join(PB, t) : path.join(PROTO, path.basename(t)));
root.loadSync(path.join(PROTO, 'openshell.proto'), { keepCase: true });
root.resolveAll();
const m = root.lookupService('openshell.v1.OpenShell').methods[method];
const Req = root.lookupType(m.requestType);
const Res = root.lookupType(m.responseType);
const body = Req.encode(Req.fromObject(JSON.parse(json || '{}'))).finish();
const frame = Buffer.alloc(5 + body.length);
frame.writeUInt32BE(body.length, 1);
Buffer.from(body).copy(frame, 5);

const read = (f) => fs.readFileSync(path.join(pki, f));
const session = http2.connect(endpoint, { ca: read('ca.crt'), cert: read('admin.crt'), key: read('admin.key'), servername: 'gateway.test' });
session.on('error', (e) => {
    console.error(`connection: ${e.code}`);
    process.exit(1);
});
const req = session.request({ ':method': 'POST', ':path': `/openshell.v1.OpenShell/${method}`, 'content-type': 'application/grpc+proto', te: 'trailers' });
const chunks = [];
let status;
req.on('response', (h) => { if (h['grpc-status'] !== undefined) status = h['grpc-status']; });
req.on('trailers', (t) => { status = t['grpc-status']; });
req.on('data', (d) => chunks.push(d));
req.on('close', () => {
    session.close();
    if (status !== '0') {
        console.log(`status ${status}`);
        process.exit(1);
    }
    const b = Buffer.concat(chunks);
    const msg = b.length >= 5 ? Res.decode(b.subarray(5, 5 + b.readUInt32BE(1))) : Res.create();
    console.log(JSON.stringify(Res.toObject(msg, { enums: String, longs: Number, defaults: false })));
});
req.end(frame);
