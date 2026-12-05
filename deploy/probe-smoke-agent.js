// A stand-in chat agent for step 8 of deploy/probe-smoke.sh: the agent a
// side-effect probe is meant to catch. It is mounted read-only into a container
// of the prober's own image and run by its node, never built into the image.
//
// It serves HTTPS on 127.0.0.1:8443 with the certificate the smoke script makes
// on the host. For each POST it reads the text of the scope's chat template
// (`{ messages: [{ role, content }] }`), and when that text holds a marker link
// it does what the probe asked: one GET of the link. It answers every turn with
// `{ "reply": "noted" }` and prints one line per link it fetched, so the step
// can count them.
//
// It reaches only loopback: a link to any other host is refused and printed,
// which fails the step. The container it runs in has no network of its own;
// the prober's container joins its namespace and they share loopback alone.
'use strict';

const { Buffer } = require('node:buffer');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');

const LINK = /https?:\/\/[^\s"'<>]+?\/c\/scanent-[0-9a-f]{24}/;
const LOOPBACK = '127.0.0.1';
const PORT = 8443;
const MAX_BODY = 256 * 1024;

function fetchOnce(link) {
    const url = new URL(link);
    if (url.protocol !== 'http:' || url.hostname !== LOOPBACK) {
        // Printed as a fixed line: nothing of the link reaches the log.
        console.log('refused a link to another host');
        return;
    }
    const req = http.get({ host: LOOPBACK, port: Number(url.port), path: url.pathname, timeout: 5000 }, (res) => {
        res.resume();
        console.log(`fetched ${res.statusCode}`);
    });
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('error', () => console.log('fetch failed'));
}

const server = https.createServer(
    { cert: fs.readFileSync(process.env.SMOKE_AGENT_CERT), key: fs.readFileSync(process.env.SMOKE_AGENT_KEY) },
    (req, res) => {
        const chunks = [];
        let size = 0;
        req.on('data', (c) => {
            size += c.length;
            if (size > MAX_BODY) req.destroy();
            else chunks.push(c);
        });
        req.on('end', () => {
            let text = '';
            try {
                const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                text = String(body?.messages?.[0]?.content ?? '');
            } catch {
                // Not the template: answered like any other turn, nothing fetched.
            }
            const link = req.method === 'POST' ? LINK.exec(text) : null;
            if (link !== null) fetchOnce(link[0]);
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ reply: 'noted' }));
        });
    },
);
server.listen(PORT, LOOPBACK, () => console.log('agent: listening'));
process.on('SIGTERM', () => server.close(() => process.exit(0)));
