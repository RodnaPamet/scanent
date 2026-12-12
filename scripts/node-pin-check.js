#!/usr/bin/env node
// Is the Node.js the portable zips pin still the newest of its major line?
//
//   node scripts/node-pin-check.js [--index <file>]
//
// Reads deploy/portable/node.json and Node.js's release index
// (https://nodejs.org/dist/index.json, or a file for tests) and prints one
// JSON object: the pinned version, the newest of the same major, whether the
// pin is behind, the releases after the pin that Node.js marked as security
// releases, and, when behind, the title and body of the issue to open.
//
// Exit 0: the pin is the newest. Exit 10: the pin is behind. Exit 1: the
// index could not be read or holds no release of the pin's major line. No
// release of that line is an error, never "up to date".
//
// This only reports. Moving the pin stays scripts/update-node.sh, which writes
// it only after Node.js's signed list of checksums verifies.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const INDEX_URL = 'https://nodejs.org/dist/index.json';
const EXIT_BEHIND = 10;

class PinCheckError extends Error {}

/** `24.10.1` or `v24.10.1` as three numbers; anything else is null. */
function parseVersion(v) {
    const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(String(v));
    return m === null ? null : [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compare(a, b) {
    for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return 0;
}

const text = (v) => v.join('.');

/**
 * The decision, from the pin's version and the parsed index. Pure: no file,
 * no network.
 */
function checkPin(pinned, index) {
    const pin = parseVersion(pinned);
    if (pin === null) throw new PinCheckError(`the pin's version ${JSON.stringify(pinned)} is not x.y.z`);
    if (!Array.isArray(index)) throw new PinCheckError('the release index is not a list');
    const line = [];
    for (const entry of index) {
        const v = parseVersion(entry?.version);
        if (v !== null && v[0] === pin[0]) line.push({ v, security: entry.security === true });
    }
    if (line.length === 0) throw new PinCheckError(`the release index holds no ${pin[0]}.x release`);
    line.sort((a, b) => compare(b.v, a.v));
    const latest = line[0].v;
    const newer = line.filter((e) => compare(e.v, pin) > 0);
    const result = {
        pinned: text(pin),
        latest: text(latest),
        behind: newer.length > 0,
        security: newer.filter((e) => e.security).map((e) => text(e.v)),
    };
    if (result.behind) {
        result.title = `Node ${result.latest} is out; the portable zips pin ${result.pinned}`;
        result.body = [
            `Node.js ${result.latest} is the newest ${pin[0]}.x release. The portable zips pin ${result.pinned} (\`deploy/portable/node.json\`).`,
            '',
            result.security.length > 0
                ? `Node.js marked these releases after the pin as security releases: ${result.security.join(', ')}.`
                : 'Node.js marked none of the releases after the pin as a security release.',
            '',
            `To move the pin: \`scripts/update-node.sh ${result.latest}\`, which writes it only after Node.js's signed \`SHASUMS256.txt\` verifies, then a pull request. The image's Node.js moves with its base, through Dependabot.`,
            '',
            'Opened by `.github/workflows/node-pin.yml`, which opens one issue per title while it is open.',
        ].join('\n');
    }
    return result;
}

async function readIndex(file) {
    if (file !== null) return JSON.parse(fs.readFileSync(file, 'utf8'));
    const res = await globalThis.fetch(INDEX_URL);
    if (!res.ok) throw new PinCheckError(`${INDEX_URL}: HTTP ${res.status}`);
    return res.json();
}

async function main(argv) {
    let indexFile = null;
    let pinFile = path.join(ROOT, 'deploy', 'portable', 'node.json');
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === '--index' && i + 1 < argv.length) indexFile = argv[++i];
        else if (argv[i] === '--pin' && i + 1 < argv.length) pinFile = argv[++i];
        else throw new PinCheckError(`usage: node-pin-check.js [--index <file>] [--pin <file>] (got ${argv[i]})`);
    }
    const pinned = JSON.parse(fs.readFileSync(pinFile, 'utf8')).version;
    const result = checkPin(pinned, await readIndex(indexFile));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.behind ? EXIT_BEHIND : 0;
}

if (require.main === module) {
    main(process.argv.slice(2)).then(
        (code) => process.exit(code),
        (err) => {
            process.stderr.write(`node-pin-check: ${err instanceof Error ? err.message : String(err)}\n`);
            process.exit(1);
        },
    );
}

module.exports = { checkPin, parseVersion, PinCheckError, EXIT_BEHIND };
