// Whether a portable zip's app/ is the container image's /app (#105).
//
//   node scripts/compare-app-trees.js <image's /app, copied out> <the zip's app/>
//
// The two differ only in what a zip forces (scripts/build-portable-zip.js):
// the image links each workspace package npm puts in node_modules (the
// contract and the report) to packages/<name>, where the zip holds a real copy
// in node_modules and no packages/<name>; and the zip leaves out the
// scanner's own link, which nothing requires. So the image's tree is read with
// those links followed, and then the two must hold the same files with the
// same bytes. Every difference is printed, and any one exits 1.
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

/** `{ relative path: sha256 }` of every regular file under `dir`; links are reported, not followed. */
function walk(dir, rel = '', files = new Map(), links = new Map()) {
    for (const e of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
        const r = rel === '' ? e.name : `${rel}/${e.name}`;
        if (e.isSymbolicLink()) links.set(r, fs.readlinkSync(path.join(dir, r)));
        else if (e.isDirectory()) walk(dir, r, files, links);
        else if (e.isFile()) files.set(r, crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, r))).digest('hex'));
        else throw new Error(`${r}: neither a file, a folder nor a link`);
    }
    return { files, links };
}

/** The image's tree as the zip lays it out. */
function imageAsZip(imageDir) {
    const { files, links } = walk(imageDir);
    const moved = new Map();
    for (const [link, target] of links) {
        const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(link), target));
        const m = /^packages\/(contract|report|scanner)$/.exec(resolved);
        if (m === null || !link.startsWith('node_modules/')) throw new Error(`the image has a link the zip does not account for: ${link} -> ${target}`);
        if (m[1] !== 'scanner') moved.set(`${resolved}/`, `${link}/`);
    }
    const out = new Map();
    for (const [f, hash] of files) {
        const from = [...moved.keys()].find((prefix) => f.startsWith(prefix));
        if (from !== undefined) out.set(moved.get(from) + f.slice(from.length), hash);
        else out.set(f, hash);
    }
    return out;
}

function compare(imageDir, zipAppDir) {
    const want = imageAsZip(imageDir);
    const { files: got, links } = walk(zipAppDir);
    const problems = [];
    for (const l of links.keys()) problems.push(`the zip holds a link: ${l}`);
    for (const [f, hash] of want) {
        if (!got.has(f)) problems.push(`only in the image: ${f}`);
        else if (got.get(f) !== hash) problems.push(`different bytes: ${f}`);
    }
    for (const f of got.keys()) if (!want.has(f)) problems.push(`only in the zip: ${f}`);
    return { problems, count: want.size };
}

if (require.main === module) {
    const [imageDir, zipAppDir] = process.argv.slice(2);
    if (imageDir === undefined || zipAppDir === undefined) {
        process.stderr.write('usage: node scripts/compare-app-trees.js <image app dir> <zip app dir>\n');
        process.exit(2);
    }
    const { problems, count } = compare(imageDir, zipAppDir);
    for (const p of problems) process.stdout.write(`${p}\n`);
    process.stdout.write(problems.length === 0 ? `the zip's app/ is the image's /app: ${count} files, the same bytes\n` : `${problems.length} differences\n`);
    process.exit(problems.length === 0 ? 0 : 1);
}

module.exports = { compare, imageAsZip };
