// The Windows zip: scanent and the Node.js it runs on, unpacked and run with no
// Docker and nothing installed (#106).
//
//   npm ci && npm run build
//   node scripts/build-windows-zip.js --out <dir> [--node-zip <file>] [--when <ISO time>]
//
// It writes <dir>/scanent-<version>-windows-x64.zip and prints its sha256.
// It runs on Linux: the dependencies are plain JavaScript (zod, js-yaml,
// pdfkit and the packages it brings, typescript), so the tree `npm ci` builds
// here is the tree Windows runs.
//
// WHAT GOES IN, under scanent-<version>-windows-x64/:
//   scanent.cmd, scanent.ps1, README.txt   deploy/windows/, with CRLF line ends
//   node/node.exe, node/LICENSE            from Node's official win-x64 zip,
//                                          whose sha256 must equal deploy/windows/node.json's
//   app/LICENSE, app/NOTICE
//   app/packages/scanner/                  package.json, dist (JavaScript only), node_modules
//   app/node_modules/                      the production tree from the lockfile
// The same tree the container image's /app holds, with two differences a zip
// forces. A zip holds no symbolic link, so each workspace package npm links
// into node_modules (the contract and the report) is written there as a real
// copy of its package.json, dist and node_modules, and the packages/ copies the
// image also keeps are left out: nothing resolves them once the links are
// real. And the scanner's own link (@scanent/scanner) is left out: nothing
// requires it.
//
// The Node download is never trusted by signature here: the build compares it
// with the sha256 scripts/update-windows-node.sh wrote after checking Node's
// GPG signature. Pass --node-zip to use a file already downloaded; it is held
// to the same sha256.
//
// The same source and the same --when give the same bytes: entries are
// sorted, every one carries the one timestamp, and the zip writer is the
// scanner's own deterministic one. --when defaults to SOURCE_DATE_EPOCH, else
// the commit time of HEAD.
'use strict';

const { Buffer } = require('node:buffer');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');

const ROOT = path.resolve(__dirname, '..');
const PACKAGES = ['contract', 'report', 'scanner'];
/** Every package.json the lockfile's workspaces name, and the probe's, which the lockfile also lists. */
const MANIFESTS = ['package.json', 'package-lock.json', ...['contract', 'report', 'scanner', 'probe'].map((p) => `packages/${p}/package.json`)];
/** Text files a Windows user reads or runs: written with CRLF. */
const LAUNCHER_FILES = ['scanent.cmd', 'scanent.ps1', 'README.txt'];
/** The modules the Dockerfile requires from each package before it ships the tree. */
const REQUIRE_CHECKS = [
    ['packages/scanner', ['@rodnapamet/scanent-contract/harness-contract', 'js-yaml', 'pdfkit', 'typescript', 'zod', '@scanent/report/results/score']],
    ['node_modules/@scanent/report', ['@rodnapamet/scanent-contract/harness-ladder', 'zod']],
    ['node_modules/@rodnapamet/scanent-contract', ['zod']],
];

class BuildError extends Error {}

function sha256(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

/** The pin, read and checked for shape. */
function readNodePin(file = path.join(ROOT, 'deploy', 'windows', 'node.json')) {
    const pin = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!/^\d+\.\d+\.\d+$/.test(pin.version)) throw new BuildError('node.json: version is not x.y.z');
    if (pin.file !== `node-v${pin.version}-win-x64.zip`) throw new BuildError('node.json: file does not name the version\'s win-x64 zip');
    if (!/^[0-9a-f]{64}$/.test(pin.sha256)) throw new BuildError('node.json: sha256 is not 64 hex digits');
    return pin;
}

/**
 * One file out of a zip: the classic format only (no ZIP64, no encryption),
 * stored or deflated, found through the central directory. Enough for Node's
 * own release zip, and nothing in it is trusted before its sha256 matched.
 */
function readZipEntry(zip, name) {
    let eocd = -1;
    for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i--) {
        if (zip.readUInt32LE(i) === 0x06054b50) {
            eocd = i;
            break;
        }
    }
    if (eocd < 0) throw new BuildError('not a zip: no end-of-central-directory record');
    const count = zip.readUInt16LE(eocd + 10);
    let at = zip.readUInt32LE(eocd + 16);
    if (count === 0xffff || at === 0xffffffff) throw new BuildError('a ZIP64 archive; this reader takes the classic format only');
    for (let n = 0; n < count; n++) {
        if (zip.readUInt32LE(at) !== 0x02014b50) throw new BuildError('a damaged central directory');
        const flags = zip.readUInt16LE(at + 8);
        const method = zip.readUInt16LE(at + 10);
        const compressed = zip.readUInt32LE(at + 20);
        const size = zip.readUInt32LE(at + 24);
        const nameLen = zip.readUInt16LE(at + 28);
        const extraLen = zip.readUInt16LE(at + 30);
        const commentLen = zip.readUInt16LE(at + 32);
        const local = zip.readUInt32LE(at + 42);
        const entryName = zip.toString('utf8', at + 46, at + 46 + nameLen);
        if (entryName === name) {
            if ((flags & 1) !== 0) throw new BuildError(`${name} is encrypted`);
            if (zip.readUInt32LE(local) !== 0x04034b50) throw new BuildError(`${name}: a damaged local header`);
            const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
            const raw = zip.subarray(start, start + compressed);
            const data = method === 0 ? Buffer.from(raw) : method === 8 ? zlib.inflateRawSync(raw) : null;
            if (data === null) throw new BuildError(`${name}: compression method ${method} is not read here`);
            if (data.length !== size) throw new BuildError(`${name}: the size does not match the directory`);
            return data;
        }
        at += 46 + nameLen + extraLen + commentLen;
    }
    throw new BuildError(`${name} is not in the zip`);
}

/** Node's win-x64 zip, from --node-zip or nodejs.org, held to the pin. */
async function nodeZip(pin, given) {
    let buf;
    if (given !== null) {
        buf = fs.readFileSync(given);
    } else {
        const res = await globalThis.fetch(`https://nodejs.org/dist/v${pin.version}/${pin.file}`);
        if (!res.ok) throw new BuildError(`downloading ${pin.file}: HTTP ${res.status}`);
        buf = Buffer.from(await res.arrayBuffer());
    }
    const got = sha256(buf);
    if (got !== pin.sha256) throw new BuildError(`${pin.file}: sha256 ${got} is not the pinned ${pin.sha256}`);
    return buf;
}

function run(cmd, args, cwd) {
    const r = spawnSync(cmd, args, { cwd, stdio: ['ignore', 'inherit', 'inherit'], env: process.env });
    if (r.status !== 0) throw new BuildError(`${cmd} ${args.join(' ')} exited ${r.status}`);
}

/** Every regular file under `dir`, as `/`-separated paths relative to it; `.bin` folders and npm's hidden lockfile left out. */
function filesUnder(dir, rel = '') {
    const out = [];
    for (const e of fs.readdirSync(path.join(dir, rel), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
        const r = rel === '' ? e.name : `${rel}/${e.name}`;
        if (e.name === '.bin' || e.name === '.package-lock.json') continue;
        if (e.isSymbolicLink()) out.push({ link: r });
        else if (e.isDirectory()) out.push(...filesUnder(dir, r));
        else if (e.isFile()) out.push({ file: r });
        else throw new BuildError(`${r}: neither a file, a folder nor a link`);
    }
    return out;
}

/** A package's shipped files (package.json, dist JavaScript, its own node_modules), under `prefix`. */
function packageEntries(stage, name, prefix, add) {
    const dir = path.join(stage, 'packages', name);
    add(`${prefix}/package.json`, path.join(dir, 'package.json'));
    for (const f of filesUnder(path.join(dir, 'dist'))) {
        if (f.link !== undefined) throw new BuildError(`packages/${name}/dist/${f.link} is a link`);
        if (f.file.endsWith('.js')) add(`${prefix}/dist/${f.file}`, path.join(dir, 'dist', f.file));
    }
    const nm = path.join(dir, 'node_modules');
    if (fs.existsSync(nm)) {
        for (const f of filesUnder(nm)) {
            if (f.link !== undefined) throw new BuildError(`packages/${name}/node_modules/${f.link} is a link`);
            add(`${prefix}/node_modules/${f.file}`, path.join(nm, f.file));
        }
    }
}

/** The app/ entries: `{ name, source }`, from a staged production install. */
function appEntries(stage) {
    const entries = [];
    const add = (name, source) => entries.push({ name: `app/${name}`, source });
    add('LICENSE', path.join(ROOT, 'LICENSE'));
    add('NOTICE', path.join(ROOT, 'NOTICE'));
    packageEntries(stage, 'scanner', 'packages/scanner', add);
    for (const f of filesUnder(path.join(stage, 'node_modules'))) {
        if (f.file !== undefined) {
            add(`node_modules/${f.file}`, path.join(stage, 'node_modules', f.file));
            continue;
        }
        const target = path.relative(path.join(stage, 'packages'), fs.realpathSync(path.join(stage, 'node_modules', f.link)));
        const name = target.split(path.sep);
        if (name.length !== 1 || !PACKAGES.includes(name[0])) throw new BuildError(`node_modules/${f.link} links outside the workspace packages`);
        if (name[0] === 'scanner') continue;
        packageEntries(stage, name[0], `node_modules/${f.link}`, add);
    }
    return entries;
}

/** `npm ci --omit=dev` in a copy of the manifests, with this checkout's compiled dist beside it. */
function stageProduction(stage) {
    for (const m of MANIFESTS) {
        fs.mkdirSync(path.dirname(path.join(stage, m)), { recursive: true });
        fs.copyFileSync(path.join(ROOT, m), path.join(stage, m));
    }
    run('npm', ['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'], stage);
    for (const p of PACKAGES) {
        const dist = path.join(ROOT, 'packages', p, 'dist');
        if (!fs.existsSync(dist)) throw new BuildError(`packages/${p}/dist is missing: run \`npm run build\` first`);
        fs.cpSync(dist, path.join(stage, 'packages', p, 'dist'), { recursive: true });
    }
}

/** The zip's tree written out as plain files, then the Dockerfile's require checks and `help` run against it: links gone, does it still resolve? */
function checkUnpacked(entries, prefix) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-winzip-check-'));
    try {
        for (const e of entries) {
            if (!e.name.startsWith(`${prefix}/app/`)) continue;
            const out = path.join(dir, e.name.slice(prefix.length + 1));
            fs.mkdirSync(path.dirname(out), { recursive: true });
            fs.writeFileSync(out, e.content);
        }
        for (const [where, modules] of REQUIRE_CHECKS) {
            const r = spawnSync(process.execPath, ['-e', `for (const m of ${JSON.stringify(modules)}) require(m)`], { cwd: path.join(dir, 'app', where), encoding: 'utf8' });
            if (r.status !== 0) throw new BuildError(`in app/${where}, a module did not resolve:\n${r.stderr}`);
        }
        const help = spawnSync(process.execPath, [path.join(dir, 'app', 'packages', 'scanner', 'dist', 'cli.js'), 'help'], { encoding: 'utf8' });
        if (help.status !== 0) throw new BuildError(`scanent help, run from the unpacked tree, exited ${help.status}:\n${help.stderr}`);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

function commitTime() {
    if (process.env.SOURCE_DATE_EPOCH !== undefined && /^\d+$/.test(process.env.SOURCE_DATE_EPOCH)) return new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000);
    const r = spawnSync('git', ['log', '-1', '--format=%ct'], { cwd: ROOT, encoding: 'utf8' });
    if (r.status !== 0 || !/^\d+\s*$/.test(r.stdout)) throw new BuildError('no --when, no SOURCE_DATE_EPOCH, and git gave no commit time');
    return new Date(Number(r.stdout.trim()) * 1000);
}

/** Whether `text` holds anything but printable ASCII, tabs and line ends. */
const notAscii = (text) => [...text].some((ch) => {
    const c = ch.charCodeAt(0);
    return c > 0x7e || (c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d);
});

const crlf = (buf) => Buffer.from(buf.toString('utf8').replace(/\r\n/g, '\n').replace(/\n/g, '\r\n'), 'utf8');

/**
 * The archive's entries, sorted. `stage` holds a production install (see
 * `stageProduction`); `nodeZipBuf` is Node's verified zip.
 */
function zipEntries({ version, stage, nodeZipBuf, pin }) {
    const prefix = `scanent-${version}-windows-x64`;
    const nodeDir = `node-v${pin.version}-win-x64`;
    const entries = [];
    for (const f of LAUNCHER_FILES) {
        let text = fs.readFileSync(path.join(ROOT, 'deploy', 'windows', f), 'utf8');
        if (f === 'README.txt') text = text.replace(/@VERSION@/g, version).replace(/@NODE_VERSION@/g, pin.version);
        if (notAscii(text)) throw new BuildError(`deploy/windows/${f} holds a character outside ASCII`);
        entries.push({ name: `${prefix}/${f}`, content: crlf(Buffer.from(text, 'utf8')) });
    }
    entries.push({ name: `${prefix}/node/node.exe`, content: readZipEntry(nodeZipBuf, `${nodeDir}/node.exe`) });
    entries.push({ name: `${prefix}/node/LICENSE`, content: readZipEntry(nodeZipBuf, `${nodeDir}/LICENSE`) });
    for (const e of appEntries(stage)) entries.push({ name: `${prefix}/${e.name}`, content: fs.readFileSync(e.source) });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    return { prefix, entries };
}

function parseArgs(argv) {
    const opts = { out: null, nodeZip: null, when: null };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        const v = argv[i + 1];
        if ((a === '--out' || a === '--node-zip' || a === '--when') && v !== undefined) {
            if (a === '--out') opts.out = v;
            else if (a === '--node-zip') opts.nodeZip = v;
            else opts.when = v;
            i++;
        } else {
            throw new BuildError(`usage: node scripts/build-windows-zip.js --out <dir> [--node-zip <file>] [--when <ISO time>]  (unknown or incomplete: ${a})`);
        }
    }
    if (opts.out === null) throw new BuildError('--out <dir> is required');
    return opts;
}

async function main() {
    const opts = parseArgs(process.argv.slice(2));
    const { SCANNER_VERSION } = require(path.join(ROOT, 'packages', 'scanner', 'dist', 'scanner-surface.js'));
    const { zipArchive } = require(path.join(ROOT, 'packages', 'scanner', 'dist', 'zip.js'));
    const pin = readNodePin();
    const when = opts.when === null ? commitTime() : new Date(opts.when);
    if (Number.isNaN(when.getTime())) throw new BuildError('--when is not a time');
    const nodeZipBuf = await nodeZip(pin, opts.nodeZip);
    const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-winzip-'));
    try {
        stageProduction(stage);
        const { prefix, entries } = zipEntries({ version: SCANNER_VERSION, stage, nodeZipBuf, pin });
        checkUnpacked(entries, prefix);
        const zip = zipArchive(entries, when);
        fs.mkdirSync(opts.out, { recursive: true });
        const file = path.join(opts.out, `${prefix}.zip`);
        fs.writeFileSync(file, zip);
        process.stdout.write(`${sha256(zip)}  ${path.basename(file)}\n`);
        process.stderr.write(`${entries.length} files, ${zip.length} bytes, stamped ${when.toISOString()}\n`);
    } finally {
        fs.rmSync(stage, { recursive: true, force: true });
    }
}

if (require.main === module) {
    main().catch((err) => {
        process.stderr.write(`build-windows-zip: ${err instanceof BuildError ? err.message : err.stack}\n`);
        process.exit(1);
    });
}

module.exports = { notAscii, readNodePin, readZipEntry, zipEntries, appEntries, filesUnder, LAUNCHER_FILES, BuildError };
