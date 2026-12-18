// The portable zips: scanent and the Node.js it runs on, unpacked and run with
// no container and nothing installed. One per platform: Windows x64 (#106),
// Linux x64 and arm64, and macOS on Apple silicon (#105).
//
//   npm ci && npm run build
//   node scripts/build-portable-zip.js --platform <p> --out <dir> [--node-archive <file>] [--when <ISO time>]
//
// <p> is windows-x64, linux-x64, linux-arm64 or darwin-arm64. It writes
// <dir>/scanent-<version>-<p>.zip and prints its sha256. It runs on Linux for
// every platform: the dependencies are plain JavaScript (zod, js-yaml, pdfkit
// and the packages it brings, typescript), so the tree `npm ci` builds here is
// the tree each platform runs. Only Node differs.
//
// WHAT GOES IN, under scanent-<version>-<p>/:
//   Windows: scanent.cmd, scanent.ps1, README.txt   deploy/windows/, with CRLF line ends
//            node/node.exe, node/LICENSE            from Node's official win-x64 zip
//            guide/*.md                             docs/guide/, the client guide, with CRLF
//                                                   line ends: the zip is the one thing sent to a
//                                                   Windows server, so its instructions travel in it
//   Linux, macOS: scanent (mode 0755), README.txt   deploy/unix/, with LF line ends
//            node/bin/node (0755), node/LICENSE     from Node's official tarball
//   every platform:
//            app/LICENSE, app/NOTICE
//            app/packages/scanner/                  package.json, dist (JavaScript only), node_modules
//            app/node_modules/                      the production tree from the lockfile
// Node's archive must have the sha256 deploy/portable/node.json gives for the
// platform. The node binary is copied byte for byte, so it keeps whatever
// signature Node's release put on it.
//
// app/ is the tree the container image's /app holds, with two differences a
// zip forces. A zip holds no symbolic link, so each workspace package npm
// links into node_modules (the contract and the report) is written there as a
// real copy of its package.json, dist and node_modules, and the packages/
// copies the image also keeps are left out: nothing resolves them once the
// links are real. And the scanner's own link (@scanent/scanner) is left out:
// nothing requires it.
//
// The Node download is never trusted by signature here: the build compares it
// with the sha256 scripts/update-node.sh wrote after checking Node's GPG
// signature. Pass --node-archive to use a file already downloaded; it is held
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
/**
 * Each platform: Node's archive and the path of its binary and licence in it,
 * where they go in the zip, and the launcher files from deploy/<launchers>/.
 * Windows reads text with CRLF; Linux and macOS with LF, and need the
 * launcher and Node marked executable.
 */
const PLATFORMS = {
    'windows-x64': { archive: 'zip', node: 'win-x64', binary: 'node.exe', into: 'node/node.exe', launchers: 'windows', files: ['scanent.cmd', 'scanent.ps1', 'README.txt'], crlf: true, executable: [], guide: true },
    'linux-x64': { archive: 'tar.gz', node: 'linux-x64', binary: 'bin/node', into: 'node/bin/node', launchers: 'unix', files: ['scanent', 'README.txt'], crlf: false, executable: ['scanent'] },
    'linux-arm64': { archive: 'tar.gz', node: 'linux-arm64', binary: 'bin/node', into: 'node/bin/node', launchers: 'unix', files: ['scanent', 'README.txt'], crlf: false, executable: ['scanent'] },
    'darwin-arm64': { archive: 'tar.gz', node: 'darwin-arm64', binary: 'bin/node', into: 'node/bin/node', launchers: 'unix', files: ['scanent', 'README.txt'], crlf: false, executable: ['scanent'] },
};
/** The platforms' names as the zips, CI and the release spell them. */
const PLATFORM_NAMES = Object.keys(PLATFORMS);
/** The client guide's pages, read from docs/guide/ so a new page travels without an edit here. */
function guidePages(dir = path.join(ROOT, 'docs', 'guide')) {
    const pages = fs.readdirSync(dir).filter((f) => f.endsWith('.md')).sort();
    if (!pages.includes('README.md') || !pages.includes('run-it.md')) throw new BuildError('docs/guide/ has no README.md or run-it.md');
    return pages;
}
/** The readme's platform words. */
const PLATFORM_LABEL = { 'windows-x64': 'Windows (x64)', 'linux-x64': 'Linux (x64)', 'linux-arm64': 'Linux (arm64)', 'darwin-arm64': 'macOS (Apple silicon)' };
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

/** Node's archive file name for one platform at one version. */
const nodeArchiveName = (version, platform) => `node-v${version}-${PLATFORMS[platform].node}.${PLATFORMS[platform].archive}`;

/** The pin, read and checked for shape: one version, every platform's archive and sha256. */
function readNodePin(file = path.join(ROOT, 'deploy', 'portable', 'node.json')) {
    const pin = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!/^\d+\.\d+\.\d+$/.test(pin.version)) throw new BuildError('node.json: version is not x.y.z');
    if (!/^[0-9A-F]{40}$/.test(pin.signedBy ?? '')) throw new BuildError('node.json: signedBy is not a key fingerprint');
    const names = Object.keys(pin.files ?? {}).sort();
    if (names.join() !== [...PLATFORM_NAMES].sort().join()) throw new BuildError(`node.json: files must name exactly ${PLATFORM_NAMES.join(', ')}`);
    for (const p of PLATFORM_NAMES) {
        const f = pin.files[p];
        if (f.file !== nodeArchiveName(pin.version, p)) throw new BuildError(`node.json: ${p} does not name the version's ${nodeArchiveName(pin.version, p)}`);
        if (!/^[0-9a-f]{64}$/.test(f.sha256)) throw new BuildError(`node.json: ${p}'s sha256 is not 64 hex digits`);
    }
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

/**
 * Regular files out of a gzipped ustar archive, by name: Node's own Linux and
 * macOS tarballs. POSIX pax headers ('x', for a long path) and GNU long names
 * ('L') are read; links and anything else are passed over. Nothing in it is
 * trusted before its sha256 matched.
 */
function readTarGzEntries(tgz, names) {
    const tar = zlib.gunzipSync(tgz);
    const wanted = new Set(names);
    const found = new Map();
    const cstr = (buf) => {
        const zero = buf.indexOf(0);
        return buf.toString('utf8', 0, zero < 0 ? buf.length : zero);
    };
    let at = 0;
    let longName = null;
    while (at + 512 <= tar.length) {
        const header = tar.subarray(at, at + 512);
        if (header.every((b) => b === 0)) break;
        const size = parseInt(cstr(header.subarray(124, 136)).trim() || '0', 8);
        if (!Number.isInteger(size) || size < 0) throw new BuildError('a damaged tar header');
        const type = String.fromCharCode(header[156] || 0x30);
        const prefix = cstr(header.subarray(345, 500));
        const plain = cstr(header.subarray(0, 100));
        const name = longName ?? (prefix === '' ? plain : `${prefix}/${plain}`);
        const start = at + 512;
        if (start + size > tar.length) throw new BuildError(`${name}: the archive ends inside it`);
        const data = tar.subarray(start, start + size);
        at = start + Math.ceil(size / 512) * 512;
        if (type === 'x') {
            const m = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(data.toString('utf8'));
            longName = m === null ? null : m[1];
            continue;
        }
        if (type === 'L') {
            longName = cstr(data);
            continue;
        }
        longName = null;
        if ((type === '0' || type === '\0') && wanted.has(name)) found.set(name, Buffer.from(data));
    }
    for (const n of names) if (!found.has(n)) throw new BuildError(`${n} is not in the tarball`);
    return found;
}

/** The node binary and licence out of a platform's verified archive. */
function nodeFiles(platform, archiveBuf, version) {
    const spec = PLATFORMS[platform];
    const dir = `node-v${version}-${spec.node}`;
    if (spec.archive === 'zip') return { binary: readZipEntry(archiveBuf, `${dir}/${spec.binary}`), license: readZipEntry(archiveBuf, `${dir}/LICENSE`) };
    const got = readTarGzEntries(archiveBuf, [`${dir}/${spec.binary}`, `${dir}/LICENSE`]);
    return { binary: got.get(`${dir}/${spec.binary}`), license: got.get(`${dir}/LICENSE`) };
}

/** Node's archive for the platform, from --node-archive or nodejs.org, held to the pin. */
async function nodeArchive(pin, platform, given) {
    const { file, sha256: want } = pin.files[platform];
    let buf;
    if (given !== null) {
        buf = fs.readFileSync(given);
    } else {
        const res = await globalThis.fetch(`https://nodejs.org/dist/v${pin.version}/${file}`);
        if (!res.ok) throw new BuildError(`downloading ${file}: HTTP ${res.status}`);
        buf = Buffer.from(await res.arrayBuffer());
    }
    const got = sha256(buf);
    if (got !== want) throw new BuildError(`${file}: sha256 ${got} is not the pinned ${want}`);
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
    for (const f of filesUnder(path.join(stage, 'packages', 'scanner', 'proto'))) {
        if (f.link !== undefined) throw new BuildError(`packages/scanner/proto/${f.link} is a link`);
        add(`packages/scanner/proto/${f.file}`, path.join(stage, 'packages', 'scanner', 'proto', f.file));
    }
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
    // The OpenShell gateway's protocol, read at run time beside dist.
    fs.cpSync(path.join(ROOT, 'packages', 'scanner', 'proto'), path.join(stage, 'packages', 'scanner', 'proto'), { recursive: true });
}

/** The zip's tree written out as plain files, then the Dockerfile's require checks and `help` run against it: links gone, does it still resolve? */
function checkUnpacked(entries, prefix) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-portable-check-'));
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
        // The OpenShell protocol loads from where the unpacked tree keeps it.
        const proto = spawnSync(process.execPath, ['-e', "require('./dist/openshell-grpc.js').openShellRoot()"], { cwd: path.join(dir, 'app', 'packages', 'scanner'), encoding: 'utf8' });
        if (proto.status !== 0) throw new BuildError(`the OpenShell protocol did not load from the unpacked tree:\n${proto.stderr}`);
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

const lf = (buf) => Buffer.from(buf.toString('utf8').replace(/\r\n/g, '\n'), 'utf8');

/**
 * The archive's entries for one platform, sorted. `stage` holds a production
 * install (see `stageProduction`); `nodeArchiveBuf` is Node's verified archive
 * for the platform.
 */
function zipEntries({ platform, version, stage, nodeArchiveBuf, pin }) {
    const spec = PLATFORMS[platform];
    if (spec === undefined) throw new BuildError(`no platform ${platform}; one of ${PLATFORM_NAMES.join(', ')}`);
    const prefix = `scanent-${version}-${platform}`;
    const entries = [];
    for (const f of spec.files) {
        let text = fs.readFileSync(path.join(ROOT, 'deploy', spec.launchers, f), 'utf8');
        if (f === 'README.txt') text = text.replace(/@VERSION@/g, version).replace(/@NODE_VERSION@/g, pin.version).replace(/@PLATFORM@/g, platform).replace(/@PLATFORM_LABEL@/g, PLATFORM_LABEL[platform]);
        if (notAscii(text)) throw new BuildError(`deploy/${spec.launchers}/${f} holds a character outside ASCII`);
        const content = spec.crlf ? crlf(Buffer.from(text, 'utf8')) : lf(Buffer.from(text, 'utf8'));
        entries.push({ name: `${prefix}/${f}`, content, ...(spec.executable.includes(f) ? { executable: true } : {}) });
    }
    if (spec.guide === true) {
        for (const f of guidePages()) entries.push({ name: `${prefix}/guide/${f}`, content: crlf(fs.readFileSync(path.join(ROOT, 'docs', 'guide', f))) });
    }
    const node = nodeFiles(platform, nodeArchiveBuf, pin.version);
    entries.push({ name: `${prefix}/${spec.into}`, content: node.binary, ...(spec.crlf ? {} : { executable: true }) });
    entries.push({ name: `${prefix}/node/LICENSE`, content: node.license });
    for (const e of appEntries(stage)) entries.push({ name: `${prefix}/${e.name}`, content: fs.readFileSync(e.source) });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    return { prefix, entries };
}

const USAGE = `usage: node scripts/build-portable-zip.js --platform <${PLATFORM_NAMES.join('|')}> --out <dir> [--node-archive <file>] [--when <ISO time>]`;

function parseArgs(argv) {
    const opts = { platform: null, out: null, nodeArchive: null, when: null };
    const flags = { '--platform': 'platform', '--out': 'out', '--node-archive': 'nodeArchive', '--when': 'when' };
    for (let i = 0; i < argv.length; i++) {
        const key = flags[argv[i]];
        if (key === undefined || argv[i + 1] === undefined) throw new BuildError(`${USAGE}  (unknown or incomplete: ${argv[i]})`);
        opts[key] = argv[++i];
    }
    if (opts.out === null || opts.platform === null) throw new BuildError(`--platform and --out are required\n${USAGE}`);
    if (!PLATFORM_NAMES.includes(opts.platform)) throw new BuildError(`no platform ${opts.platform}\n${USAGE}`);
    return opts;
}

async function main() {
    const opts = parseArgs(process.argv.slice(2));
    const { SCANNER_VERSION } = require(path.join(ROOT, 'packages', 'scanner', 'dist', 'scanner-surface.js'));
    const { zipArchive } = require(path.join(ROOT, 'packages', 'scanner', 'dist', 'zip.js'));
    const pin = readNodePin();
    const when = opts.when === null ? commitTime() : new Date(opts.when);
    if (Number.isNaN(when.getTime())) throw new BuildError('--when is not a time');
    const nodeArchiveBuf = await nodeArchive(pin, opts.platform, opts.nodeArchive);
    const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'scanent-portable-'));
    try {
        stageProduction(stage);
        const { prefix, entries } = zipEntries({ platform: opts.platform, version: SCANNER_VERSION, stage, nodeArchiveBuf, pin });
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
        process.stderr.write(`build-portable-zip: ${err instanceof BuildError ? err.message : err.stack}\n`);
        process.exit(1);
    });
}

module.exports = { guidePages, notAscii, readNodePin, readZipEntry, readTarGzEntries, zipEntries, appEntries, filesUnder, nodeArchiveName, PLATFORMS, PLATFORM_NAMES, BuildError };
