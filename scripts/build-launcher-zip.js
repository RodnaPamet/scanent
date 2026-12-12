// The launcher zip: two scripts that run scanent's container image, pinned by
// digest, with the hardened line the documentation gives (#104).
//
//   npm run build
//   node scripts/build-launcher-zip.js --digest sha256:<64 hex> --out <dir> [--when <ISO time>]
//
// <digest> is the image index's: the manifest list a release pushes, whose
// signature the release makes. It writes <dir>/scanent-launcher-<version>.zip
// and prints its sha256.
//
// WHAT GOES IN, under scanent-launcher-<version>/:
//   scanent.sh   (mode 0755, LF)    deploy/launcher/scanent.sh, the image and version stamped
//   scanent.ps1  (CRLF)             deploy/launcher/scanent.ps1, the same
//   README.md, VERIFY.md (LF)       deploy/launcher/, the version and digest stamped
//
// The image is stamped by digest and never by tag: a tag can be moved, a
// digest names one image. The same digest, source and --when give the same
// bytes (the scanner's own deterministic zip writer). --when defaults to
// SOURCE_DATE_EPOCH, else the commit time of HEAD.
'use strict';

const { Buffer } = require('node:buffer');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const REPOSITORY = 'ghcr.io/rodnapamet/scanent';
const FILES = [
    { name: 'scanent.sh', executable: true, crlf: false },
    { name: 'scanent.ps1', executable: false, crlf: true },
    { name: 'README.md', executable: false, crlf: false },
    { name: 'VERIFY.md', executable: false, crlf: false },
];

class BuildError extends Error {}

/** Whether `text` holds anything but printable ASCII, tabs and line ends. */
const notAscii = (text) =>
    [...text].some((ch) => {
        const c = ch.charCodeAt(0);
        return c > 0x7e || (c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d);
    });

/** One placeholder line, replaced exactly once: a launcher that kept '@IMAGE@' would refuse every run. */
function stampLine(text, file, from, to) {
    const count = text.split(from).length - 1;
    if (count !== 1) throw new BuildError(`${file}: expected the line ${from} once, found it ${count} times`);
    return text.replace(from, to);
}

/** The archive's entries, sorted, with the image and version stamped in. */
function launcherEntries({ version, digest, dir = path.join(ROOT, 'deploy', 'launcher') }) {
    if (!/^sha256:[0-9a-f]{64}$/.test(digest)) throw new BuildError('--digest is sha256: and 64 lowercase hex digits');
    if (!/^\d+\.\d+\.\d+$/.test(version)) throw new BuildError(`the version ${version} is not x.y.z`);
    const image = `${REPOSITORY}@${digest}`;
    const prefix = `scanent-launcher-${version}`;
    const entries = [];
    for (const f of FILES) {
        let text = fs.readFileSync(path.join(dir, f.name), 'utf8').replace(/\r\n/g, '\n');
        if (f.name === 'scanent.sh') {
            text = stampLine(text, f.name, "IMAGE='@IMAGE@'", `IMAGE='${image}'`);
            text = stampLine(text, f.name, "VERSION='@VERSION@'", `VERSION='${version}'`);
        } else if (f.name === 'scanent.ps1') {
            text = stampLine(text, f.name, "$Image = '@IMAGE@'", `$Image = '${image}'`);
            text = stampLine(text, f.name, "$Version = '@VERSION@'", `$Version = '${version}'`);
        } else {
            text = text.replace(/@VERSION@/g, version).replace(/@DIGEST@/g, digest).replace(/@IMAGE@/g, image);
        }
        if (/@(IMAGE|VERSION|DIGEST)@/.test(text)) throw new BuildError(`${f.name}: a placeholder is left`);
        if (notAscii(text)) throw new BuildError(`deploy/launcher/${f.name} holds a character outside ASCII`);
        const content = Buffer.from(f.crlf ? text.replace(/\n/g, '\r\n') : text, 'utf8');
        entries.push({ name: `${prefix}/${f.name}`, content, ...(f.executable ? { executable: true } : {}) });
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    return { prefix, entries };
}

function commitTime() {
    if (process.env.SOURCE_DATE_EPOCH !== undefined && /^\d+$/.test(process.env.SOURCE_DATE_EPOCH)) return new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000);
    const r = spawnSync('git', ['log', '-1', '--format=%ct'], { cwd: ROOT, encoding: 'utf8' });
    if (r.status !== 0 || !/^\d+\s*$/.test(r.stdout)) throw new BuildError('no --when, no SOURCE_DATE_EPOCH, and git gave no commit time');
    return new Date(Number(r.stdout.trim()) * 1000);
}

const USAGE = 'usage: node scripts/build-launcher-zip.js --digest sha256:<64 hex> --out <dir> [--when <ISO time>]';

function parseArgs(argv) {
    const opts = { digest: null, out: null, when: null };
    const flags = { '--digest': 'digest', '--out': 'out', '--when': 'when' };
    for (let i = 0; i < argv.length; i++) {
        const key = flags[argv[i]];
        if (key === undefined || argv[i + 1] === undefined) throw new BuildError(`${USAGE}  (unknown or incomplete: ${argv[i]})`);
        opts[key] = argv[++i];
    }
    if (opts.digest === null || opts.out === null) throw new BuildError(`--digest and --out are required\n${USAGE}`);
    return opts;
}

function main() {
    const opts = parseArgs(process.argv.slice(2));
    const { SCANNER_VERSION } = require(path.join(ROOT, 'packages', 'scanner', 'dist', 'scanner-surface.js'));
    const { zipArchive } = require(path.join(ROOT, 'packages', 'scanner', 'dist', 'zip.js'));
    const when = opts.when === null ? commitTime() : new Date(opts.when);
    if (Number.isNaN(when.getTime())) throw new BuildError('--when is not a time');
    const { prefix, entries } = launcherEntries({ version: SCANNER_VERSION, digest: opts.digest });
    const zip = zipArchive(entries, when);
    fs.mkdirSync(opts.out, { recursive: true });
    const file = path.join(opts.out, `${prefix}.zip`);
    fs.writeFileSync(file, zip);
    process.stdout.write(`${crypto.createHash('sha256').update(zip).digest('hex')}  ${path.basename(file)}\n`);
}

if (require.main === module) {
    try {
        main();
    } catch (err) {
        process.stderr.write(`build-launcher-zip: ${err instanceof BuildError ? err.message : err.stack}\n`);
        process.exit(1);
    }
}

module.exports = { launcherEntries, notAscii, BuildError, REPOSITORY };
