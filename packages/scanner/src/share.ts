/**
 * `scanent share` — one run as one .zip, for the person the report is for.
 *
 * The pack is built from a run the file output wrote, and from nothing else:
 *
 *   1. The run is the one `latest.json` names, or the one `--run` names. Every
 *      file its `manifest.json` lists is read back and checked against the
 *      manifest's size and SHA-256. A file that differs, is missing or is not
 *      a regular file refuses the pack: what is handed over is what the run
 *      wrote.
 *   2. Each signed report in the run is verified offline with the contract's
 *      verifier (`verify-command.ts`). One that does not verify refuses the
 *      pack.
 *   3. The pack holds the run's files under a folder named for the run, and
 *      three files of its own: `SIGNER.txt` (the signing key and its
 *      fingerprint, to be confirmed with the client by another channel),
 *      `VERIFY.md` (how to check the pack offline) and `SHA256SUMS`.
 *
 * WITHOUT LOCAL NAMES (`--without-local-names`): the run's files can carry
 * names the signed reports never do, namely the name the estate gives each
 * principal (`observedName`) and what the operator's inventory declares (its
 * name, owner and purpose). With the flag, those are withheld: the results
 * are re-rendered by the run's own renderers (`renderRunFiles`, which checks
 * every file for a secret's shape again) with `observedName` and `declared`
 * set to null; `inventory-starter.csv` is left out, since names are what it
 * is for; the comparison with the previous run is left out of the page, since
 * it can name the previous run's principals; and `manifest.json` is left out,
 * since it describes the files as the run wrote them. The signed reports go
 * in unchanged. `VERIFY.md` says which files were re-rendered.
 *
 * Nothing is written here: the caller writes the bytes (`file-output.ts`).
 */
import { createHash } from 'crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'fs';
import { join } from 'path';

import { AGENT_RULES_RUN_FILE_NAMES, INTEGRATION_RUN_FILE_NAMES, RUN_FILE_NAMES } from '@scanent/report/render/files';
import { IntegrationsOnlyResultsSchema, LocalResultsSchema } from '@scanent/report/results/schema';
import { INTEGRATIONS_ONLY_RESULTS_SCHEMA, RESULTS_SCHEMA, type LocalResults } from '@scanent/report/results/types';

import { contentBytes, renderRunFiles, SCAN_ID_PATTERN, type RunFile } from './file-output';
import { SCANNER_VERSION } from './scanner-surface';
import { verifySignedReport, type SignedReportKind } from './verify-command';
import { zipArchive } from './zip';

/** The largest run file read back; the largest PDF and results fit many times over. */
const MAX_RUN_FILE_BYTES = 256 * 1024 * 1024;
const MAX_POINTER_BYTES = 64 * 1024;
/** The names a manifest may list: a run's own file names, nothing with a path. */
const RUN_FILE_NAME = /^[a-z][a-z0-9.-]{0,63}$/;
/** The signed reports a run can hold, and what each is. */
const SIGNED_REPORTS: readonly { readonly name: string; readonly kind: SignedReportKind }[] = [
    { name: RUN_FILE_NAMES.report, kind: 'agents' },
    { name: INTEGRATION_RUN_FILE_NAMES.report, kind: 'integrations' },
    { name: AGENT_RULES_RUN_FILE_NAMES.report, kind: 'agent-rules' },
];

export const WITHOUT_LOCAL_NAMES_SUFFIX = '-without-local-names';

/** A run that cannot be packed as it is. The message names a file or a rule, never a value from a file. */
export class ShareRefused extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ShareRefused';
    }
}

export interface ShareOptions {
    /** The run to pack; null for the one `latest.json` names. */
    readonly scanId: string | null;
    readonly withoutLocalNames: boolean;
}

export interface ShareDeps {
    /** Read a regular file of at most `max` bytes, without following a link; null when absent. A TEST SEAM. */
    readonly readFile?: (path: string, max: number) => Buffer | null;
}

export interface SharePack {
    readonly scanId: string;
    /** The file name the pack is written under. */
    readonly name: string;
    readonly bytes: Buffer;
    /** The entries, as listed in the archive. */
    readonly entries: readonly string[];
    readonly signers: readonly { readonly file: string; readonly fingerprint: string }[];
    /** The files re-rendered without local names; empty when none were. */
    readonly rerendered: readonly string[];
    /** How many agents had a local name or an inventory entry withheld. */
    readonly withheld: number;
}

/**
 * A regular file of at most `max` bytes, or null when absent. Opened once,
 * without following a link, and judged and read through that descriptor.
 */
function readRegularFile(path: string, max: number): Buffer | null {
    let fd: number;
    try {
        fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'ENOENT') return null;
        if (code === 'ELOOP') throw new ShareRefused(`${path} is a link, not a file the run wrote`);
        throw err;
    }
    try {
        const stat = fstatSync(fd);
        if (!stat.isFile()) throw new ShareRefused(`${path} is not a regular file`);
        if (stat.size > max) throw new ShareRefused(`${path} is larger than a run file can be`);
        const buffer = Buffer.alloc(stat.size + 1);
        let length = 0;
        while (length < buffer.byteLength) {
            const read = readSync(fd, buffer, length, buffer.byteLength - length, null);
            if (read === 0) break;
            length += read;
        }
        if (length > stat.size) throw new ShareRefused(`${path} grew while it was read`);
        return buffer.subarray(0, length);
    } finally {
        closeSync(fd);
    }
}

function sha256(bytes: Uint8Array): string {
    return createHash('sha256').update(bytes).digest('hex');
}

function parseJson(bytes: Buffer, what: string): unknown {
    try {
        return JSON.parse(bytes.toString('utf8')) as unknown;
    } catch {
        throw new ShareRefused(`${what} is not JSON`);
    }
}

/** The run `latest.json` names. */
function latestScanId(dir: string, read: NonNullable<ShareDeps['readFile']>): string {
    const pointer = read(join(dir, 'latest.json'), MAX_POINTER_BYTES);
    if (pointer === null) throw new ShareRefused('the output directory has no latest.json: no run has been written there, or --out names another directory');
    const scanId = (parseJson(pointer, 'latest.json') as { scanId?: unknown } | null)?.scanId;
    if (typeof scanId !== 'string' || !SCAN_ID_PATTERN.test(scanId)) throw new ShareRefused('latest.json names no run');
    return scanId;
}

interface ManifestEntry {
    readonly name: string;
    readonly bytes: number;
    readonly sha256: string;
}

function parseManifest(bytes: Buffer, scanId: string): ManifestEntry[] {
    const manifest = parseJson(bytes, RUN_FILE_NAMES.manifest) as { manifest?: unknown; scanId?: unknown; files?: unknown } | null;
    if (manifest === null || typeof manifest !== 'object' || manifest.manifest !== 'scanent-run/1') throw new ShareRefused(`${RUN_FILE_NAMES.manifest} is not a scanent-run/1 manifest`);
    if (manifest.scanId !== scanId) throw new ShareRefused(`${RUN_FILE_NAMES.manifest} names another run than its directory`);
    if (!Array.isArray(manifest.files) || manifest.files.length === 0) throw new ShareRefused(`${RUN_FILE_NAMES.manifest} lists no files`);
    const seen = new Set<string>();
    return manifest.files.map((f: unknown) => {
        const e = f as Partial<ManifestEntry> | null;
        if (
            e === null ||
            typeof e !== 'object' ||
            typeof e.name !== 'string' ||
            !RUN_FILE_NAME.test(e.name) ||
            e.name === RUN_FILE_NAMES.manifest ||
            seen.has(e.name) ||
            typeof e.bytes !== 'number' ||
            typeof e.sha256 !== 'string' ||
            !/^[0-9a-f]{64}$/.test(e.sha256)
        ) {
            throw new ShareRefused(`${RUN_FILE_NAMES.manifest} lists a file it cannot describe`);
        }
        seen.add(e.name);
        return { name: e.name, bytes: e.bytes, sha256: e.sha256 };
    });
}

/** The results with every local name withheld, and how many agents had one. */
export function withoutLocalNames(results: LocalResults): { readonly results: LocalResults; readonly withheld: number } {
    let withheld = 0;
    const agents = results.agents.map((a) => {
        const had =
            (a.observedName !== undefined && a.observedName !== null) ||
            (a.observedSummary !== undefined && a.observedSummary !== null) ||
            a.declared !== null;
        if (had) withheld++;
        // A summary is withheld with the names: it quotes a workflow's name, a project and an address.
        return {
            ...a,
            declared: null,
            ...(a.observedName === undefined ? {} : { observedName: null }),
            ...(a.observedSummary === undefined ? {} : { observedSummary: null }),
        };
    });
    return { results: { ...results, agents }, withheld };
}

function signerText(scanId: string, signers: readonly { file: string; kind: SignedReportKind; fingerprint: string; key: string; sha256: string }[]): string {
    const lines = [
        `The signed reports of run ${scanId}, and the key that signed each.`,
        '',
        ...signers.flatMap((s) => [`${s.file}`, `  fingerprint  ${s.fingerprint}`, `  sha256       ${s.sha256}`, '']),
        'Before relying on this pack, confirm the fingerprint with the organisation that ran',
        'the scan, by another channel than the one that carried the pack (a call, not a reply',
        'to the same e-mail). Anyone can sign a report with a key of their own: the fingerprint',
        'is what says the key is that organisation\'s scanner\'s.',
        '',
        'The key itself, as `scanent verify --trust-key` takes it:',
        '',
        ...[...new Set(signers.map((s) => s.key))].map((k) => `  ${k}`),
        '',
    ];
    return lines.join('\n');
}

function verifyText(scanId: string, reports: readonly string[], key: string, rerendered: readonly string[]): string {
    const image = `ghcr.io/rodnapamet/scanent:${SCANNER_VERSION}`;
    const files = reports.map((r) => `/pack/${r}`).join(' ');
    return [
        `# Checking run ${scanId}`,
        '',
        'Everything here runs offline. Unpack the archive and run each step in the folder it',
        `made (\`${scanId}\`).`,
        '',
        '## 1. The files are the ones that were packed',
        '',
        '```',
        'sha256sum -c SHA256SUMS',
        '```',
        '',
        'Every line must end in `OK`. (On macOS: `shasum -a 256 -c SHA256SUMS`.)',
        '',
        '## 2. The signed reports are signed by the scanner you expect',
        '',
        'First confirm the fingerprint in `SIGNER.txt` with the organisation that ran the',
        'scan, by another channel. Then check each signed report against that key, with the',
        'published image and no network:',
        '',
        '```',
        `docker run --rm --network none -v "$PWD:/pack:ro" ${image} \\`,
        `  verify ${files} \\`,
        `  --trust-key ${key}`,
        '```',
        '',
        'Each file must read `VERIFIED`, with `the key given with --trust-key`. Podman takes',
        'the same command. The image itself can be checked first as',
        '[Verify a release](https://github.com/RodnaPamet/scanent/blob/main/docs/verify-a-release.md) says.',
        '',
        '## 3. What the signature covers',
        '',
        'The signed reports are what the scanner observed, signed as it observed it. The other',
        'files are rendered from them on the machine that ran the scan, together with what',
        'the operator declared there (an inventory), which no signature covers.',
        ...(rerendered.length === 0
            ? []
            : [
                  '',
                  '## Withheld before sharing',
                  '',
                  'This pack was made without local names: the name each system gives a principal,',
                  'and what the operator\'s inventory declares of it (name, owner, purpose), are left',
                  'out. These files were rendered again for that, and differ from the run\'s own:',
                  '',
                  ...rerendered.map((f) => `- \`${f}\``),
                  '',
                  'The comparison with the previous run is left out of the page, and',
                  '`inventory-starter.csv` and `manifest.json` are not in the pack. The signed reports',
                  'are unchanged: they never carried those names.',
              ]),
        '',
    ].join('\n');
}

/**
 * Build the pack for one run of the file output at `dir`. Throws
 * `ShareRefused` when the run cannot be packed as it is.
 */
export function buildSharePack(dir: string, options: ShareOptions, deps: ShareDeps = {}): SharePack {
    const read = deps.readFile ?? readRegularFile;
    const scanId = options.scanId ?? latestScanId(dir, read);
    if (!SCAN_ID_PATTERN.test(scanId)) throw new ShareRefused('--run takes a scan id, as runs/ names them');
    const runDir = join(dir, 'runs', scanId);
    let isDir: boolean;
    try {
        isDir = lstatSync(runDir).isDirectory();
    } catch {
        isDir = false;
    }
    if (!isDir) throw new ShareRefused(`runs/${scanId} is not a run directory of this output`);

    const manifestBytes = read(join(runDir, RUN_FILE_NAMES.manifest), MAX_POINTER_BYTES * 16);
    if (manifestBytes === null) throw new ShareRefused(`runs/${scanId} has no ${RUN_FILE_NAMES.manifest}`);
    const manifest = parseManifest(manifestBytes, scanId);

    // 1. Every file is what the manifest says the run wrote.
    const files = new Map<string, Buffer>();
    for (const entry of manifest) {
        const bytes = read(join(runDir, entry.name), MAX_RUN_FILE_BYTES);
        if (bytes === null) throw new ShareRefused(`runs/${scanId}/${entry.name} is missing`);
        if (bytes.byteLength !== entry.bytes || sha256(bytes) !== entry.sha256) {
            throw new ShareRefused(`runs/${scanId}/${entry.name} is not what the run wrote (its size or SHA-256 differs from ${RUN_FILE_NAMES.manifest})`);
        }
        files.set(entry.name, bytes);
    }

    // 2. Every signed report verifies.
    const signers: { file: string; kind: SignedReportKind; fingerprint: string; key: string; sha256: string }[] = [];
    for (const report of SIGNED_REPORTS) {
        const bytes = files.get(report.name);
        if (bytes === undefined) continue;
        const outcome = verifySignedReport(bytes.toString('utf8'), null);
        if (!outcome.ok) throw new ShareRefused(`runs/${scanId}/${report.name} does not verify (${outcome.reason})`);
        if (outcome.kind !== report.kind) throw new ShareRefused(`runs/${scanId}/${report.name} is not the kind of report its name says`);
        signers.push({ file: report.name, kind: report.kind, fingerprint: outcome.signerFingerprint, key: outcome.signerKey, sha256: outcome.sha256 });
    }
    if (signers.length === 0) throw new ShareRefused(`runs/${scanId} holds no signed report`);

    // 3. The run's files, as written or re-rendered without local names.
    let runFiles: RunFile[] = manifest.map((e) => ({ name: e.name, content: files.get(e.name) as Buffer }));
    let rerendered: string[] = [];
    let withheld = 0;
    if (options.withoutLocalNames) {
        const resultsBytes = files.get(RUN_FILE_NAMES.results);
        if (resultsBytes === undefined) throw new ShareRefused(`runs/${scanId} has no ${RUN_FILE_NAMES.results}`);
        const parsed = parseJson(resultsBytes, RUN_FILE_NAMES.results) as { schema?: unknown } | null;
        if (parsed?.schema === RESULTS_SCHEMA) {
            const results = LocalResultsSchema.safeParse(parsed);
            if (!results.success) throw new ShareRefused(`${RUN_FILE_NAMES.results} is not a valid ${RESULTS_SCHEMA} file`);
            const stripped = withoutLocalNames(results.data as LocalResults);
            withheld = stripped.withheld;
            const text = (name: string) => files.get(name)?.toString('utf8');
            const agentReport = text(RUN_FILE_NAMES.report);
            if (agentReport === undefined) throw new ShareRefused(`runs/${scanId} has no ${RUN_FILE_NAMES.report}`);
            const rendered = renderRunFiles(agentReport, stripped.results, undefined, {}, text(INTEGRATION_RUN_FILE_NAMES.report), text(AGENT_RULES_RUN_FILE_NAMES.report)).filter(
                (f) => f.name !== RUN_FILE_NAMES.inventoryStarter,
            );
            const signed = new Set(SIGNED_REPORTS.map((r) => r.name));
            rerendered = rendered.filter((f) => !signed.has(f.name)).map((f) => f.name);
            runFiles = rendered;
        } else if (parsed?.schema === INTEGRATIONS_ONLY_RESULTS_SCHEMA) {
            // A run of the integrations scanner alone names applications, which its signed report carries: there is nothing local to withhold.
            if (!IntegrationsOnlyResultsSchema.safeParse(parsed).success) throw new ShareRefused(`${RUN_FILE_NAMES.results} is not a valid ${INTEGRATIONS_ONLY_RESULTS_SCHEMA} file`);
            runFiles = [...runFiles, { name: RUN_FILE_NAMES.manifest, content: manifestBytes }];
        } else {
            throw new ShareRefused(`${RUN_FILE_NAMES.results} names a schema this version does not read`);
        }
    } else {
        runFiles = [...runFiles, { name: RUN_FILE_NAMES.manifest, content: manifestBytes }];
    }

    const keys = [...new Set(signers.map((s) => s.key))];
    const own: RunFile[] = [
        { name: 'SIGNER.txt', content: signerText(scanId, signers) },
        { name: 'VERIFY.md', content: verifyText(scanId, signers.map((s) => s.file), keys.length === 1 ? keys[0] : '<the key in SIGNER.txt>', rerendered) },
    ];
    const packed = [...runFiles, ...own];
    const sums = packed.map((f) => `${sha256(typeof f.content === 'string' ? Buffer.from(f.content, 'utf8') : f.content)}  ${f.name}\n`).join('');
    const all = [...packed, { name: 'SHA256SUMS', content: sums }];
    for (const f of all) if (contentBytes(f.content) > MAX_RUN_FILE_BYTES) throw new ShareRefused(`${f.name} is too large to pack`);

    // Every entry is stamped with the scan's own time, so the same run gives the same bytes.
    const asOf = (parseJson(files.get(RUN_FILE_NAMES.results) ?? Buffer.from('{}'), RUN_FILE_NAMES.results) as { scan?: { asOf?: unknown } } | null)?.scan?.asOf;
    const when = typeof asOf === 'string' && !Number.isNaN(Date.parse(asOf)) ? new Date(asOf) : new Date(0);
    const bytes = zipArchive(
        all.map((f) => ({ name: `${scanId}/${f.name}`, content: f.content })),
        when,
    );
    return {
        scanId,
        name: `${scanId}${options.withoutLocalNames ? WITHOUT_LOCAL_NAMES_SUFFIX : ''}.zip`,
        bytes,
        entries: all.map((f) => `${scanId}/${f.name}`),
        signers: signers.map((s) => ({ file: s.file, fingerprint: s.fingerprint })),
        rerendered,
        withheld,
    };
}
