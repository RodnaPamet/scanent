#!/usr/bin/env node
/**
 * `scanent` (alias `aes`) — the command line of the Agent Estate Scanner.
 *
 *   init        [--dir <dir>] [--answers <file>]            write a configuration, an env template and a signing key (`init/`)
 *   keygen      --out <file> [--ml-dsa] | --add-ml-dsa <file>   create a signing key, or add its ML-DSA-65 key (`keygen.ts`)
 *   doctor      --config <file> [--json]                    is this estate ready to scan? reads only (`doctor/`)
 *   hosts       --config <file> [--format ...]              the hosts the configuration reaches, offline (`hosts.ts`)
 *   scan        --config <file> [--out <dir>] [--dry-run] [--strict]   one scan, delivered to the outputs in effect
 *   schedule    --config <file> [--out <dir>]               scan now, then every `schedule.everyHours`
 *   public-key  --config <file> [--ml-dsa]                  print the raw public key (or its ML-DSA-65 half) to register in the tenant
 *   diff        <old> <new> [...]                           what changed between two runs (`diff-command.ts`)
 *   verify      <report.signed.json>... [--trust-key ...]   check a signed report offline (`verify-command.ts`)
 *   share       --config <file> [--out <dir>] [...]         one run as one .zip, for the person it is for (`share.ts`)
 *   assess      --config <file> [--out <dir>] [...]         doctor, then scan, then share, stopping at the first step that is not right
 *   support-bundle --config <file> [--out <file>] [...]     how this deployment is set up and how its last run went, for support (`support-bundle.ts`)
 *   help                                                    the commands
 *
 * Exit codes are `exit-codes.ts`'s table: 0 done, 1 failed, 2 usage, 3
 * incomplete, 4 configuration, 5 credential, 6 network.
 *
 * Where a run's results go is the configuration's `outputs`, adjusted by the
 * two flags (`outputs.ts`): `--out <dir>` writes the run's files under a
 * directory, and `--dry-run` posts nothing and prints the signed report.
 *
 * Run it after `npm run build`: as `npx scanent` or `npx aes` (both are the
 * launcher `bin/scanent.js`, which starts this file's `run`), or directly as
 * `node dist/cli.js`.
 * Credentials come from the environment variables the configuration names, or
 * from the file `<NAME>_FILE` names (`secrets.ts`).
 * The CLI passes no `fetchImpl`: that seam belongs to the tests.
 */
import { createPublicKey } from 'crypto';
import { existsSync, readFileSync, writeFileSync } from 'fs';
import { isAbsolute, join, resolve as resolvePath } from 'path';
import { createInterface } from 'readline';

import { rawPublicKeyHexOf } from '@rodnapamet/scanent-contract/harness-contract';
import { terminalLine } from '@scanent/report/render/escape';
import { InventoryRefused } from '@scanent/report/results/inventory';

import { ConfigError, parseScannerConfig, type ScannerConfig } from './config';
import { runDiff } from './diff-command';
import { runVerify } from './verify-command';
import { buildSharePack, ShareRefused } from './share';
import { renderDoctorJson, renderDoctorText } from './doctor/render';
import { runDoctor } from './doctor/run';
import { EXIT } from './exit-codes';
import { OutputRefusedLocally, ShareExists, writeShareArchive } from './file-output';
import { HOSTS_FORMATS, hostsFor, renderHosts, type HostsFormat } from './hosts';
import { renderAccessText } from './init/access-guide';
import { InitError, parseInitAnswers, type InitAnswers } from './init/answers';
import { applyReturned, parseReturnedValues, pendingValuesOf, planDraft } from './init/draft';
import { defaultOutputDirFor, planInit } from './init/plan';
import { collectAnswers, InitAborted, type PromptIo } from './init/prompts';
import { ACCESS_PACK_DIR, FIREWALL_FILE } from './init/access-pack';
import { ANSWERS_FILE, checkInitTarget, CONFIG_FILE, InitRefused, writeDraft, writeInit } from './init/write';
import { addMlDsaKey, generateSigningKey, KeygenError } from './keygen';
import { jsonLineLog } from './log';
import { MOUNTS_FORMATS, mountsFor, MountsRefused, renderMounts, type MountsFormat } from './mounts';
import { OutputsError, resolveOutputs, scanAndDeliver } from './outputs';
import { isAbsoluteCleanPath, isCleanPath, pathPlatform } from './paths';
import { publicKeyFingerprint, rawPublicKeyHex } from './report';
import { loadSigningKey, type RunScan } from './scan';
import { runOnSchedule } from './schedule';
import { resolveSecretEnv, SecretFileError } from './secrets';
import type { ScannerSourceKind } from './scanners';
import { buildSupportBundle, renderSupportBundle } from './support-bundle';
import { exitAfterFlush } from './exit';

/** The value of `--name <value>` or `--name=<value>`; null when the flag is absent or has no value. */
/**
 * The line that ties a key to the reports it signs. A report's summary prints
 * "Signer key fingerprint", which is a checksum of the key and so does not look
 * like the key: without this line a reader comparing the two sees two strings
 * that share nothing.
 */
function fingerprintLine(publicKeyHex: string): string {
    return `Signer key fingerprint, as a report's summary shows it: ${publicKeyFingerprint(publicKeyHex)}`;
}

function arg(argv: readonly string[], name: string): string | null {
    const joined = argv.find((a) => a.startsWith(`${name}=`));
    if (joined !== undefined) return joined.slice(name.length + 1) || null;
    const i = argv.indexOf(name);
    return i >= 0 && i + 1 < argv.length ? argv[i + 1] : null;
}

/** Every value of a flag that may repeat, in either form. */
function args(argv: readonly string[], name: string): string[] {
    const out: string[] = [];
    for (let i = 0; i < argv.length; i++) {
        if (argv[i].startsWith(`${name}=`)) out.push(argv[i].slice(name.length + 1));
        else if (argv[i] === name && i + 1 < argv.length) out.push(argv[++i]);
    }
    return out;
}

/** Whether a value flag is present at all, with or without its value. */
const named = (argv: readonly string[], name: string): boolean => argv.some((a) => a === name || a.startsWith(`${name}=`));

/** The flags each command takes. A value flag takes its value in either form. */
const FLAGS: Readonly<Record<string, { readonly value: readonly string[]; readonly bare: readonly string[] }>> = {
    scan: { value: ['--config', '--out'], bare: ['--dry-run', '--strict'] },
    schedule: { value: ['--config', '--out'], bare: ['--dry-run'] },
    'public-key': { value: ['--config', '--out'], bare: ['--dry-run', '--ml-dsa'] },
    doctor: { value: ['--config', '--out', '--source'], bare: ['--json'] },
    hosts: { value: ['--config', '--format'], bare: [] },
    mounts: { value: ['--config', '--format', '--out'], bare: [] },
    init: { value: ['--dir', '--answers', '--returned'], bare: ['--force', '--no-keygen', '--print-access', '--draft'] },
    keygen: { value: ['--out', '--add-ml-dsa'], bare: ['--ml-dsa'] },
    'support-bundle': { value: ['--config', '--out', '--runs'], bare: ['--include-identifiers', '--doctor'] },
    share: { value: ['--config', '--out', '--run'], bare: ['--without-local-names'] },
    assess: { value: ['--config', '--out'], bare: ['--continue-on-warn', '--without-local-names'] },
};

/**
 * The first argument after the command that is not one of its flags, or null.
 * A flag that is not known is refused, never ignored: `--out=<dir>` mistyped
 * would otherwise run a scan that posts and writes nothing where it was told.
 */
function unknownArgument(command: string, rest: readonly string[]): string | null {
    const { value, bare } = FLAGS[command];
    for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (bare.includes(a)) continue;
        if (value.includes(a)) i += 1;
        else if (!value.some((flag) => a.startsWith(`${flag}=`))) return a;
    }
    return null;
}

/**
 * The usage error. Its FIRST line is as it has always read, byte for byte:
 * scripts match on it. It predates `--out`, `diff`, `help` and the Phase 3
 * commands, so a second line points to `help` and names every command.
 */
const USAGE_LINE = 'usage: scanent <scan|schedule|public-key> --config <file> [--dry-run]\n';
export const USAGE_HINT = "run 'scanent help' for every command: init, keygen, doctor, hosts, mounts, scan, schedule, public-key, diff, verify, share, assess, support-bundle\n";
const USAGE = `${USAGE_LINE}${USAGE_HINT}`;
const DOCTOR_USAGE = `usage: scanent doctor --config <file> [--json] [--out <absolute dir>] [--source <kind>]...\n`;
const HOSTS_USAGE = 'usage: scanent hosts --config <file> [--format lines|json|egress-allow]\n';
const MOUNTS_USAGE = 'usage: scanent mounts --config <file> [--format json|lines] [--out <absolute dir>]\n';
const SHARE_USAGE = 'usage: scanent share --config <file> [--out <absolute dir>] [--run <scanId>] [--without-local-names]\n';
const ASSESS_USAGE = 'usage: scanent assess --config <file> [--out <absolute dir>] [--continue-on-warn] [--without-local-names]\n';
const SUPPORT_USAGE = 'usage: scanent support-bundle --config <file> [--out <file>] [--runs <absolute dir>] [--doctor] [--include-identifiers]\n';

export const HELP = `scanent, the Agent Estate Scanner (alias: aes)

  scanent init       [--dir <dir>] [--answers <file>] [--force] [--no-keygen] [--print-access]
  scanent init       --draft [--dir <dir>] [--answers <file>] [--force]
  scanent init       --answers <file> --returned <file>... [--dir <dir>] [--force] [--no-keygen]
  scanent keygen     --out <file> [--ml-dsa]
  scanent keygen     --add-ml-dsa <file>
  scanent doctor     --config <file> [--json] [--out <dir>] [--source <kind>]...
  scanent hosts      --config <file> [--format lines|json|egress-allow]
  scanent mounts     --config <file> [--format json|lines] [--out <dir>]
  scanent scan       --config <file> [--out <dir>] [--dry-run] [--strict]
  scanent schedule   --config <file> [--out <dir>]
  scanent public-key --config <file> [--ml-dsa]
  scanent diff <old> <new> [--format text|json] [--trust-key <hex>[:<ml-dsa-65 hex>]] [--allow-different-scanner]
  scanent verify <report.signed.json>... [--trust-key <hex>[:<ml-dsa-65 hex>]] [--json]
  scanent share      --config <file> [--out <dir>] [--run <scanId>] [--without-local-names]
  scanent assess     --config <file> [--out <dir>] [--continue-on-warn] [--without-local-names]
  scanent support-bundle --config <file> [--out <file>] [--runs <dir>] [--doctor] [--include-identifiers]
  scanent help        (also --help or -h, alone or after any command but diff and verify)

  init         Write a configuration, an env template of credential NAMES and a
               signing key under <dir> (default ./scanent), and print the
               read-only access each chosen source needs. Asks at the terminal,
               or reads --answers <file>. It never asks for a secret value.
               --force         replace an existing config.json and scanent.env
                               (a signing key is never replaced)
               --no-keygen     do not create a signing key
               --print-access  print the access tables and write nothing
               --draft         scoping, before any access exists: an Entra
                               application's client id may be left out. Writes
                               answers.json and the access pack under
                               <dir>/access/ (a request per administrator,
                               grant and removal scripts, the firewall hosts),
                               and no configuration
               --returned <file>  an *-returned-values.json a grant script
                               wrote: fills the client ids a draft left out
                               (repeat it for each)
  keygen       Create an Ed25519 signing key in a new file (mode 0600) and
               print its public key. An existing file is never replaced.
               --ml-dsa            also an ML-DSA-65 key in the same file:
                                   reports then carry both signatures
               --add-ml-dsa <file> add an ML-DSA-65 key to an existing key
                                   file; the Ed25519 key is kept
  doctor       Check that the estate is ready to scan: the configuration, the
               signing key, each credential, each host, and that each source
               can be read. Reads only; writes and posts nothing.
               --json          one scanent-doctor/1 document on stdout
               --out <dir>     check this output directory
               --source <kind> check only this source (may repeat)
               Exit 0 ready, 3 warnings or blocked checks, 4 configuration,
               5 a credential, 6 the network.
  hosts        Print the hosts the configuration reaches, each with its port.
               Offline. --format egress-allow prints the EGRESS_ALLOW value.
  mounts       Print the paths the configuration needs on the computer that
               runs the container: its own folder, each code root, the
               inventory and each secret file named by a NAME_FILE variable
               (read-only), and the output folder (writable). For a launcher
               that mounts each at the same path. Offline; reads no secret.
               --format lines  one "ro<TAB>path" or "rw<TAB>path" per line
               --out <dir>     also the output folder a run is given
  scan         One scan, delivered to the configuration's outputs.
               --out <dir>   also write the run's files under <dir>/runs/<scanId>/
                             (report.signed.json, results.json, agents.csv,
                             findings.csv, inventory-starter.csv, summary.html,
                             report.pdf, manifest.json, and more per source)
               --dry-run     post nothing; print the signed report to stdout
               --strict      exit 3 when the run was delivered but a source was
                             incomplete or no agent was found
  schedule     Scan now, then every schedule.everyHours.
  public-key   Print the raw public key of the signing key.
               --ml-dsa      print its ML-DSA-65 half instead
  diff         Compare two runs: results.json files or signed reports.
               Exit 0 no difference, 1 a difference, 2 an error,
               3 no difference found but not everything could be compared.
  verify       Check signed reports offline: that each is a report a scan
               writes, unchanged since it was signed, and by which key.
               --trust-key <key>  the key it must be signed by; without it,
                                  the key the report carries, which shows
                                  only that it was not changed
               --json             one scanent-verify/1 document on stdout
               Exit 0 every file verified, 1 one was refused, 2 an error.
  share        One run as one .zip under <dir>/shares/ (mode 0600), for the
               person the report is for: the run's files, checked against its
               manifest, its signed reports, checked, SIGNER.txt (the key's
               fingerprint, to confirm by another channel), VERIFY.md and
               SHA256SUMS. <dir> is the file output's, or --out's.
               --run <scanId>          this run, not the latest
               --without-local-names   leave out the name each system gives a
                                       principal and what the inventory
                                       declares; the files are rendered again
  assess       doctor, then one scan, then its share pack: the three commands
               in order, stopping at the first that is not right. Doctor's
               report is printed; a scan runs only when doctor says Ready.
               --continue-on-warn      scan also when doctor only warned (a
                                       failure or a blocked check still stops)
               --without-local-names   as for share
               Exit as doctor when it stops there; else 0, or 3 when a
               source was incomplete or nothing was found.
  support-bundle
               One scanent-support/1 document for whoever helps with this
               deployment: versions, the shape of the configuration, which
               credential variables are set (never a value), and how the last
               run went. Hosts, labels, paths and agent ids are replaced by
               tokens. Read it before you send it.
               --out <file>           write it to a new file (mode 0600);
                                      without it, to stdout
               --runs <dir>           read the last run from this output directory
               --doctor               include the checks of 'scanent doctor'
                                      (makes the requests doctor makes)
               --include-identifiers  keep the names instead of tokens

Credentials are read from the environment variables the configuration names.
For each such NAME, NAME_FILE may instead name a file holding the value.
A proxy is taken from HTTPS_PROXY and NO_PROXY (with NODE_USE_ENV_PROXY=1, which
the container image sets); a private certificate authority from NODE_EXTRA_CA_CERTS.

Exit codes: 0 done, 1 failed, 2 usage, 3 incomplete, 4 configuration,
5 credential, 6 network.
`;

/** What the command line reads besides its arguments and environment. TEST SEAMS: production uses the process's own. */
export interface CliIo {
    /** The wizard's prompts. Absent, they are asked on stdin and written to stderr. */
    readonly prompt?: PromptIo;
    /** Whether stdin is a terminal. Absent, the process's own. */
    readonly interactive?: boolean;
    /** The directory relative paths are resolved against. Absent, the process's own. */
    readonly cwd?: string;
}

/**
 * Failures of the configuration FILE itself (unreadable, not JSON), marked as
 * they pass so `exitCodeForError` can class them without changing what is
 * thrown: callers and tests still see the original error.
 */
const CONFIG_FILE_FAILURES = new WeakSet<object>();

function loadConfig(file: string): ScannerConfig {
    try {
        let text: string;
        try {
            text = readFileSync(file, 'utf8');
        } catch (err) {
            // The errno code only: the path is the caller's own argument and is not repeated.
            const code = (err as NodeJS.ErrnoException | null)?.code;
            throw new ConfigError([`(root): the file could not be read (${typeof code === 'string' && /^[A-Z0-9_]{1,32}$/.test(code) ? code : 'error'})`]);
        }
        let json: unknown;
        try {
            json = JSON.parse(text) as unknown;
        } catch {
            // Node's own message quotes the bytes around the error, which is where a
            // mistyped or pasted credential sits. None of the file is repeated.
            throw new ConfigError(['(root): the file is not JSON']);
        }
        return parseScannerConfig(json);
    } catch (err) {
        if (err !== null && typeof err === 'object') CONFIG_FILE_FAILURES.add(err);
        throw err;
    }
}

/**
 * The exit code for an error a command threw: 4 for a refused configuration,
 * secret file or inventory, and 1 for everything else — a missing signing key
 * included, as it has always been.
 */
export function exitCodeForError(err: unknown): number {
    if (err instanceof ConfigError || err instanceof SecretFileError || err instanceof InventoryRefused) return EXIT.CONFIG;
    if (err !== null && typeof err === 'object' && CONFIG_FILE_FAILURES.has(err)) return EXIT.CONFIG;
    return EXIT.FAILED;
}

const stdout = (text: string) => void process.stdout.write(text);
const stderr = (text: string) => void process.stderr.write(text);

const KEYGEN_USAGE = 'usage: scanent keygen --out <file> [--ml-dsa]\n       scanent keygen --add-ml-dsa <file>\n';

/** `scanent keygen --out <file> [--ml-dsa]`, or `scanent keygen --add-ml-dsa <file>`. */
function runKeygen(argv: readonly string[], cwd: string): number {
    const out = arg(argv, '--out');
    const add = arg(argv, '--add-ml-dsa');
    const target = out ?? add;
    if (target === null || (out !== null && add !== null) || (add !== null && argv.includes('--ml-dsa')) || unknownArgument('keygen', argv) !== null || !isCleanPath(target)) {
        stderr(KEYGEN_USAGE);
        return EXIT.USAGE;
    }
    const path = isAbsolute(target) ? target : resolvePath(cwd, target);
    try {
        const keys = add !== null ? addMlDsaKey(path) : generateSigningKey(path, { mlDsa: argv.includes('--ml-dsa') });
        stdout(`${keys.publicKeyHex}\n`);
        stderr(
            add !== null
                ? `ML-DSA-65 key added to ${path}; its Ed25519 key is unchanged. Register the ML-DSA-65 half (scanent public-key --ml-dsa) before the next scan: reports are now signed with both.\n`
                : `signing key written to ${path} (mode 0600). The line above is its public key; the private key is in the file only.\n`,
        );
        stderr(`${fingerprintLine(keys.publicKeyHex)}\n`);
        if (keys.mlDsaPublicKeyHex !== undefined) stderr(`ML-DSA-65 public key: ${keys.mlDsaPublicKeyHex}\n`);
        return EXIT.OK;
    } catch (err) {
        if (!(err instanceof KeygenError)) throw err;
        stderr(`${err.message}\n`);
        return err.reason === 'EXISTS' || err.reason === 'HAS_ML_DSA' || err.reason === 'NOT_A_KEY_FILE' ? EXIT.USAGE : EXIT.FAILED;
    }
}

/**
 * The wizard's prompts on the process's own terminal: questions on stderr
 * (stdout stays clean), answers a line at a time from stdin. Lines are
 * queued as they arrive, so answers typed or pasted ahead of a question are
 * kept, in order; input that ends before the questions do ends the wizard.
 */
export function terminalPrompt(
    input: NodeJS.ReadableStream = process.stdin,
    output: NodeJS.WritableStream = process.stderr,
): { readonly io: PromptIo; close(): void } {
    const rl = createInterface({ input, output });
    const queued: string[] = [];
    let waiting: ((line: string | null) => void) | null = null;
    let ended = false;
    rl.on('line', (line) => {
        if (waiting === null) queued.push(line);
        else {
            const resolve = waiting;
            waiting = null;
            resolve(line);
        }
    });
    rl.on('close', () => {
        ended = true;
        waiting?.(null);
    });
    const next = (): Promise<string | null> => {
        if (queued.length > 0) return Promise.resolve(queued.shift() as string);
        if (ended) return Promise.resolve(null);
        return new Promise((resolve) => {
            waiting = resolve;
        });
    };
    return {
        io: {
            async ask(question) {
                // A closed interface cannot prompt: Node 24 throws "readline was
                // closed" from prompt() where Node 22 wrote nothing. Lines that
                // arrived before the end are still answers; after them the
                // wizard ends with its own message.
                if (!ended) {
                    rl.setPrompt(question);
                    rl.prompt();
                }
                const line = await next();
                if (line === null) throw new InitAborted('the input ended before the questions did; nothing was written');
                return line;
            },
            say: (text) => void output.write(`${text}\n`),
        },
        close: () => rl.close(),
    };
}

/** Set by the Linux and macOS zips' launcher (deploy/unix/scanent): no container, so no /out to mount. */
export const PORTABLE_ENV = 'SCANENT_PORTABLE';

const INIT_USAGE =
    'usage: scanent init [--dir <dir>] [--answers <file>] [--force] [--no-keygen] [--print-access]\n' +
    '       scanent init --draft [--dir <dir>] [--answers <file>] [--force]\n' +
    '       scanent init --answers <file> --returned <file>... [--dir <dir>] [--force] [--no-keygen]\n';

/** `scanent init --draft`: the answers and the access pack, and nothing else. */
function writeDraftFiles(answers: InitAnswers, dir: string, portable: boolean, force: boolean, refused: (err: InitRefused) => number): number {
    let draft;
    try {
        draft = planDraft(answers, { outputDir: defaultOutputDirFor(dir, pathPlatform(), portable) });
    } catch (err) {
        if (!(err instanceof InitError)) throw err;
        stderr(`${err.message}\n`);
        return EXIT.CONFIG;
    }
    let written;
    try {
        written = writeDraft(`${JSON.stringify(draft.answers, null, 2)}\n`, draft.pack, dir, { force });
    } catch (err) {
        if (!(err instanceof InitRefused)) throw err;
        return refused(err);
    }
    const groups = [...new Set(draft.pending.map((p) => p.group))];
    const lines: string[] = ['', 'Written (a draft: no configuration yet):'];
    for (const f of written.files) lines.push(`  ${f}`);
    if (written.warnings.length > 0) lines.push('', ...written.warnings.map((w) => `Warning: ${w}`));
    lines.push(
        '',
        'Next:',
        `  1. Send each ${written.packDir}/*-request.md, with its scripts, to the administrator it names; ${FIREWALL_FILE} to the network team.`,
        groups.length === 0
            ? `  2. When the credentials are in place: scanent init --answers ${written.answersPath} --dir ${dir}`
            : `  2. When the grants are done: scanent init --answers ${written.answersPath} --dir ${dir}${groups.map((g) => ` --returned ${written.packDir}/${g}-returned-values.json`).join('')}`,
        '  3. Then scanent doctor, one source at a time as its credential arrives (--source <kind>).',
        '',
    );
    stderr(lines.join('\n'));
    return EXIT.OK;
}

/** `scanent init`. Makes no network request and reads no credential. */
async function runInit(argv: readonly string[], io: CliIo, env: NodeJS.ProcessEnv): Promise<number> {
    const portable = env[PORTABLE_ENV] === '1';
    const cwd = io.cwd ?? process.cwd();
    const missingValue = (['--dir', '--answers'] as const).some((flag) => named(argv, flag) && arg(argv, flag) === null);
    const dirArg = arg(argv, '--dir');
    const draft = argv.includes('--draft');
    const returnedFiles = args(argv, '--returned');
    // A draft writes no configuration, so it takes no returned values and makes no key; returned values need the draft's answers.
    const conflicting =
        (draft && (returnedFiles.length > 0 || argv.includes('--print-access') || argv.includes('--no-keygen'))) ||
        (returnedFiles.length > 0 && arg(argv, '--answers') === null) ||
        (named(argv, '--returned') && returnedFiles.some((f) => f === ''));
    if (unknownArgument('init', argv) !== null || missingValue || conflicting || (dirArg !== null && !isCleanPath(dirArg))) {
        stderr(INIT_USAGE);
        return EXIT.USAGE;
    }
    const dir = dirArg === null ? resolvePath(cwd, 'scanent') : isAbsolute(dirArg) ? dirArg : resolvePath(cwd, dirArg);
    const answersFile = arg(argv, '--answers');
    const refused = (err: InitRefused): number => {
        stderr(`${err.message}\n`);
        return err.reason === 'NOT_WRITTEN' ? EXIT.FAILED : EXIT.USAGE;
    };

    // Before a question is asked or the answers are read: a directory that is in the
    // way is said now, not after the whole wizard has been answered.
    if (!argv.includes('--print-access')) {
        try {
            checkInitTarget(dir, { force: argv.includes('--force'), ...(draft ? { files: [ANSWERS_FILE, ACCESS_PACK_DIR] } : {}) });
        } catch (err) {
            if (!(err instanceof InitRefused)) throw err;
            return refused(err);
        }
    }

    let answers: InitAnswers;
    if (answersFile !== null) {
        let json: unknown;
        try {
            json = JSON.parse(readFileSync(isAbsolute(answersFile) ? answersFile : resolvePath(cwd, answersFile), 'utf8'));
        } catch (err) {
            const code = (err as NodeJS.ErrnoException).code;
            stderr(`the answers file could not be read: ${typeof code === 'string' ? code : 'not JSON'}\n`);
            return EXIT.CONFIG;
        }
        try {
            answers = parseInitAnswers(json);
        } catch (err) {
            if (!(err instanceof InitError)) throw err;
            stderr(`${err.message}\n`);
            return EXIT.CONFIG;
        }
    } else {
        if (!(io.interactive ?? process.stdin.isTTY === true) && io.prompt === undefined) {
            stderr(`init asks its questions at a terminal, and stdin is not one. Pass --answers <file> instead.\n${INIT_USAGE}`);
            return EXIT.USAGE;
        }
        const terminal = io.prompt === undefined ? terminalPrompt() : null;
        try {
            answers = await collectAnswers(io.prompt ?? (terminal as NonNullable<typeof terminal>).io, { draft, defaultOutputDir: defaultOutputDirFor(dir, pathPlatform(), portable) });
        } catch (err) {
            if (!(err instanceof InitAborted)) throw err;
            stderr(`${err.message}\n`);
            return EXIT.USAGE;
        } finally {
            terminal?.close();
        }
    }

    if (draft) return writeDraftFiles(answers, dir, portable, argv.includes('--force'), refused);

    try {
        if (returnedFiles.length > 0) {
            answers = applyReturned(
                answers,
                returnedFiles.map((f, i) => {
                    let json: unknown;
                    try {
                        json = JSON.parse(readFileSync(isAbsolute(f) ? f : resolvePath(cwd, f), 'utf8'));
                    } catch (err) {
                        const code = (err as NodeJS.ErrnoException).code;
                        throw new InitError([`--returned ${i + 1}: could not be read: ${typeof code === 'string' ? code : 'not JSON'}`]);
                    }
                    return parseReturnedValues(json, `--returned ${i + 1}`);
                }),
            );
        } else {
            const pending = pendingValuesOf(answers);
            if (pending.length > 0) {
                throw new InitError(pending.map((p) => `sources.${p.source}.clientId: not given yet; pass --returned ${ACCESS_PACK_DIR}/${p.group}-returned-values.json, or --draft to write the access pack`));
            }
        }
    } catch (err) {
        if (!(err instanceof InitError)) throw err;
        stderr(`${err.message}\n`);
        return EXIT.CONFIG;
    }

    let plan;
    try {
        plan = planInit(answers, { outputDir: defaultOutputDirFor(dir, pathPlatform(), portable) });
    } catch (err) {
        if (!(err instanceof InitError)) throw err;
        stderr(`${err.message}\n`);
        return EXIT.CONFIG;
    }
    const tables = plan.access.map(renderAccessText).join('\n');
    if (argv.includes('--print-access')) {
        stdout(tables);
        return EXIT.OK;
    }

    let written;
    try {
        written = writeInit(plan, dir, { force: argv.includes('--force'), keygen: !argv.includes('--no-keygen') });
    } catch (err) {
        if (!(err instanceof InitRefused)) throw err;
        return refused(err);
    }
    const lines: string[] = ['', 'Written:'];
    // Windows keeps no permission bits, so a mode there would be a number nothing enforces.
    for (const f of written.files) lines.push(pathPlatform() === 'win32' ? `  ${f.path}` : `  ${f.path}  (mode 0${f.mode.toString(8)})`);
    if (written.signingKey === null) {
        lines.push('', 'No signing key was created. Create one with: scanent keygen --out <file>');
    } else {
        if (!written.signingKey.created) lines.push('', `Kept the existing signing key at ${written.signingKey.path}; it was not replaced.`);
        if (written.signingKey.publicKeyHex !== null) {
            lines.push(
                '',
                `Signing key, public half: ${written.signingKey.publicKeyHex}`,
                '  Register this only if you post to a tenant.',
                `  ${fingerprintLine(written.signingKey.publicKeyHex)}`,
            );
        }
    }
    if (written.warnings.length > 0) lines.push('', ...written.warnings.map((w) => `Warning: ${w}`));
    lines.push('', 'Access to create, read-only, for the sources you chose:', '', tables);
    lines.push('Next:');
    plan.nextSteps.forEach((step, i) => lines.push(`  ${i + 1}. ${step.replace('<dir>/config.json', `${written.dir}/${CONFIG_FILE}`)}`));
    if (written.signingKey !== null) {
        lines.push(
            '',
            `scanent.env names the signing key by its path, ${written.signingKey.path}.`,
            'Run doctor and scan where that path is the same: in a container, mount this directory at the path given to --dir.',
        );
    }
    lines.push('');
    stderr(lines.join('\n'));
    return EXIT.OK;
}

/**
 * `scanent support-bundle`. Reads the configuration, the environment's
 * variable names and the last run's files. Unless `--doctor` is given it
 * resolves no credential and makes no request; with it, the preflight resolves
 * and uses every credential, as `scanent doctor` does.
 */
/** The directory the file output writes to, with `--out` applied, or null when there is no file output. */
function fileOutputDir(config: ScannerConfig, out: string | null): string | null {
    try {
        const file = resolveOutputs(config, { out }).find((o) => o.kind === 'file');
        return file?.kind === 'file' ? file.dir : null;
    } catch (err) {
        if (!(err instanceof OutputsError)) throw err;
        return null;
    }
}

const NO_FILE_OUTPUT = (command: string) => `${command} packs a run the file output wrote, and the configuration has no file output: pass --out <the directory scan writes to>\n`;

/** Pack one run and write the pack, saying what it holds. Null when the pack was refused (the reason is on stderr). */
function writeSharePack(dir: string, scanId: string | null, withoutLocalNames: boolean): { readonly path: string } | null {
    try {
        const pack = buildSharePack(dir, { scanId, withoutLocalNames });
        const path = writeShareArchive(dir, pack.name, pack.bytes);
        stdout(
            [
                `Written: ${path} (${pack.entries.length} files, mode 0600)`,
                ...pack.signers.map((s) => `  ${s.file}: verified, signed by ${s.fingerprint}`),
                ...(withoutLocalNames
                    ? [`  local names withheld for ${pack.withheld} agent${pack.withheld === 1 ? '' : 's'}; re-rendered: ${pack.rerendered.length === 0 ? 'nothing' : pack.rerendered.join(', ')}`]
                    : []),
                'Send the fingerprint by another channel than the pack, so that whoever receives it can check it (VERIFY.md in the pack says how).',
                '',
            ].join('\n'),
        );
        return { path };
    } catch (err) {
        if (!(err instanceof ShareRefused) && !(err instanceof ShareExists) && !(err instanceof OutputRefusedLocally)) throw err;
        stderr(`share: ${err.message}\n`);
        return null;
    }
}

/** `scanent share`: the pack of one run of the file output, written under its `shares/`. */
function runShare(argv: readonly string[], config: ScannerConfig): number {
    const run = arg(argv, '--run');
    const out = arg(argv, '--out');
    if ((named(argv, '--run') && run === null) || (named(argv, '--out') && (out === null || !isAbsoluteCleanPath(out, { max: 1024 })))) {
        stderr(SHARE_USAGE);
        return EXIT.USAGE;
    }
    const dir = fileOutputDir(config, out);
    if (dir === null) {
        stderr(`${NO_FILE_OUTPUT('share')}${SHARE_USAGE}`);
        return EXIT.USAGE;
    }
    return writeSharePack(dir, run, argv.includes('--without-local-names')) === null ? EXIT.FAILED : EXIT.OK;
}

/**
 * Whether a delivered run could not establish everything, for any scanner
 * that ran: a source INCOMPLETE, or nothing found. Zero is never complete.
 * What `scan --strict` and `assess` exit 3 on.
 */
function scanIncomplete(scan: RunScan): boolean {
    const { agents, integrations } = scan;
    if (agents !== null && (agents.body.agents.length === 0 || agents.body.population.sources.some((s) => s.status === 'INCOMPLETE'))) return true;
    return integrations !== null && (integrations.body.applications.length === 0 || integrations.body.sources.some((s) => s.status === 'INCOMPLETE' || s.signInActivity.status === 'INCOMPLETE'));
}

/** One line per source a scanner read: its kind, COMPLETE or INCOMPLETE (with the reason), and its rows. */
function completenessLines(scan: RunScan): string[] {
    const sources = [
        ...(scan.agents === null ? [] : scan.agents.body.population.sources.map((s) => ({ scanner: 'agents', ...s }))),
        ...(scan.integrations === null ? [] : scan.integrations.body.sources.map((s) => ({ scanner: 'integrations', ...s }))),
    ];
    return sources.map(
        (s) => `  ${terminalLine(s.scanner)} ${terminalLine(s.kind)}: ${s.status}${s.status === 'INCOMPLETE' && typeof s.reason === 'string' ? ` (${terminalLine(s.reason)})` : ''}, ${s.rows} row${s.rows === 1 ? '' : 's'}`,
    );
}

/**
 * `scanent assess`: doctor, then one scan, then its share pack, stopping at
 * the first step that is not right. Each step is the command of its name,
 * called as it is; nothing here reads a source or writes a file itself.
 */
async function runAssess(argv: readonly string[], file: string, env: NodeJS.ProcessEnv, log: ReturnType<typeof jsonLineLog>): Promise<number> {
    const out = arg(argv, '--out');
    if (named(argv, '--out') && (out === null || !isAbsoluteCleanPath(out, { max: 1024 }))) {
        stderr(ASSESS_USAGE);
        return EXIT.USAGE;
    }
    if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
        stderr(TLS_OFF);
        return EXIT.CONFIG;
    }
    // Before any request: assess ends in a pack, and a pack needs the file output.
    // A configuration that cannot be read is doctor's to report, so that case goes on.
    let config: ScannerConfig | null;
    try {
        config = loadConfig(file);
    } catch {
        config = null;
    }
    if (config !== null && fileOutputDir(config, out) === null) {
        stderr(`${NO_FILE_OUTPUT('assess')}${ASSESS_USAGE}`);
        return EXIT.USAGE;
    }

    stderr('assess 1/3: doctor\n');
    const report = await runDoctor({ configPath: file, env, out });
    stdout(renderDoctorText(report));
    const blocked = report.checks.some((c) => c.status === 'SKIPPED' && c.cause === 'BLOCKED');
    const warnedOnly = report.counts.FAIL === 0 && !blocked && report.counts.WARN > 0;
    if (!report.ready && !(warnedOnly && argv.includes('--continue-on-warn'))) {
        stderr(
            warnedOnly
                ? 'assess stopped after doctor: fix the warnings, or accept them with --continue-on-warn. Nothing was scanned.\n'
                : 'assess stopped after doctor: fix what it reports and run assess again. Nothing was scanned.\n',
        );
        return report.exitCode;
    }

    stderr(warnedOnly ? 'assess 2/3: scan (doctor warned; --continue-on-warn)\n' : 'assess 2/3: scan\n');
    const loaded = config ?? loadConfig(file);
    const outputs = resolveOutputs(loaded, { out });
    const dir = fileOutputDir(loaded, out) as string;
    const result = await scanAndDeliver({ config: loaded, env: resolveSecretEnv(loaded, env), log, outputs });
    if (!result.ok) {
        const failed = result.delivered.filter((d) => !d.ok).map((d) => d.kind);
        stderr(`assess stopped after the scan: ${failed.join(', ')} ${failed.length === 1 ? 'was' : 'were'} not delivered (see the log above). Nothing was shared.\n`);
        return EXIT.FAILED;
    }

    stderr('assess 3/3: share\n');
    const shared = writeSharePack(dir, result.scan.scanId, argv.includes('--without-local-names'));
    if (shared === null) return EXIT.FAILED;

    const summary = join(dir, 'runs', result.scan.scanId, 'summary.html');
    const incomplete = scanIncomplete(result.scan);
    stdout(
        [
            '',
            ...(existsSync(summary) ? [`Results: ${summary}`] : []),
            `Share pack: ${shared.path}`,
            'Sources:',
            ...completenessLines(result.scan),
            ...(incomplete ? ['Not everything could be established: the report says what is missing and why (exit 3).'] : []),
            '',
        ].join('\n'),
    );
    return incomplete ? EXIT.INCOMPLETE : EXIT.OK;
}

async function runSupportBundle(argv: readonly string[], file: string, env: NodeJS.ProcessEnv, cwd: string): Promise<number> {
    const out = arg(argv, '--out');
    const runs = arg(argv, '--runs');
    const badOut = named(argv, '--out') && (out === null || !isCleanPath(out));
    const badRuns = named(argv, '--runs') && (runs === null || !isAbsoluteCleanPath(runs, { max: 1024 }));
    if (badOut || badRuns) {
        stderr(SUPPORT_USAGE);
        return EXIT.USAGE;
    }
    const bundle = await buildSupportBundle({
        configPath: file,
        env,
        runsDir: runs,
        includeIdentifiers: argv.includes('--include-identifiers'),
        doctor: argv.includes('--doctor') ? () => runDoctor({ configPath: file, env }) : undefined,
    });
    let text: string;
    try {
        text = renderSupportBundle(bundle);
    } catch (err) {
        if (!(err instanceof OutputRefusedLocally)) throw err;
        stderr(`${err.message}\n`);
        return EXIT.FAILED;
    }
    if (out === null) {
        stdout(text);
    } else {
        const path = isAbsolute(out) ? out : resolvePath(cwd, out);
        try {
            // A new file, private to its owner. An existing one is never replaced.
            writeFileSync(path, text, { flag: 'wx', mode: 0o600 });
        } catch (err) {
            const code = (err as NodeJS.ErrnoException | null)?.code;
            stderr(`the support bundle was not written (${typeof code === 'string' && /^[A-Z0-9_]{1,32}$/.test(code) ? code : 'error'}); an existing file is never replaced\n`);
            return code === 'EEXIST' ? EXIT.USAGE : EXIT.FAILED;
        }
    }
    stderr(
        bundle.identifiers === 'REPLACED'
            ? 'support bundle written. Hosts, labels, paths and agent ids are replaced by tokens; credential variable NAMES are kept. Read it before you send it.\n'
            : 'support bundle written WITH the estate\'s hosts, labels, paths and agent ids (--include-identifiers). Read it before you send it.\n',
    );
    return EXIT.OK;
}

const TLS_OFF = 'NODE_TLS_REJECT_UNAUTHORIZED=0 turns certificate verification off; scanent does not send credentials over an unverified connection. Remove it; add your CA with NODE_EXTRA_CA_CERTS.\n';

const DOCTOR_KINDS: readonly ScannerSourceKind[] = [
    'entra-sp',
    'okta-app',
    'vault',
    'mcp',
    'runtime',
    'cicd',
    'code',
    'inflect-register',
    'gcp-sa',
    'agent365',
    'entra-agent-id',
    'entra-integrations',
    'okta-integrations',
    'github-integrations',
];

export async function main(argv: readonly string[], env: NodeJS.ProcessEnv, io: CliIo = {}): Promise<number> {
    const log = jsonLineLog();
    const [command] = argv;
    // The commands that read no configuration.
    // `diff` takes paths of its own, so help is looked for there only as the command.
    if (command === 'help' || (command !== 'diff' && command !== 'verify' && (argv.includes('--help') || argv.includes('-h')))) {
        process.stdout.write(HELP);
        return 0;
    }
    if (command === 'diff') {
        return runDiff(argv.slice(1), {
            stdout: (text) => void process.stdout.write(text),
            stderr: (text) => void process.stderr.write(text),
        });
    }
    if (command === 'verify') {
        return runVerify(argv.slice(1), {
            stdout: (text) => void process.stdout.write(text),
            stderr: (text) => void process.stderr.write(text),
        });
    }
    if (command === 'init') return runInit(argv.slice(1), io, env);
    if (command === 'keygen') return runKeygen(argv.slice(1), io.cwd ?? process.cwd());

    const file = arg(argv, '--config');
    if (!command || !file) {
        // A command with usage of its own says that; everything else gets the line scripts know, and where to look.
        process.stderr.write(command === 'doctor' ? DOCTOR_USAGE : command === 'hosts' ? HOSTS_USAGE : command === 'mounts' ? MOUNTS_USAGE : command === 'support-bundle' ? SUPPORT_USAGE : command === 'share' ? SHARE_USAGE : command === 'assess' ? ASSESS_USAGE : USAGE);
        return 2;
    }
    if (!(command in FLAGS)) {
        process.stderr.write(`unknown command: ${command}\n`);
        return 2;
    }
    const unknown = unknownArgument(command, argv.slice(1));
    if (unknown !== null) {
        // The argument is the caller's own, but it may be a mistyped secret: it is not echoed.
        process.stderr.write(`${USAGE_LINE}unknown argument for ${command}; run 'scanent help' for every command and flag\n`);
        return 2;
    }

    if (command === 'doctor') {
        const out = arg(argv, '--out');
        const only = args(argv, '--source');
        const badOut = named(argv, '--out') && (out === null || !isAbsoluteCleanPath(out, { max: 1024 }));
        if (badOut || only.some((k) => !(DOCTOR_KINDS as readonly string[]).includes(k)) || (named(argv, '--source') && only.length === 0)) {
            process.stderr.write(`${DOCTOR_USAGE}  kinds: ${DOCTOR_KINDS.join(', ')}\n`);
            return EXIT.USAGE;
        }
        if (only.length > 0) {
            // A kind the configuration does not hold would check nothing and report Ready on it.
            // A configuration that cannot be read is doctor's own to report, so that case passes through.
            let present: readonly string[] | null = null;
            try {
                present = loadConfig(file).sources.map((s) => s.kind);
            } catch {
                present = null;
            }
            const absent = present === null ? [] : [...new Set(only)].filter((k) => !(present as readonly string[]).includes(k));
            if (present !== null && absent.length > 0) {
                process.stderr.write(
                    `--source ${absent.join(', ')}: the configuration has no such source, so nothing would be checked.\n  it has: ${[...new Set(present)].join(', ')}\n`,
                );
                return EXIT.USAGE;
            }
        }
        const report = await runDoctor({ configPath: file, env, out, only: only as ScannerSourceKind[] });
        process.stdout.write(argv.includes('--json') ? renderDoctorJson(report) : renderDoctorText(report));
        return report.exitCode;
    }

    // Before the configuration is loaded: doctor, its first step, reports a configuration it cannot read.
    if (command === 'assess') return runAssess(argv.slice(1), file, env, log);

    // Before the configuration is loaded: a bundle is most wanted when it cannot be.
    if (command === 'support-bundle') return runSupportBundle(argv.slice(1), file, env, io.cwd ?? process.cwd());

    // A scanner that sends an estate's read credentials must not do it over an
    // unverified connection because a variable was left in a shell profile.
    if ((command === 'scan' || command === 'schedule') && env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
        process.stderr.write(TLS_OFF);
        return EXIT.CONFIG;
    }

    const config = loadConfig(file);

    if (command === 'hosts') {
        const format = arg(argv, '--format') ?? 'lines';
        if (!(HOSTS_FORMATS as readonly string[]).includes(format) || (named(argv, '--format') && arg(argv, '--format') === null)) {
            process.stderr.write(HOSTS_USAGE);
            return EXIT.USAGE;
        }
        process.stdout.write(renderHosts(hostsFor(config), format as HostsFormat));
        return EXIT.OK;
    }

    if (command === 'mounts') {
        const format = arg(argv, '--format') ?? 'json';
        const out = arg(argv, '--out');
        const badFormat = !(MOUNTS_FORMATS as readonly string[]).includes(format) || (named(argv, '--format') && arg(argv, '--format') === null);
        const badOut = named(argv, '--out') && (out === null || !isAbsoluteCleanPath(out, { max: 1024 }));
        if (badFormat || badOut) {
            process.stderr.write(MOUNTS_USAGE);
            return EXIT.USAGE;
        }
        try {
            process.stdout.write(renderMounts(mountsFor(config, env, { configPath: file, out }), format as MountsFormat));
        } catch (err) {
            if (!(err instanceof MountsRefused)) throw err;
            process.stderr.write(`${err.message}\n`);
            return EXIT.CONFIG;
        }
        return EXIT.OK;
    }

    // No credential is read: a pack is made from a run already written.
    if (command === 'share') return runShare(argv.slice(1), config);

    // Each credential the configuration names, from its variable or its `_FILE`.
    // Resolved once: a rotated secret file takes effect at the next start.
    const secrets = resolveSecretEnv(config, env);

    /** The outputs this call delivers to, or null (with one line on stderr) when it names none or names one wrongly. */
    const outputsFor = (dryRun: boolean) => {
        try {
            if (argv.some((a) => a === '--out' || a.startsWith('--out=')) && arg(argv, '--out') === null) throw new OutputsError('--out takes a directory');
            return resolveOutputs(config, { out: arg(argv, '--out'), dryRun });
        } catch (err) {
            if (!(err instanceof OutputsError)) throw err;
            process.stderr.write(`${err.message}\n`);
            return null;
        }
    };

    switch (command) {
        case 'public-key': {
            const pem = secrets[config.scanner.signingKeyEnv];
            if (!pem) throw new Error(`environment variable ${config.scanner.signingKeyEnv} is not set`);
            const keys = loadSigningKey(pem);
            const publicKeyHex = rawPublicKeyHex(keys.publicKey);
            if (argv.includes('--ml-dsa')) {
                if (!keys.mlDsa65) {
                    process.stderr.write('the signing key has no ML-DSA-65 key; add one with scanent keygen --add-ml-dsa <file>\n');
                    return EXIT.CONFIG;
                }
                // The ML-DSA-65 half alone on stdout; the fingerprint of the key it belongs to beside it.
                process.stdout.write(`${rawPublicKeyHexOf(createPublicKey(keys.mlDsa65))}\n`);
                process.stderr.write(`${fingerprintLine(publicKeyHex)}\n`);
                return 0;
            }
            // The key alone on stdout, so a script can take it; the fingerprint beside it.
            process.stdout.write(`${publicKeyHex}\n`);
            process.stderr.write(`${fingerprintLine(publicKeyHex)}\n`);
            return 0;
        }
        case 'scan': {
            const outputs = outputsFor(argv.includes('--dry-run'));
            if (outputs === null) return 2;
            const result = await scanAndDeliver({ config, env: secrets, log, outputs });
            if (!result.ok) return EXIT.FAILED;
            // Delivered, and not everything could be established, for any scanner that ran: zero is never complete.
            if (argv.includes('--strict') && scanIncomplete(result.scan)) return EXIT.INCOMPLETE;
            return EXIT.OK;
        }
        default: {
            const outputs = outputsFor(false);
            if (outputs === null) return 2;
            await runOnSchedule({
                everyHours: config.schedule.everyHours,
                log,
                run: async () => {
                    await scanAndDeliver({ config, env: secrets, log, outputs });
                },
            });
            return 0;
        }
    }
}

/**
 * Start the command line as a process: the signal handlers, then `main`, then
 * the exit code. `node dist/cli.js` and the `scanent` / `aes` launcher
 * (`bin/scanent.js`) both start here.
 */
export function run(): void {
    // In the container the scanner is process 1, and process 1 is not stopped
    // by a signal it has no handler for: `docker stop` would wait out its grace
    // period and kill it. A scan cut short posts nothing, and a post cut short
    // either landed or did not, so stopping at once loses nothing.
    for (const [signal, code] of [['SIGTERM', 143], ['SIGINT', 130]] as const) {
        process.once(signal, () => process.exit(code));
    }
    const io = { stdout: process.stdout, stderr: process.stderr, exit: (code: number) => process.exit(code) };
    main(process.argv.slice(2), process.env).then(
        (code) => exitAfterFlush(code, io),
        (err: unknown) => {
            jsonLineLog().error('scanner stopped', { error: err instanceof Error ? err.message : 'unknown' });
            exitAfterFlush(exitCodeForError(err), io);
        },
    );
}

if (require.main === module) run();
