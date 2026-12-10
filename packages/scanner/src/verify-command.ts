/**
 * `scanent verify <report.signed.json>...` — check a signed report offline.
 *
 * For the person a report is handed to: it says whether each file is a signed
 * report of one of the three kinds a scan writes, unaltered since it was
 * signed, and by which key. Nothing is fetched and nothing is written.
 *
 * Each file is checked by the contract's own verifier for the id it names, in
 * the contract's order (size, JSON, signature, the strict schema of that id),
 * against `--trust-key` when one is given and otherwise against the key the
 * report carries. The second shows only that the file was not changed after it
 * was signed, since anyone can sign a report with a key of their own; the
 * output says so on every file, and names the key's fingerprint so that it can
 * be confirmed with the client by another channel.
 *
 * What the file says is untrusted until verified, and is printed only after
 * it is, through `terminalLine`: an id cannot start a new line or send an
 * escape sequence. A refusal names the contract's reason code, never a value
 * from the file.
 *
 * Exit codes: 0 every file verified; 1 at least one was refused; 2 a usage
 * error, or a file that could not be read.
 */
import { createHash } from 'crypto';
import { closeSync, fstatSync, openSync, readSync } from 'fs';

import { AGENT_RULES_CONTRACT_IDS, verifyAndParseAgentRulesReport } from '@rodnapamet/scanent-contract/agent-rules-contract';
import {
    carriedSignerKey,
    harnessKeyFingerprint,
    parseTrustedSignerKey,
    verifyAndParseHarnessReport,
    type TrustedSignerKey,
} from '@rodnapamet/scanent-contract/harness-contract';
import { HARNESS_CONTRACT_IDS } from '@rodnapamet/scanent-contract/harness-contract-rules';
import { verifyAndParseIntegrationsReport } from '@rodnapamet/scanent-contract/integrations-contract';
import { INTEGRATIONS_CONTRACT_IDS } from '@rodnapamet/scanent-contract/integrations-contract-rules';
import { terminalJson, terminalLine } from '@scanent/report/render/escape';

export const VERIFY_USAGE = 'usage: scanent verify <report.signed.json>... [--trust-key <hex>[:<ml-dsa-65 hex>]] [--json]\n';

/** The largest file `verify` reads; a report the contract accepts is far smaller. */
export const MAX_VERIFY_INPUT_BYTES = 64 * 1024 * 1024;

/** The three kinds of signed report a scan writes. */
export type SignedReportKind = 'agents' | 'integrations' | 'agent-rules';

const KIND_TEXT: Readonly<Record<SignedReportKind, string>> = {
    agents: 'the agent scan',
    integrations: 'the integrations scan',
    'agent-rules': 'the agent-surface rules',
};

export type VerifyOutcome =
    | {
          readonly ok: true;
          readonly kind: SignedReportKind;
          readonly contract: string;
          readonly scanId: string;
          readonly asOf: string;
          readonly scannerVersion: string;
          readonly complete: boolean;
          readonly suite: string;
          readonly signerFingerprint: string;
          /** The signing key as `--trust-key` spells it: the Ed25519 half, then `:<ML-DSA-65 hex>` for a hybrid key. */
          readonly signerKey: string;
          /** True when the signer was the key given with `--trust-key`. */
          readonly signerPinned: boolean;
          readonly sha256: string;
      }
    | {
          readonly ok: false;
          /** A contract reason code, or `NOT_A_SIGNED_REPORT` / `NOT_A_KEY`. Never a value from the file. */
          readonly reason: string;
      };

/** The keys a report is checked against: the pinned one, or what its own signature names. */
function keysFor(signature: unknown, trustKey: string | null): TrustedSignerKey[] {
    if (trustKey !== null) {
        const pinned = parseTrustedSignerKey(trustKey);
        return pinned === null ? [] : [pinned];
    }
    const carried = carriedSignerKey(signature);
    return carried === null ? [] : [carried];
}

function kindOf(contract: unknown): SignedReportKind | null {
    if ((HARNESS_CONTRACT_IDS as readonly unknown[]).includes(contract)) return 'agents';
    if ((INTEGRATIONS_CONTRACT_IDS as readonly unknown[]).includes(contract)) return 'integrations';
    if ((AGENT_RULES_CONTRACT_IDS as readonly unknown[]).includes(contract)) return 'agent-rules';
    return null;
}

/**
 * Verify one report's text. Pure: the caller reads the file.
 *
 * The id the report names decides the verifier, and is read from the
 * unverified text for that alone: each verifier then refuses an id it does not
 * accept, so a report cannot be checked against a weaker kind's rules.
 */
export function verifySignedReport(raw: string, trustKey: string | null): VerifyOutcome {
    if (trustKey !== null && parseTrustedSignerKey(trustKey) === null) return { ok: false, reason: 'NOT_A_KEY' };
    let parsed: unknown;
    try {
        parsed = JSON.parse(raw);
    } catch {
        return { ok: false, reason: 'NOT_JSON' };
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return { ok: false, reason: 'NOT_AN_OBJECT' };
    const object = parsed as Record<string, unknown>;
    const kind = kindOf(object.contract);
    if (kind === null || !('signature' in object)) return { ok: false, reason: 'NOT_A_SIGNED_REPORT' };
    const keys = keysFor(object.signature, trustKey);
    const verified =
        kind === 'agents'
            ? verifyAndParseHarnessReport(raw, keys)
            : kind === 'integrations'
              ? verifyAndParseIntegrationsReport(raw, keys)
              : verifyAndParseAgentRulesReport(raw, keys);
    if (!verified.ok) return { ok: false, reason: verified.reason };
    const fingerprint = harnessKeyFingerprint(verified.signerKey);
    // The key that verified it: the pinned one, or the one the signature carries (the same key, by the check just made).
    const signer = keys[0];
    if (fingerprint === null || signer === undefined) return { ok: false, reason: 'MALFORMED_SIGNATURE' };
    const scan = verified.body.scan;
    return {
        ok: true,
        kind,
        contract: verified.body.contract,
        scanId: scan.id,
        asOf: scan.asOf,
        scannerVersion: scan.scanner.version,
        complete: verified.complete,
        suite: verified.suite,
        signerFingerprint: fingerprint,
        signerKey: typeof signer === 'string' ? signer : signer.mlDsa65 ? `${signer.ed25519}:${signer.mlDsa65}` : signer.ed25519,
        signerPinned: trustKey !== null,
        sha256: createHash('sha256').update(raw, 'utf8').digest('hex'),
    };
}

/** What the reason codes mean, for a person who has never seen one. */
const REASON_TEXT: Readonly<Record<string, string>> = {
    TOO_LARGE: 'larger than any report the contract accepts',
    NOT_JSON: 'not JSON',
    NOT_AN_OBJECT: 'not a JSON object',
    NOT_A_SIGNED_REPORT: 'not a signed report of a kind a scan writes',
    NOT_A_KEY: 'the --trust-key value is not a public key',
    UNSIGNED: 'it carries no signature',
    MALFORMED_SIGNATURE: 'its signature cannot be read',
    UNTRUSTED_SIGNER: 'it was not signed by the key given with --trust-key',
    DOWNGRADED_SIGNATURE: 'the key holds two halves and the report was signed with one',
    BAD_SIGNATURE: 'the signature does not match the content: the file was changed after it was signed',
    SCHEMA: 'the content is not what its contract id says it must be',
};

export interface VerifyIo {
    readonly stdout: (text: string) => void;
    readonly stderr: (text: string) => void;
    /** A TEST SEAM: production reads the file system. */
    readonly readFile?: (path: string) => string;
}

/** The file's text, read through ONE descriptor, so that what is measured is what is read; never more than the cap. */
function readCapped(path: string): string {
    const fd = openSync(path, 'r');
    try {
        if (fstatSync(fd).size > MAX_VERIFY_INPUT_BYTES) throw new Error('TOO_LARGE');
        const chunks: Buffer[] = [];
        let total = 0;
        for (;;) {
            const chunk = Buffer.alloc(64 * 1024);
            const n = readSync(fd, chunk, 0, chunk.byteLength, null);
            if (n === 0) break;
            total += n;
            // A file that grew after it was measured is held to the same cap.
            if (total > MAX_VERIFY_INPUT_BYTES) throw new Error('TOO_LARGE');
            chunks.push(chunk.subarray(0, n));
        }
        return Buffer.concat(chunks, total).toString('utf8');
    } finally {
        closeSync(fd);
    }
}

interface VerifyArgs {
    readonly paths: readonly string[];
    readonly trustKey: string | null;
    readonly json: boolean;
}

export function parseVerifyArgs(argv: readonly string[]): VerifyArgs | null {
    const paths: string[] = [];
    let trustKey: string | null = null;
    let json = false;
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === '--json') json = true;
        else if (a === '--trust-key') {
            const v = argv[++i];
            if (v === undefined || v === '' || trustKey !== null) return null;
            trustKey = v;
        } else if (a.startsWith('-') || a === '') return null;
        else paths.push(a);
    }
    return paths.length > 0 ? { paths, trustKey, json } : null;
}

function renderText(path: string, outcome: VerifyOutcome): string {
    const name = terminalLine(path);
    if (!outcome.ok) return `REFUSED   ${name}\n  ${outcome.reason}: ${REASON_TEXT[outcome.reason] ?? 'refused'}\n`;
    const signer = outcome.signerPinned
        ? `${outcome.signerFingerprint}, the key given with --trust-key`
        : `${outcome.signerFingerprint}, NOT PINNED: this shows the file was not changed after it was signed, not who signed it. Confirm this fingerprint with the client by another channel, or pass --trust-key`;
    return [
        `VERIFIED  ${name}`,
        `  report   ${KIND_TEXT[outcome.kind]} (${terminalLine(outcome.contract)}), ${outcome.complete ? 'complete' : 'NOT complete: read its completeness first'}`,
        `  scan     ${terminalLine(outcome.scanId)}, as of ${terminalLine(outcome.asOf)}, scanner ${terminalLine(outcome.scannerVersion)}`,
        `  signer   ${signer}`,
        `  sha256   ${outcome.sha256}`,
        '',
    ].join('\n');
}

export function runVerify(argv: readonly string[], io: VerifyIo): number {
    const args = parseVerifyArgs(argv);
    if (args === null) {
        io.stderr(VERIFY_USAGE);
        return 2;
    }
    const read = io.readFile ?? readCapped;
    const results: { path: string; outcome: VerifyOutcome }[] = [];
    for (const path of args.paths) {
        let raw: string;
        try {
            raw = read(path);
        } catch (err) {
            if (err instanceof Error && err.message === 'TOO_LARGE') {
                results.push({ path, outcome: { ok: false, reason: 'TOO_LARGE' } });
                continue;
            }
            const code = (err as NodeJS.ErrnoException | null)?.code;
            io.stderr(`${terminalLine(path)}: could not be read${typeof code === 'string' && /^[A-Z0-9_]{1,32}$/.test(code) ? ` (${code})` : ''}\n`);
            return 2;
        }
        results.push({ path, outcome: verifySignedReport(raw, args.trustKey) });
    }
    if (args.json) {
        io.stdout(`${terminalJson(JSON.stringify({ verify: 'scanent-verify/1', files: results.map((r) => ({ file: r.path, ...r.outcome })) }, null, 2))}\n`);
    } else {
        io.stdout(results.map((r) => renderText(r.path, r.outcome)).join('\n'));
    }
    return results.every((r) => r.outcome.ok) ? 0 : 1;
}
