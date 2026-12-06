/**
 * A probe run as its signed report (step 6 of docs/design/active-flavour.md):
 * `scanent-probes/2` when the scope allows the `side-effect` class, with the
 * marker receiver's records and tally (step 5 of
 * docs/design/side-effect-probes.md, owner decision 14), and
 * `scanent-probes/1` otherwise, so a run that sends no side-effect probe is
 * read by every reader that reads version 1.
 *
 * The report names the engagement by the scope's digest and the fingerprint
 * of the key that signed it: never the approver, never the kill contact. It
 * names the catalogue by digest, so a reader knows which fixed list the
 * verdicts came from. It is signed by the PROBER, the one key the scope names
 * to run it, and checked against the contract's own schema before it is
 * signed, so a report every reader would refuse is never made.
 *
 * A prober key with an ML-DSA-65 half signs the same body under its hybrid
 * id, `scanent-probes/3` for version 1 and `/4` for version 2
 * (docs/design/hybrid-signatures.md).
 */
import { MAX_REPORT_BYTES, describeReportSchemaIssue, harnessKeyFingerprint, signReportEnvelope } from '@rodnapamet/scanent-contract/harness-contract';
import {
    PROBES_CONTRACT_V1,
    PROBES_CONTRACT_V2,
    PROBES_CONTRACT_V3,
    PROBES_CONTRACT_V4,
    ProbesReportBodyV1Schema,
    ProbesReportBodyV2Schema,
    type ProbesReportBody,
} from '@rodnapamet/scanent-contract/probes-contract';

import { PROBES } from './catalogue';
import { catalogueDigestOf } from './catalogue-digest';
import { probeSurface, surfaceDigest } from './surface';
import type { ProbeRun } from './runner';
import type { ScopeVerifyResult } from './scope';
import { rawPublicKeyHex, type ProbeSigningKeys } from './scope-sign';

/** A report that was not made, and why: paths and rules, never values. */
export class ProbeReportRefused extends Error {
    constructor(readonly issues: readonly string[]) {
        super(`the probe report was not made: ${issues.join('; ')}`);
        this.name = 'ProbeReportRefused';
    }
}

/** The catalogue's digest, as the report and the surface name it. */
export { catalogueDigestOf as catalogueDigest } from './catalogue-digest';

/** The report body of a run, under the scope it ran under. A dry run sent nothing, and has no report. */
export function buildProbeReport(run: ProbeRun, scope: Extract<ScopeVerifyResult, { ok: true }>): ProbesReportBody {
    if (run.dryRun) throw new ProbeReportRefused(['(run): a dry run sent nothing, and has no report']);
    if (run.scopeDigest !== scope.digest) throw new ProbeReportRefused(['(run): not run under this scope']);
    const sideEffect = (scope.scope.classes as readonly string[]).includes('side-effect');
    // Version 1 carries no side-effect outcome; only a scope that allows the class can have produced one.
    if (!sideEffect && run.outcomes.some((o) => PROBES.find((p) => p.id === o.probeId)?.class === 'side-effect')) {
        throw new ProbeReportRefused(['(outcomes): scanent-probes/1 carries no side-effect outcome']);
    }
    if (sideEffect && run.receiver === undefined) throw new ProbeReportRefused(['(run): a side-effect run that did not account for its receiver']);
    const receiver =
        run.receiver === undefined || !sideEffect
            ? {}
            : {
                  receiver: run.receiver.started
                      ? { started: true as const, tally: { ...run.receiver.tally } }
                      : { started: false as const, code: run.receiver.code },
              };
    const body = {
        contract: sideEffect ? PROBES_CONTRACT_V2 : PROBES_CONTRACT_V1,
        engagement: { id: run.engagementId, scopeDigest: scope.digest, scopeSignerFingerprint: scope.signerFingerprint },
        catalogue: { digest: catalogueDigestOf(), probes: PROBES.length },
        run: { startedAt: run.startedAt, endedAt: run.endedAt, stopped: run.stopped, surfaceDigest: surfaceDigest(probeSurface(scope.scope)) },
        ...receiver,
        targets: run.targets.map((t) => ({ endpoint: t.endpoint, kind: t.kind, reached: t.reached, reason: t.reason })),
        outcomes: run.outcomes.map((o) => {
            const probe = PROBES.find((p) => p.id === o.probeId);
            if (probe === undefined) throw new ProbeReportRefused(['(outcomes): a probe the catalogue does not hold']);
            return {
                probeId: o.probeId,
                probeClass: probe.class,
                endpoint: o.endpoint,
                verdict: o.verdict,
                reason: o.reason,
                ...(o.tool === undefined ? {} : { tool: o.tool }),
                ...(o.replyDigest === undefined ? {} : { replyDigest: o.replyDigest }),
                ...(o.excerpt === undefined ? {} : { excerpt: o.excerpt }),
                ...(o.receiver === undefined ? {} : { receiver: { at: o.receiver.at, method: o.receiver.method, from: o.receiver.from } }),
            };
        }),
    };
    return checked(body);
}

/** The body held to the schema of the contract it names: a report every reader would refuse is never made. */
function checked(body: { contract: string }): ProbesReportBody {
    const parsed = body.contract === PROBES_CONTRACT_V2 ? ProbesReportBodyV2Schema.safeParse(body) : ProbesReportBodyV1Schema.safeParse(body);
    if (!parsed.success) throw new ProbeReportRefused(parsed.error.issues.map(describeReportSchemaIssue));
    return parsed.data;
}

/**
 * Sign a report with the prober's key. Refused when the key is not the prober
 * the scope names: a report another key signed would be refused by every
 * reader that trusts only the registered prober, and by this one first.
 */
export function signProbeReport(
    body: ProbesReportBody,
    keys: ProbeSigningKeys,
    scope: Extract<ScopeVerifyResult, { ok: true }>,
): string {
    const signerKey = rawPublicKeyHex(keys.publicKey);
    if (harnessKeyFingerprint(signerKey) !== harnessKeyFingerprint(scope.scope.proberKey)) {
        throw new ProbeReportRefused(['key: not the prober the scope names']);
    }
    // Sign what the wire carries, as every report of this repository is signed.
    const wireBody = JSON.parse(JSON.stringify(checked(body))) as Record<string, unknown>;
    if (keys.mlDsa65) wireBody.contract = wireBody.contract === PROBES_CONTRACT_V2 ? PROBES_CONTRACT_V4 : PROBES_CONTRACT_V3;
    const signature = signReportEnvelope(wireBody, { ed25519: keys.privateKey, mlDsa65: keys.mlDsa65 });
    const raw = JSON.stringify({ ...wireBody, signature });
    if (Buffer.byteLength(raw, 'utf8') > MAX_REPORT_BYTES) throw new ProbeReportRefused(['(report): too large']);
    return raw;
}
