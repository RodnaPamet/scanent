/**
 * Signing an engagement scope, as the estate's approver does.
 *
 * The approver's key is an ordinary signing key file (`scanent keygen --out`
 * makes one): an Ed25519 key, and with `--ml-dsa` an ML-DSA-65 key beside it.
 * What makes it a scope key is that the estate registered its public half (or
 * both halves) with the prober in advance. The scope is signed exactly as a
 * report is, so `verifyEngagementScope` reads it through the contract's own
 * envelope check. A key with an ML-DSA-65 half signs a version 1 or 2 scope
 * under its hybrid id, `/3` or `/4` (docs/design/hybrid-signatures.md).
 */
import { createPublicKey, type KeyObject } from 'node:crypto';

import {
    MAX_REPORT_BYTES,
    describeReportSchemaIssue,
    harnessKeyFingerprint,
    parseReportSigningKeys,
    signReportEnvelope,
} from '@rodnapamet/scanent-contract/harness-contract';

import { ENGAGEMENT_SCOPE_HYBRID_ID, scopeSchemaFor, type EngagementScopeId } from './scope';

/** A signing key file's keys: the Ed25519 key, and its ML-DSA-65 key when the file holds one. */
export interface ProbeSigningKeys {
    readonly privateKey: KeyObject;
    readonly publicKey: KeyObject;
    readonly mlDsa65?: KeyObject;
}

/** A scope that was not signed, and why: paths and rules only, never a value. */
export class ScopeSignRefused extends Error {
    constructor(readonly issues: readonly string[]) {
        super(`the scope was not signed: ${issues.join('; ')}`);
        this.name = 'ScopeSignRefused';
    }
}

/** The raw 32-byte public key, hex: the form the scope and the verifier read. */
export function rawPublicKeyHex(publicKey: KeyObject): string {
    return publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
}

/**
 * A signing key file's keys, or a refusal that quotes nothing of the file: one
 * Ed25519 key, and at most one ML-DSA-65 key (`parseReportSigningKeys`).
 */
export function loadScopeSigningKey(pem: string): ProbeSigningKeys {
    let keys: ReturnType<typeof parseReportSigningKeys>;
    try {
        keys = parseReportSigningKeys(pem);
    } catch (err) {
        throw new ScopeSignRefused([`key: ${err instanceof Error ? err.message : 'not a signing key'}`]);
    }
    return { privateKey: keys.ed25519, publicKey: createPublicKey(keys.ed25519), ...(keys.mlDsa65 ? { mlDsa65: keys.mlDsa65 } : {}) };
}

/**
 * Check the body against the strict schema, then sign it. Returns the signed
 * scope, serialised. Refused, and nothing signed, when the body would not
 * verify, or when the signing key is the prober's the scope names: a scope its
 * own prober signed is refused by every verifier (SIGNER_IS_PROBER), so it is
 * never made.
 */
export function signScope(body: unknown, keys: ProbeSigningKeys): string {
    const given = body !== null && typeof body === 'object' ? (body as Record<string, unknown>).contract : undefined;
    // With an ML-DSA-65 key, the scope is signed under its version's hybrid id;
    // an id that is already hybrid is never signed with Ed25519 alone.
    const contract = keys.mlDsa65 ? (ENGAGEMENT_SCOPE_HYBRID_ID[given as EngagementScopeId] ?? given) : given;
    if (!keys.mlDsa65 && Object.values(ENGAGEMENT_SCOPE_HYBRID_ID).includes(given as EngagementScopeId)) {
        throw new ScopeSignRefused(['contract: a hybrid id is signed with an Ed25519 and an ML-DSA-65 key']);
    }
    if (keys.mlDsa65 && !Object.values(ENGAGEMENT_SCOPE_HYBRID_ID).includes(contract as EngagementScopeId)) {
        throw new ScopeSignRefused(['contract: not a contract id this signer knows']);
    }
    body = { ...(body as Record<string, unknown>), contract };
    const schema = scopeSchemaFor(contract);
    if (schema === null) throw new ScopeSignRefused(['contract: not a contract id this signer knows']);
    const parsed = schema.safeParse(body);
    if (!parsed.success) throw new ScopeSignRefused(parsed.error.issues.map(describeReportSchemaIssue));

    const signerKey = rawPublicKeyHex(keys.publicKey);
    if (harnessKeyFingerprint(signerKey) === harnessKeyFingerprint(parsed.data.proberKey)) {
        throw new ScopeSignRefused(['key: the prober the scope names may not sign it; the approver signs with a key of their own']);
    }

    // Sign what the wire carries, as a report is signed (packages/scanner/src/report.ts).
    const wireBody = JSON.parse(JSON.stringify(body)) as Record<string, unknown>;
    const signature = signReportEnvelope(wireBody, { ed25519: keys.privateKey, mlDsa65: keys.mlDsa65 });
    const raw = JSON.stringify({ ...wireBody, signature }, null, 2) + '\n';
    if (Buffer.byteLength(raw, 'utf8') > MAX_REPORT_BYTES) throw new ScopeSignRefused(['(scope): too large']);
    return raw;
}
