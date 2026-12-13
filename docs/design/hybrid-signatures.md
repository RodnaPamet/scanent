# Hybrid signatures: Ed25519 and ML-DSA-65

> **Status: designed and decided (2026-12-05); steps 1 (the contract) and 2 (signing) built; step 3's release is version 0.20.0.**
> A consumer's post-quantum plan (its step 4) asks that the reports a scanner
> and a prober sign stay trustworthy after a large quantum computer exists.
> The owner took three decisions on 2026-12-05, each as recommended; they are
> listed at the end.

## Why

A report is evidence, and some of it is kept for years. Today every signed
document scanent writes carries one Ed25519 signature. An attacker who records
a report today and later holds a quantum computer large enough to break
Ed25519 can forge a report under the same key, and nothing in the old
signature tells the two apart.

ML-DSA-65 (FIPS 204) is not known to be breakable that way. It is also new,
and its implementations are young. So a document is signed with **both**, over
the same message, and is accepted only when both verify: breaking either
algorithm alone forges nothing.

## The envelope

```json
"signature": {
  "alg": "ed25519+ml-dsa-65",
  "signerKey": "<Ed25519 public key, as before>",
  "signerKeyMlDsa": "<raw ML-DSA-65 public key, 3,904 lowercase hex characters>",
  "sig": "<64-byte Ed25519 signature, then 3,309-byte ML-DSA-65 signature, 6,746 lowercase hex characters>"
}
```

- The signed message is unchanged: SHA-256 of the canonical JSON of the body.
  Both halves sign those 32 bytes, ML-DSA-65 in its pure form with an empty
  context.
- Each length is exact. The concatenation is unambiguous only because both
  lengths are fixed, so any other length is `MALFORMED_SIGNATURE`.
- The Ed25519 half is the key's **identity**. Its fingerprint (SHA-256 of the
  Ed25519 SubjectPublicKeyInfo) is the same before and after the key gains an
  ML-DSA-65 half, so a register row, an engagement scope and the rule that a
  prober never approves its own scope are untouched.
- The Ed25519 envelope (`alg: "ed25519"`) stays exactly as it was.

## Each id names its suite

A new id for every signed kind, each the earlier body under a new id:

| Kind | Ed25519 ids | Hybrid id |
|---|---|---|
| Harness report | `inflect-agent-harness/2`, `/3`, `/4`, `/6` | `inflect-agent-harness/5` (`/4`'s body), `/7` (`/6`'s body) |
| Third-party applications | `scanent-integrations/1` | `scanent-integrations/2` |
| Agent-surface rules | `scanent-agent-rules/1` | `scanent-agent-rules/2` |
| Vulnerabilities | `scanent-vulnerabilities/1` | `scanent-vulnerabilities/2` |
| Probe run | `scanent-probes/1`, `/2` | `scanent-probes/3` (`/1`'s body), `/4` (`/2`'s body) |
| Engagement scope | `scanent-engagement-scope/1`, `/2` | `/3` (`/1`'s body), `/4` (`/2`'s body) |

A body signed with the other suite than its id's is a `SCHEMA` refusal naming
the id. The id is inside the signed body, so the suite a signer chose is
signed too: nobody can relabel a hybrid report as an Ed25519 one.

## The verifier decides what it accepts

The verifier is given each trusted key either as its Ed25519 half alone (a
string, exactly as before) or as both halves (`{ ed25519, mlDsa65 }`).

| Trusted key | Report signed with | Result |
|---|---|---|
| Ed25519 only | Ed25519 | verified as before |
| Ed25519 only | the hybrid | `UNTRUSTED_SIGNER`: an ML-DSA-65 half the verifier does not hold vouches for nothing |
| both halves | Ed25519 | `DOWNGRADED_SIGNATURE`: never accepted on the weaker half |
| both halves | the hybrid, the same ML-DSA-65 key | both halves verified |
| both halves | the hybrid, another ML-DSA-65 key | `UNTRUSTED_SIGNER` |

The downgrade refusal is why a key gains its second half once and never loses
it: a consumer that accepted Ed25519 alone from a key it holds with both would
give the quantum attacker the weaker path back.

## Steps

1. **The contract** (`@rodnapamet/scanent-contract`). The envelope, the ids,
   the verifier, `signReportEnvelope` and the Node floor. The package can
   verify hybrid reports and sign them; nothing in scanent writes one yet.
2. **Signing.** The ML-DSA-65 key is a second PKCS#8 block in the signing key
   file (`scanent keygen --ml-dsa`, or `--add-ml-dsa` for an existing file),
   so no new variable, configuration member or deployment value is needed. A
   file holding both keys signs every report and scope under its hybrid id; a
   file holding one signs as before, which is also `keygen`'s default, because
   a reader on an earlier contract cannot read a hybrid id at all.
   `public-key --ml-dsa` prints the second half; `--trusted-key` and
   `diff --trust-key` take `<Ed25519>:<ML-DSA-65 hex>`.
3. **The release.** One version for the contract and the images.

A consumer then registers the ML-DSA-65 half of each key it trusts.

## Decisions (owner, 2026-12-05)

1. **Node 24.7 is the floor.** ML-DSA comes from Node's own `crypto`, which has
   it from 24.7; scanent adds no library for it. Every package's `engines`
   says `>=24.7`, and CI no longer runs Node 22.
2. **A key gains its ML-DSA-65 half in place, once.** The fingerprint stays the
   Ed25519 half's, so nothing keyed on it moves; the half is never removed or
   replaced, so the downgrade refusal cannot be undone by editing a key.
3. **Every signed report kind, and the engagement scope.** The scope is what a
   prober's authority rests on, so it is signed as strongly as the reports.
