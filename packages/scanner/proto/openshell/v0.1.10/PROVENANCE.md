# OpenShell gRPC contract, vendored at `v0.1.10`

The protocol definition of NVIDIA OpenShell's gateway, which the scanner's
OpenShell source reads (`src/openshell-grpc.ts`). Vendored so the client is
built against the gateway's own contract, not against a reading of it.

| | |
| --- | --- |
| Source | `ai-openshell/openshell` (formerly `NVIDIA/OpenShell`, which redirects), path `proto/` |
| Tag | `v0.1.10`, commit `152c59d3178039e3fbb4a5595f9fff7216a6be92` |
| Why this tag | It is the release Inflect's gateway runs and Inflect's client is built against |
| Licence | Apache License 2.0, `LICENSE` beside these files, as at that commit (blob `f13d24c3fa482d61605d600e5ac1248799bd4107`) |

## Blob shas

`packages/scanner/tests/openshell-proto.test.ts` holds each file to these, so
an edit to a vendored file fails the suite. They are git blob shas, so anyone
can print the same value from upstream:

```bash
git hash-object openshell.proto
curl -sL https://raw.githubusercontent.com/ai-openshell/openshell/152c59d3178039e3fbb4a5595f9fff7216a6be92/proto/openshell.proto | git hash-object --stdin
```

| Blob sha | File | Package |
| --- | --- | --- |
| `c01e88daf30ee9a569d99d3e61113f47c1bcc762` | `openshell.proto` | `openshell.v1` |
| `491cc73f12de8533094d526b7ac3bdf69e4f3d88` | `sandbox.proto` | `openshell.sandbox.v1` |
| `7506360d672eb82853afce24ec62223414fbcc4a` | `datamodel.proto` | `openshell.datamodel.v1` |
| `a6289694c54cb32dcafc41eaa05c646a7c63e0d2` | `options.proto` | `openshell.options.v1` |
| `f13d24c3fa482d61605d600e5ac1248799bd4107` | `LICENSE` | |

## What the scanner uses of it

Only the request and response messages of the five read methods it may call
(`OPENSHELL_METHODS` in `src/http.ts`). The service declares many more, writes
among them; the client refuses any method not on that list before a byte is
sent.

## Moving to another release

Copy the four files and `LICENSE` from the new tag, update this table and the
test's shas, and run the OpenShell tests against a gateway of that release.
