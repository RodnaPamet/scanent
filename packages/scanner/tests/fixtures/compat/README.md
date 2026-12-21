# Compatibility fixtures

One directory per version; from the first release on, one per released
version. No version has been released yet. Each holds what that version wrote and
read, made once from a checkout of that version, and never changed afterwards.
`../../compat.test.ts` reads every directory here with the current code.

| File | What it is |
|---|---|
| `out/latest.json`, `out/runs/<scanId>/` | One run of the offline example (`examples/code-only`, with its inventory), as `scan --dry-run --out` wrote it: the six files |
| `public-key.txt` | The raw public key of the key that run was signed with. The private key was discarded |
| `doctor.json` | `doctor --json` for the same configuration. The directory names in its text were replaced by `/srv/scanent` after the fact; nothing else was |
| `inventory.example.json`, `inventory.example.csv` | The example inventory, and the same rows as CSV. That version scored both the same. A later version may have retired the schema they are written in; it then refuses both and says what changed, and the test holds it to that |
| `configs/` | Every example configuration and answers file of that version (`deploy/examples`, `examples/code-only`) |

`0.12.0` was made from commit `190f3fb`, a commit of that earlier,
unreleased version: the last one before the results file
gained `toolEvidenceSources`. It is the proof that the member is an addition.

Its inventory is `scanent-inventory/1`, which the current code refuses:
`scanent-inventory/2` took the axis names, their values and the risk tiers of
Inflect's agent register. No version was released with `/1`, so the files are
kept as what that commit read and are not converted. The comparison of that
commit's run with a run by the current code uses the current example inventory
(`examples/code-only/inventory.example.json`), which declares the same agents.

`0.13.0` was made from commit `8388ff0`, whose code is the code of the first
release: the commits after it change documents and this directory.
Its results carry what 0.12.0's do not: `toolEvidenceSources` and
`modelSigns` on each agent, and `estate.unregisteredIdentities`. Its
inventory is `scanent-inventory/2`.

`0.15.0` was made from commit `dedb214`, the commit tagged `v0.15.0`. Its
run has a seventh file, `report.pdf`, and its doctor report a member 0.13.0's
does not, `scanners`, the checks grouped by scanner. Its `configs/` hold the
integrations examples as well. `0.14.0` has no directory: none was made at
its release.

`0.17.0` was made from the commit that raises the version to 0.17.0. Its
scanner code is the code of the release: the commit changes the version, the
generated pages, this directory and the release notes. The offline example
holds an agent skill, which the `code` source reads for the agent-surface rules,
so its run has nine files: 0.15.0's seven, the signed agent-rules report
(`report.agent-rules.signed.json`, `scanent-agent-rules/1`) and
`agent-rule-findings.csv`. Its `results.json` carries the `agentRules` section. `0.16.0` has no directory: none was made at its
release. There is no `0.16.1`: it was prepared and never released, and its fix
ships in 0.17.0.

`0.18.0` was made from the commit that raises the version to 0.18.0. Nothing
the scanner reads or writes changed from 0.17.0: its run has the same nine
files, and only the version and the manifest hash in them moved. The release
is the contract package's, which gains the probes contract.

`0.18.1` was made from the commit that raises the version to 0.18.1. Nothing
the scanner reads or writes changed from 0.18.0: its run has the same nine
files, and only the version and the manifest hash in them moved. The release
moves the image's runtime base to a distroless build with a patched `libzstd1`.

`0.19.0` was made from the commit that raises the version to 0.19.0. Nothing
the scanner reads or writes changed from 0.18.1: its run has the same nine
files, and only the version and the manifest hash in them moved. The release
is the contract package's, which gains `scanent-probes/2`.

`0.20.0` was made from the commit that raises the version to 0.20.0, with an
Ed25519 key alone, the key `scanent keygen` makes by default. Its run has the
same nine files as 0.19.0's, and only the version and the manifest hash in them
moved: with that key, 0.20.0 writes what 0.19.0 wrote. The release adds the
hybrid ids, signed with Ed25519 and ML-DSA-65 when the key file also holds an
ML-DSA-65 key; no fixture holds one, because the test verifies each run with
the one key in `public-key.txt`.

`0.20.1` was made from the commit that raises the version to 0.20.1, with an
Ed25519 key alone, as 0.20.0's was. Nothing the scanner reads or writes changed
from 0.20.0: its run has the same nine files, and only the version and the
manifest hash in them moved. The release moves the image's runtime base to a
distroless build with a patched `libssl3t64`.

`0.21.0` was made from the commit that raises the version to 0.21.0, with an
Ed25519 key alone, as 0.20.1's was. Its run has the same nine files as
0.20.1's, and only the version and the manifest hash in them moved: the
requests 0.21.0 adds are `doctor`'s write checks, which a scan never sends.
Its doctor report has the same members; the offline example's `code` source
has no write check of its own, so its checks are 0.20.1's.

`0.22.0` was made from the commit that raises the version to 0.22.0, with an
Ed25519 key alone, as 0.21.0's was. Its run has ten files: 0.21.0's nine and
`inventory-starter.csv`, the rows an operator starts an inventory from. The
offline example's one agent is declared by its inventory, so the starter holds
the header alone. Its `results.json` and `agents.csv` may carry an agent's
`observedName`; the offline example's `code` source observes none, so the
member is absent there, as in every earlier version. Its doctor report is
0.21.0's, with the version and the manifest hash moved.

`0.23.0` was made from the commit that raises the version to 0.23.0, with an
Ed25519 key alone, as 0.22.0's was. Nothing the scanner reads or writes in a
run changed from 0.22.0: its run has the same ten files, and only the version
and the manifest hash in them moved. Its doctor report is 0.22.0's, with the
version and the manifest hash moved. The release adds commands that read no
source of their own (`verify`, `share`, `assess`) and the draft set-up's
access pack, none of which changes what a run writes.

`0.24.0` was made from the commit that raises the version to 0.24.0, with an
Ed25519 key alone, as 0.23.0's was. Its run has the same ten files.
`inventory-starter.csv` has a `summary` column, which the offline example
leaves empty because its one agent is in the inventory. Each agent in
`results.json` may carry `observedSummary`, though the offline example's `code`
source writes none. Its doctor report is 0.23.0's, with the version and the
manifest hash moved.

`0.24.1` was made from the commit that raises the version to 0.24.1, with an
Ed25519 key alone, as 0.24.0's was. Nothing the scanner reads or writes changed
from 0.24.0: its run has the same ten files, and only the version and the
manifest hash in them moved. Its `report.pdf` is written by pdfkit 0.21.0. Its
doctor report is 0.24.0's, with the version, the manifest hash and the key
moved. 0.24.0 was tagged and never released; its directory is kept, because the
run in it is what that code wrote.

`0.25.0` was made from the commit that raises the version to 0.25.0, with an
Ed25519 key alone, as 0.24.1's was. Nothing the scanner reads or writes on
Linux changed from 0.24.1: its run has the same ten files, and only the
version and the manifest hash in them moved. Its doctor report is 0.24.1's,
with the version, the manifest hash and the key moved. The release adds the
Windows zip, which runs the same code.

`0.26.0` was made from the commit that raises the version to 0.26.0, with an
Ed25519 key alone, as 0.25.0's was. Nothing a scan reads or writes changed
from 0.25.0: its run has the same ten files, and only the version and the
manifest hash in them moved. Its doctor report is 0.25.0's, with the version,
the manifest hash and the key moved. The release adds the Linux and macOS
zips and the launcher zip, and the scanner gains `scanent mounts`, which
writes nothing.

`0.27.0` was made from the commit that raises the version to 0.27.0, with an
Ed25519 key alone, as 0.26.0's was. Its run has the same ten files as
0.26.0's. In `results.json` the nine H4 and H5 criteria now name the Inflect
register as their reader and say it is not configured (`READER_NOT_CONFIGURED`),
where 0.26.0's said no source reads them (`NO_READER`); nothing else moved but
the version and the manifest hash. Its doctor report is 0.26.0's, with the
version, the manifest hash and the key moved.

`0.28.0` was made from the commit that raises the version to 0.28.0, with an
Ed25519 key alone, as 0.27.0's was. Nothing the offline example's scan reads
or writes changed from 0.27.0: its run has the same ten files, and only the
version and the manifest hash in them moved. The release labels an
integrations row from a list of applications a vendor publishes to run its
AI, and the offline example reads no integrations source, so its files carry
no such row. Its doctor report is 0.27.0's, with the version, the manifest
hash and the key moved.

`0.29.0` was made from the commit that raises the version to 0.29.0, with an
Ed25519 key alone, as 0.28.0's was. Nothing the offline example's scan reads
or writes changed from 0.28.0: its run has the same ten files, its report is
still `inflect-agent-harness/4`, and only the version and the manifest hash
in them moved. The release adds the `agent365` and `entra-agent-id` sources,
whose reports are `/6`; the offline example reads neither. Its `configs/`
hold the `everything` example with both sources, so this version's
configuration naming them is read by every later one. Its doctor report is
0.28.0's, with the version, the manifest hash and the key moved.

`0.29.1` was made from the commit that raises the version to 0.29.1, with an
Ed25519 key alone, as 0.29.0's was. Nothing the scanner reads or writes
changed from 0.29.0: its run has the same ten files, and only the version and
the manifest hash in them moved. The release puts the client guide in the
Windows zip and moves the image to Node 24.24.0. Its doctor report is
0.29.0's, with the version, the manifest hash and the key moved.

`0.29.2` was made from the commit that raises the version to 0.29.2, with an
Ed25519 key alone, as 0.29.1's was. Nothing the scanner reads or writes
changed from 0.29.1: its run has the same ten files, and only the version and
the manifest hash in them moved. The release makes the command line exit only
once stdout and stderr have flushed, so a report printed to a pipe is no longer
cut at 64 KiB. Its doctor report is 0.29.1's, with the version, the manifest
hash and the key moved.

`0.30.0` was made from the commit that raises the version to 0.30.0, with an
Ed25519 key alone, as 0.29.2's was. Nothing the offline example reads or
writes changed from 0.29.2: its run has the same ten files, and only the
version and the manifest hash in them moved. The release adds the OpenShell
gateway source, read over gRPC with mutual TLS, and lets the egress proxy
admit a declared `host:port`; the example names neither. Its doctor report is
0.29.2's, with the version, the manifest hash and the key moved.

`0.31.0` was made from the commit that raises the version to 0.31.0, with an
Ed25519 key alone, as 0.30.0's was. Nothing the scanner reads or writes
changed from 0.30.0: its run has the same ten files, and only the version and
the manifest hash in them moved. The release publishes the prober's image,
which is no scanner. Its doctor report is 0.30.0's, with the version, the
manifest hash and the key moved.

A release adds a directory. None is removed while that version is supported
(`docs/release-checklist.md`).
