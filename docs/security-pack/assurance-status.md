# Assurance status

What has been done to test scanent, and what has not. Read on 2026-11-13, at
commit `8388ff0` of `main`, and brought up to date on 2026-12-22, at 0.31.0.
This page is meant to be blunt.

## The short version

**scanent is tested and hardened in development. It is not proven in
production.**

| | Status |
|---|---|
| Run against a real estate | **On the maker's own estate only** (Inflect's). The agent scanner read Entra ID, GitHub Actions, Google Cloud, an Inflect register and one repository of source code. The integrations scanner read Entra ID and a GitHub organisation, and its findings were checked by hand. On 2026-12-10, 0.22.0 read the same estate standalone, with no register, on a separate machine. **Not at a client**, and not for Okta, Azure Key Vault, LangSmith or an MCP server |
| External penetration test | **Not done** |
| Independent code review | **Not done** |
| 72-hour soak | **Not done yet.** A 75-minute soak has been run. A 72-hour one started on 2026-12-09 on a separate machine and is still running (issue 21). The 72-hour one is required before 1.0 (owner decision, 2026-11-12) |
| Signed release | **Done, and checked only by its maker.** 0.13.2, 0.14.0, 0.15.0, 0.16.0, 0.17.0, 0.18.0, 0.18.1, 0.19.0, 0.20.0, 0.20.1, 0.21.0, 0.22.0, 0.23.0, 0.24.1, 0.25.0, 0.26.0, 0.27.0, 0.28.0, 0.29.0, 0.29.1, 0.29.2, 0.30.0 and 0.31.0 were released by the workflow, signed, with SBOMs and provenance. 0.13.2 to 0.18.1, 0.21.0, 0.22.0, 0.23.0, 0.24.1, 0.25.0, 0.26.0, 0.27.0, 0.28.0, 0.29.0, 0.29.2 and 0.30.0 were each verified once as a client would, 0.29.1 and 0.31.0 likewise except for the image signature and SBOM checks (below), 0.18.1 in two sittings (below), and 0.20.1 on a separate clean machine with rootless Podman (issue 21). Nobody else has verified one |
| Any security certification of the product | **None.** None is claimed |

Do not describe scanent to anyone as battle-tested, pilot-proven,
penetration-tested or certified. The open work is tracked in issue 21 of the
repository ("Hardening that needs people or time"), and the threat model
lists the same under ["What has not been done"](../threat-model.md#what-has-not-been-done).

## What has not been done

### One pilot, on the maker's own estate, and none at a client

On 2026-11-12 the scanner was run once against a real estate: Inflect's own,
by Inflect. No client's estate has been scanned.

| Source | What happened |
|---|---|
| Microsoft Entra ID (`entra-sp`) | Read in full: 55 rows, 4 principals |
| GitHub Actions (`cicd`) | Read in full: 27 rows, 22 principals |
| Google Cloud (`gcp-sa`) | Read in full: 10 rows, 9 principals |
| An Inflect register (`inflect-register`) | Read in full: 6 agents |
| Source code (`code`) | One repository of 7,539 source files. The first scan could not read it. After three defects were fixed (issue 24) it was read in full, and held no agent of the frameworks the scanner recognises |

What it showed:

- The four live sources were read through an egress proxy that admits six
  hosts, in 14 seconds, and `doctor` passed first (26 checks passed, none
  failed).
- The scanner this one was extracted from ran on the same estate seconds
  later. Both reported the same 40 principals, and no field of any principal
  differed between the two reports.
- The first scan of a real repository was reported incomplete, for three
  reasons no test had caught: a vendored file over the size limit, ordinary
  code counted as code that could not be resolved, and a reason given with no
  sentence and no place. Issue 24 has the detail; all three are fixed.
- Of the 40 principals, 34 are not in the register. They are CI workflows
  that hold a credential, service accounts and service principals, and the
  scanner cannot tell which of them run a model. At the time of the run each
  was reported as a shadow agent at HIGH, with a second HIGH finding for
  being below the agent bar: 73 high findings. Since then a principal that
  shows no sign of a model is reported as an unregistered automated
  identity, at MEDIUM, and is held to no bar (issue 25). The same report
  scored again gives 5 high findings and 34 medium ones.

What it does not show:

- **False positives and false negatives are not measured**, for any source.
  There is no independent inventory of that estate to count against.
  Agreement with the earlier scanner shows that the extraction changed
  nothing; both could miss the same thing.
- One false positive has since been found by use rather than by
  measurement (issue 33). An Agent SDK agent set to
  `permissionMode: "dontAsk"` was reported as able to call every tool of
  its MCP server, when the SDK lets it call only the one tool its
  `allowedTools` approves. Its consumer raised one HIGH finding on it. The
  `code` source now narrows such an agent's tools to what `allowedTools`
  approves, under the conditions `docs/scanner.md` states.
- It was the maker's estate, read by the maker. It says nothing about a
  client's directory, its size, its proxy or its approval process.

On 2026-12-10, 0.22.0 read the same organisation again (issue 21), this time
standalone: no Inflect register, on a separate machine, under rootless Podman,
with the image checked by its signature first. `doctor` passed 35 checks with
none failed, and five sources were read in full: Entra ID (`entra-sp`), Google
Cloud (`gcp-sa`), GitHub Actions (`cicd`), and the integrations scanner's Entra
ID and GitHub organisation. It reported 66 identities, and wrote an
`inventory-starter.csv` with one row for each. The same limits apply: the
maker's own estate, and nothing measured against an independent inventory.
- An agent built directly on a model provider's SDK was not recognised by the
  `code` source when that scan was made. That estate's own agents are built
  that way: they were found through its register, not in its code. The `code`
  source has since been taught to read a model call that is given tools on
  the Anthropic, OpenAI, Gemini and Bedrock SDKs. That recognition is tested
  against fixtures written from the SDKs' own type definitions and source,
  and against one later copy of that estate's repository (7,555 source
  files), where it found the one call the estate's agents run through and
  could not resolve the request that call is given, which another file
  builds. It has not been run against a client's code.
- Okta, Azure Key Vault, LangSmith and MCP servers were not part of it. Each
  is still tested only against an imitation of the provider's API, written
  from the provider's documentation.
- A provider whose real behaviour differs from its documentation would not be
  caught by any test here.
- One such difference is already suspected and unconfirmed. Okta's
  documentation says a Read-only Administrator sees only its own API tokens.
  If so, a scan misses other users' tokens and still reports the Okta source
  as complete (threat model, residual risk 3; issue 16).
- A second Okta question is also unconfirmed. The scanner asks for Okta's
  applications listing whole, with no field selection. Whether that listing
  carries an application's client secret for a Read-only Administrator has
  not been checked against a live organisation. A test holds that a secret
  planted in the listing is dropped and not reported
  (`packages/scanner/tests/okta-source.test.ts`); no test can show what a
  real Okta sends.
- The scale figures in `docs/scanner.md` ("Limits and scale") were measured
  with imitations in place of the network. They are the scanner's own cost,
  not a measurement on a real estate.
- Proxy support relies on Node's own handling of `HTTPS_PROXY`. The pilot
  ran through an egress proxy of the scanner's own kind. Since 2026-12-13 CI
  also runs every image through two third-party proxies
  (`deploy/proxy-smoke.sh`): Squid demanding Basic authentication, and
  mitmproxy inspecting TLS with its authority given in `NODE_EXTRA_CA_CERTS`,
  each with its refusal. No client's own proxy has been tried, and other
  authentication schemes (NTLM, Kerberos) are not supported by Node's
  handling at all.
- The chart's two DNS value sets (NodeLocal DNSCache, OpenShift's DNS) are
  probed on kind since 2026-12-13 (`deploy/kind-dns-test.sh`), under the
  policy kind's own network plugin enforces. NodeLocal DNSCache is its own
  DaemonSet; OpenShift is a stand-in, CoreDNS with the operator's label in
  `openshift-dns`. Running them corrected two documented value sets: the
  OpenShift one needs `k8s-app: null`, and NodeLocal DNSCache in its
  iptables mode needs the kube-dns Service address beside 169.254.20.10. No
  client's cluster and no OpenShift cluster has been tried.

The integrations scanner was run on the same estate on 2026-11-14, from
0.16.0, on the production machine: Microsoft Entra ID and one GitHub
organisation, each read in full, 9 applications (4 and 5). Its report was
posted to Inflect and ingested there. The owner then checked every finding
on the 9 by hand against Entra and GitHub, and every application in both
against the report:

- **No false positive and no false negative**: every finding was right, and
  no application was missed.
- It was the maker's estate, checked by the maker, and small. It says
  nothing about a directory of thousands of applications.
- Sign-in activity was not read (`readSignInActivity` off), so the unused
  finding was not concluded for any application. Okta was not read.

### No external penetration test, no independent review

An internal adversarial review was carried out during hardening. Issue 20
records that it raised 35 findings, that 34 were fixed, and the follow-ups
that remain open. That review was done by the same team that wrote the code.
It is not an independent test and must not be presented as one.

### No long soak

`scripts/soak.js` exists, and a bounded schedule test runs with the unit
tests. The 72-hour scheduled run has not been done. The owner decided on
2026-11-12 that it is required before 1.0, and that a 0.x release needs a
soak of at least one hour.

The longest run so far: a 75-minute soak was run on 2026-11-13 at commit `7437554`: 75 scans, one a minute, none failed and none started late (the latest by 64 ms), and resident memory was 110 MiB after the first scan and 110 MiB after the last. It soaks the `code` source and the file
output only, and reaches no network.

### Signed releases, checked only by their maker

0.13.2, released on 2026-11-13, was the first complete release; 0.14.0,
0.15.0, 0.16.0, 0.17.0, 0.18.0, 0.18.1, 0.19.0, 0.20.0, 0.20.1, 0.21.0, 0.22.0,
0.23.0, 0.24.1, 0.25.0, 0.26.0, 0.27.0, 0.28.0, 0.29.0, 0.29.1, 0.29.2, 0.30.0 and 0.31.0 followed the same way; for
0.29.1 and 0.31.0 the image signatures and their SBOM attestations are not yet
checked from outside the release workflow
([0.29.1](../releases/0.29.1.md#released-and-verified),
[0.31.0](../releases/0.31.0.md#released-and-verified)). Only their maker has checked them as
a client would. The first complete release is 0.13.2
(https://github.com/RodnaPamet/scanent/releases/tag/v0.13.2). Its tag was made
by `.github/workflows/auto-release.yml` and every job of the release workflow
passed. Two tags before it were cut from the same scanner code and stopped
part way, and a version is never released twice:

- `v0.13.0` published nothing: the image push failed (the registry refused
  layers mounted from another organisation's image). The images are now
  pushed with `skopeo` from the tested archives.
- `v0.13.1` pushed and signed its images, then failed to publish the
  contract package (npm read the tarball's path as a GitHub shorthand). It
  has no contract package and no GitHub release.

`v0.24.0` stopped part way too. Its publishing job pushed both images and the
manifest, then read the tags back before the registry answered for them, and
failed before signing anything. It has no signature, no contract package and
no GitHub release, and the release workflow refuses a version that is already
in the registry, so the same code was released as 0.24.1. The registry still
holds the unsigned 0.24.0 images; `cosign verify` finds no signature on them.
The publishing job now pushes the manifest by digest and waits for the
registry to answer before it reads anything back (pull request 111).

What was checked on 0.13.2 as a client would, from outside GitHub Actions,
on 2026-11-13, with `cosign` 3.1.4 and the commands of
[Verify a release](../verify-a-release.md):

- The image was read from the registry with no login, under `0.13.2` and
  `0.13`, and no `latest` tag exists.
- `cosign verify` passed, with the documented identity, for the tag and for
  the amd64 and arm64 images by digest; `cosign verify-attestation --type
  cyclonedx` returned an SBOM for each (1,307 and 1,306 components).
- The ten release files are attached; the bundle matched its SHA-256, and
  `cosign verify-blob` passed for its signed list of checksums.
- `gh attestation verify` passed for the bundle and the image manifest, and
  named `release.yml` at `refs/tags/v0.13.2`.
- Unpacked, `verify.sh` passed with networking off given a trusted root file,
  `load.sh` loaded both images, and the loaded image ran with
  `--network none`.
- The contract package's publish step reported
  `+ @rodnapamet/scanent-contract@0.13.2`. Installing it was not tried from
  outside: that needs a token with read access to GitHub Packages.

0.14.0 (2026-11-13) was checked the same way the same day: no-login pull and
no `latest` tag; tag and per-architecture signatures; an SBOM attestation for
each architecture (1,345 and 1,344 components); ten release files; the
bundle's checksum and signed list; `verify.sh` with networking off given a
trusted root file; and the bundle's provenance.

Before the first tag, the release workflow was run by hand, which signs and
publishes nothing: twice on
  2026-11-12, where the first run failed at the SBOM step and the second
  passed, and once on 2026-11-13 at commit `8388ff0`, which passed
  (https://github.com/RodnaPamet/scanent/actions/runs/43356838356). Such a run builds
  and smoke-tests the image on amd64 and on arm64, makes a Syft SBOM of each,
  builds the air-gapped bundle, loads it and scans with what it loaded, and
  packs the contract package. Before the first of them, the arm64 image had
  never been started and no SBOM had been made by the pipeline.

The image is public (owner decision, 2026-11-12, issue 19): the organisation
first had to allow public packages, then the package was made public by hand
after 0.13.1 created it.

What was checked on 0.18.1 as a client would, from outside GitHub Actions, on
2026-11-26. The machine had no `cosign` and no container runtime, so this is a
part of the list, not all of it:

- The image was read from the registry with no login, under `0.18.1`; it
  resolves to the index digest the release signed
  (`sha256:90e5d89f8b67fd9b096447babce9bafee020c50cae5c51a3fb2d418725e8bc44`),
  and no `latest` tag exists.
- `gh attestation verify` passed for the index and for the amd64 and arm64
  images by digest, for the bundle, and for each of the four provenance files
  against its own subject, each naming `release.yml` at `refs/tags/v0.18.1`.
  Each provenance file holds one attestation.
- The release has its twelve files (the ten of the checklist, the contract
  package and its checksum); the bundle and the contract package matched their
  SHA-256, and the bundle's 40 files matched its `SHA256SUMS`.
- Both SBOMs list `zod`, `js-yaml` and `typescript`, and `libzstd1` at
  `1.5.7+dfsg-1+deb13u1`, the version that fixes CVE-2026-124851; the
  published amd64 image's own package record says the same.

The rest was checked on 2026-12-03, from outside GitHub Actions, with `cosign`
3.1.6 built from source through the Go module proxy (each module checked
against `sum.golang.org`), and the commands of
[Verify a release](../verify-a-release.md):

- `cosign verify` passed, with the documented identity, for the tag (it names
  the index digest above) and for the amd64
  (`sha256:6526271da57b0a860e30593dbf25a2438a66c1f3f22aba22301a052927355f0c`)
  and arm64
  (`sha256:0f4a827e766f557eb0648abb120fca2b0fc725546e33795245ddbc745e6adfd5`)
  images by digest. The same call naming `refs/tags/v0.18.0` failed.
- `cosign verify-attestation --type cyclonedx` returned an SBOM for each
  architecture (1,345 and 1,344 components), each naming its own image's
  digest, each with `libzstd1` at `1.5.7+dfsg-1+deb13u1`.
- The bundle matched its SHA-256, and `cosign verify-blob` passed for its
  signed list of checksums; the same list with one line added failed. The
  list inside the bundle is byte for byte the one attached to the release.
- Unpacked, with networking off (`unshare -n`) and an empty home directory,
  `verify.sh` refused the signature with no root of trust to hand, and passed
  given `SCANENT_TRUSTED_ROOT` (the `trusted_root.json` `cosign` had cached
  while online): 40 files, two SBOMs, the signature for `refs/tags/v0.18.1`.
  `load.sh` passed the same way and loaded the amd64 image.
- Pulled by the index digest, the image ran `help` with `--network none`,
  `--read-only` and `--cap-drop ALL`, and printed the command list.

### Repository settings

Read from GitHub's API on 2026-12-09 (all of them were off on 2026-11-12):

- **Private vulnerability reporting is on.** [SECURITY.md](../../SECURITY.md)
  directs reports to it.
- **Secret scanning and push protection are on.** A push containing a
  recognised credential is refused.
- **`main` is protected by a ruleset**, in place since 2026-11-27. A change
  arrives by pull request, six CI checks are required (the build and tests,
  the image, the prober image, the Helm chart, the chart installed on kind,
  and CodeQL), and force-pushes and deletion are refused. Nobody can bypass
  it.
- **Release tags (`v*`) are protected by a second ruleset.** A tag can be
  created but never moved, force-pushed or deleted, so the tag a release
  was built from stays the one that names it. Creation stays open because
  the release tag is made by a workflow.

`docs/release-checklist.md` requires all of these before a release.
Residual risk 8 of the threat model (the release identity) rests on them.

### Vulnerabilities the image gates are told to ignore

Both image gates (Trivy and Grype) block on fixed vulnerabilities of high
severity and above. Since 2026-12-04 they may be told to ignore one, but only
through `.trivyignore.yaml` and its twin `.grype.yaml`. A test
(`packages/scanner/tests/deploy-templates.test.ts`) holds both files:

- every entry has a reason and an expiry at most 31 days ahead;
- an expired entry fails CI;
- every Grype rule is pinned to one package at one version, and is the twin of a
  dated Trivy entry.

In force now: two, both in the distroless base's `libc6` 2.41-12+deb13u5,
from 2026-12-09 to 2027-01-20 at the latest: CVE-2026-136270 (glibc's
`OUTPUT_CHARSET` not sanitized; High for Trivy) and CVE-2026-84243 (High for
Grype). Debian fixed both in 2.41-12+deb13u6; no distroless
`nodejs24-debian13` build carried it on 2026-12-09, or on 2026-12-21. The image runs as a
non-root user and holds no setuid or setgid program. Owner decision of
2026-12-09: a dated exemption rather than a wait, first to 2026-12-23. Owner
decision of 2026-12-22: extended to 2027-01-20. Both go with the base bump that
fixes them.

From 2026-12-04 to 2026-12-07 nine High OpenSSL CVEs in the distroless base's
`libssl3t64` 3.5.9-1~deb13u1 were exempted (CVE-2026-107494, CVE-2026-124709,
CVE-2026-95692, CVE-2026-107496, CVE-2026-121482, CVE-2026-84786,
CVE-2026-95691, CVE-2026-88823, CVE-2026-107493): Debian had fixed them in
3.5.10-1~deb13u1, and no distroless `nodejs24-debian13` build carried it. A
weekly check found the patched base on 2026-12-07; both images moved to it and
the entries were removed.

For libzstd1 (#51) and for 0.17.0's libc6 the owner chose to wait for the
patched base instead. Neither left an exemption.

### Static analysis findings dismissed

CodeQL alerts are dismissed only with a reason a reader can check. GitHub's
Security tab (Code scanning, closed alerts) holds each dismissal itself, with
who made it, when and the comment; this list keeps the reasoning with the code.

- **Alert 49, `js/file-access-to-http` ("File data in outbound network
  request"), `scripts/build-portable-zip.js`, the download in `nodeArchive`.**
  The portable-zip builder downloads Node.js from
  `https://nodejs.org/dist/v<version>/<archive>`, and the version and archive
  name come from `deploy/portable/node.json`, a file, which is what the rule
  flags. The host is fixed, and `readNodePin` refuses a version that is not
  `x.y.z` and an archive name that is not exactly the one that version
  implies, so nothing else read from a file can reach the request. The
  downloaded archive is then held to the SHA-256 the pin gives. Dismissed as
  "Won't fix" by the owner on 2026-12-12.
- **Alert 48**, the same finding at the same download in the Windows-only
  builder that `scripts/build-portable-zip.js` replaced (#120). That builder
  no longer exists, so the alert is expected to have closed as fixed; this
  page was written without reading it.

### Other things that have never run, or have run by hand only

- The long-test workflow (`.github/workflows/long-tests.yml`: the fuzzing and
  scale tests with their large budgets) has run twice, by hand, on 2026-11-12
  and on 2026-11-13 at commit `8388ff0`, and passed both times
  (https://github.com/RodnaPamet/scanent/actions/runs/43356834306). Two runs
  with one seed are what that shows.
- Under rootless Podman, CI runs the image's smoke test without its last
  step (the egress overlay), because that step needs Compose.
- The Windows zip has run only on GitHub's `windows-latest` runner, in CI
  (`windows-zip-run` in `.github/workflows/ci.yml`: set-up, `doctor`,
  `assess` and `verify` through `scanent.cmd`, results compared with the same
  scan on Linux, and the launcher's refusal of a folder Everyone can change).
  It has not run on a client's computer, under any endpoint-protection
  product, on a locked-down workstation, or against any live source. That job
  is a required check on `main` from 2026-12-12. The first release to carry the zip is 0.25.0;
  its maker verified that release's zip as a client would (its checksum, its
  keyless signature and its provenance), and unpacked it, on Linux only.
- The Linux x64, Linux arm64 and macOS zips have run only on the maker's
  Linux machine and on GitHub's `ubuntu-latest`, `ubuntu-24.04-arm` and
  `macos-latest` runners, in CI (`portable-zip-run`: set-up, `doctor`,
  `assess`, `verify` and `share` through `./scanent`, results compared with
  the same scan on Linux x64, the launcher's refusal of a folder others can
  change, and, on macOS, a run with the "downloaded from the internet" mark
  set). They have not run on a client's computer, under any
  endpoint-protection product, on musl, or against any live source. Those
  jobs, and the comparison of the zip's `app/` with the image's, are
  required checks on `main` from 2026-12-12. The first release to carry them is 0.26.0;
  its maker verified each of that release's zips as a client would (its
  checksum, its keyless signature, its provenance and its SBOM), and
  unpacked and ran the Linux x64 one, on Linux only.
- The launcher zip's scripts have run on the maker's Linux machine under
  Docker as root, and on GitHub's `ubuntu-latest` and `ubuntu-24.04` runners
  in CI under Docker and rootless Podman (`deploy/launcher/ci-run.sh` in the
  `image` and `image-podman` jobs: set-up, `doctor`, `assess` and `verify`
  through `scanent.sh` and, under `pwsh`, `scanent.ps1`, and the refusal of a
  configuration naming a folder the computer lacks). `scanent.ps1` has not run
  on Windows, nor either script on macOS, under SELinux enforcing, under
  rootless Docker, or on a client's computer. The first release to carry the
  zip is 0.26.0; its maker verified that release's launcher zip as a client
  would (its checksum, its keyless signature and its provenance), checked
  that both scripts name the image digest the maker verified with cosign,
  and ran `scanent.sh` from it, with cosign installed, against the published
  image (set-up, `hosts`, `assess` and `verify`), under Docker as root.
- The Agent 365 sources (`agent365`, `entra-agent-id`) have run only against a
  fake of Microsoft Graph that answers as Microsoft's documentation says. No
  tenant with a Microsoft Agent 365 licence, and no live directory holding an
  agent identity, has been read; the identity listing is on Graph's beta
  endpoint, which Microsoft may change.
- The OpenShell gateway source has run against an in-process gRPC server
  (`packages/scanner/tests/openshell-grpc.test.ts`), and against upstream's
  own gateway binary, release v0.1.10, on the maker's machine and on
  GitHub's `ubuntu-latest` runner (`deploy/openshell-gateway-test.sh`, the
  `openshell-gateway` job in `.github/workflows/ci.yml`, not a required
  check): one sandbox, its policy in force, the scanner's certificate making
  declared reads only, and a certificate from another CA refused. No
  client's gateway, and no gateway of another release, has been read.
- CodeQL and Scorecard have each run and finished. CodeQL's findings have
  been reviewed only where
  [Static analysis findings dismissed](#static-analysis-findings-dismissed)
  lists them, Scorecard's not at all, and no Scorecard score is claimed.

## What has been done

All of the following is in the repository and can be re-run.

### On every push and pull request (CI)

On 2026-11-13 every job below passed on `main` at commit `8388ff0`:

| Job | What it does |
|---|---|
| Lint, type-check, build, test, on Node 24 | Lint, type-check, build and the unit and property tests (Node 22 was dropped in 0.20.0: ML-DSA-65 needs Node 24.7). The tests run under an 80% coverage gate, followed by the reproducible-build check. `npm audit` of production dependencies (moderate and above) and the licence allowlist are steps of the same job |
| Image | Builds the image; runs the 11-step smoke test (`deploy/smoke.sh`) against it under Docker, then the scan through two third-party forward proxies (`deploy/proxy-smoke.sh`); scans it with Trivy and with Grype |
| Image, under rootless Podman | Builds and runs the smoke test as a non-root user, without the egress-overlay step |
| Helm chart | Lints and renders the chart with each of its value sets |
| Helm chart, installed on kind | Installs the chart on a throwaway cluster, runs one scan, reads the result back, and probes the NetworkPolicy (`deploy/kind-test.sh`); then probes the NodeLocal DNSCache and OpenShift DNS value sets under the policy (`deploy/kind-dns-test.sh`) |
| CodeQL | Static analysis of the TypeScript |
| Scorecard | OpenSSF Scorecard analysis |

The pipeline in this form first ran on GitHub on 2026-11-12. That first run
found two real defects, both fixed in `7836ef9`: the scanner's view of
which hosts bypass a proxy disagreed with Node 24, and the documented Podman
command worked only for a user whose id is 1000. That is one day of CI
history, not a track record.

### What the tests cover

Each is described, with the file that holds it, in [Controls](controls.md)
and the [threat model](../threat-model.md).

- **Read-only proof.** Every source and every preflight is run against a
  recorder; a request that is not declared, or a declared request that
  nothing makes, fails. Two parts of the declaration are outside that check:
  the five OpenShell gateway calls, which go over gRPC and are held by a test
  that runs a gRPC server of its own, and the egress proof's probes, which
  have a test of their own.
- **Secret canaries.** Secret-shaped values are planted in provider responses
  and in outputs; the tests fail if one reaches a report, a file or the
  process's output.
- **Request forgery.** Tables of address spellings, redirects and next-page
  links; DNS answers that change between check and use.
- **Fuzzing**, with a short budget in every run: provider responses, operator
  inputs, and the code readers.
- **A hostile repository.** Links, pipes, oversized files, deep nesting, files
  that change during the read.
- **Partial failure.** Rate limits, outages and expired credentials, per
  source: none makes a finding disappear.
- **Scale**, at 500 agents in every run.
- **Compatibility.** Files written by an earlier commit of the code
  (`190f3fb`, the earlier unreleased version 0.12.0) are read by the current
  code, with one exception: its two inventory files are
  `scanent-inventory/1`, which the current code refuses with a message
  saying what changed. The released versions are compared with through the
  directories that follow. A second directory, `0.13.0`, holds what the code of the first release wrote (commit
  `8388ff0`), so that the version after it is tested against it. A third,
  `0.15.0`, holds what the code tagged `v0.15.0` wrote (commit `dedb214`).
  A fourth, `0.17.0`, holds what the code of 0.17.0 wrote, made from the
  commit that raises the version, a fifth, `0.18.0`, the same for 0.18.0, a
  sixth, `0.18.1`, the same for 0.18.1, a seventh, `0.19.0`, the same for
  0.19.0, an eighth, `0.20.0`, the same for 0.20.0,
  a ninth, `0.20.1`, the same for 0.20.1, a tenth, `0.21.0`, the same for
  0.21.0, an eleventh, `0.22.0`, the same for 0.22.0, a twelfth,
  `0.23.0`, the same for 0.23.0, a thirteenth, `0.24.0`, the same for
  0.24.0, which was tagged and never released, a fourteenth, `0.24.1`,
  the same for 0.24.1, a fifteenth, `0.25.0`, the same for 0.25.0, a
  sixteenth, `0.26.0`, the same for 0.26.0, a seventeenth, `0.27.0`,
  the same for 0.27.0, an eighteenth, `0.28.0`, the same for 0.28.0,
  a nineteenth, `0.29.0`, the same for 0.29.0, a twentieth,
  `0.29.1`, the same for 0.29.1, a twenty-first, `0.29.2`, the same
  for 0.29.2, a twenty-second, `0.30.0`, the same for 0.30.0, and a
  twenty-third, `0.31.0`, the same for 0.31.0.
  0.14.0 and 0.16.0 have none: none was made at their release.
- **The deployment templates.** Compose, the chart, the air-gapped bundle's
  scripts (against stand-ins for the container runtime and `cosign`).
- **The documents.** Several pages are generated from the code or checked
  against it, this pack included.

### What a test here cannot show

- That a real provider answers as its documentation says.
- That the scanner finds every agent in a real estate, or reports none that
  is not there.
- That a determined attacker with time cannot find a way through. Tests show
  the presence of the defences they were written for.

## What to do with this

- **For a first engagement:** treat it as the pilot it is. Check results by
  hand against what the client knows, record every mismatch, and run with the
  narrowest read-only grants in [Access the scanner needs](../access.md).
  The [run-book](../engagement/run-book.md) has the steps.
- **For a security review:** the controls are real and testable, and
  [Controls](controls.md) names the test for each. The evidence that is
  missing is operational and independent, and this page lists it.
- **Before calling it production-ready:** the items under "What has not been
  done" need to be closed, and this page updated with the date and the
  evidence for each.
