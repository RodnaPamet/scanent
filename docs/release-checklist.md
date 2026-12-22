# Release checklist

What is done before a release's tag is made, at the tag, and after it. A
release happens when the version in the code changes (owner decision,
2026-11-13): a session raises `SCANNER_VERSION` and writes the release notes,
and once CI is green on `main`, `.github/workflows/auto-release.yml` tags that
commit `v<MAJOR>.<MINOR>.<PATCH>` and starts `.github/workflows/release.yml` on
the tag, which does the rest. Nobody signs or pushes a tag by hand. The lines
before the tag are what the session raising the version checks; the person's
steps left are the repository settings below and, after the first release that
publishes an image, making that image public.

**0.13.2 is the first complete release** (2026-11-13). `v0.13.0` and
`v0.13.1` were tagged and stopped part way; their notes in `docs/releases/`
say why.

## Settings that must be on

Once, and again whenever the repository's settings change. Each is under the
repository's **Settings**.

- [ ] **Private vulnerability reporting** is enabled (Code security). `SECURITY.md`
      sends reporters there; with it off, the link leads nowhere.
- [ ] **Secret scanning** and **push protection** are enabled (Code security).
- [ ] **Dependabot alerts** and **security updates** are enabled.
      `.github/dependabot.yml` already proposes version updates.
- [ ] **Branch protection on `main`**: pull requests required, the CI jobs
      required (`checks` on Node 24, `image`, `image-probe`,
      `chart`, `chart-install`, CodeQL), no force push, no deletion.
      `image-probe` ("Image (prober, not published)") is required by owner
      decision of 2026-11-24: a change that breaks the prober's image does
      not merge. The job itself publishes nothing; from 0.31.0 a release
      does. The name is the one the ruleset requires, so rename both together.
- [ ] **Tag protection** (a ruleset on `v*`, made on 2026-11-27): it
      restricts updates and deletions, so a version tag cannot be moved or
      deleted. It does **not** restrict creation, and its bypass list is
      empty (owner decision, 2026-11-27): `auto-release.yml` pushes the tag
      with the workflow's `GITHUB_TOKEN`, a repository ruleset offers no
      GitHub Actions actor to bypass, and a ruleset that refused the push
      would stop every release. The signing identity of a release is "the
      release workflow at this tag", so whoever can create a `v*` tag (anyone
      with write access, or a workflow of this repository holding
      `contents: write`) can make a signed release of a commit on `main` that
      has release notes; the `gates` job holds the commit to both.
- [ ] **Actions**: workflow permissions default to read-only; "Allow GitHub
      Actions to create and approve pull requests" is off.
- [ ] **The organisation lets its packages be public**: the organisation's
      Settings, **Packages**, "Package Creation", with **Public** enabled.
- [ ] **The image's package** `ghcr.io/rodnapamet/scanent` is **public**, and
      is linked to this repository. It does not exist before the first
      release: GitHub creates a package when it is first pushed, and creates
      it private. "After the tag" has the step that makes it public, once. At
      every later release, check that it still is.
- [ ] **The prober's package** `ghcr.io/rodnapamet/scanent-probe` is
      **public**, and is linked to this repository. 0.31.0 created it, and it
      answered with no login from that first push. At every later release,
      check that it still does.
- [ ] **The contract package** `@rodnapamet/scanent-contract` (GitHub
      Packages, npm) is linked to this repository, and each repository that
      installs it is listed in its settings under "Manage Actions access"
      with the Read role. It too is created private, at the first publish.
      Its visibility is yours to choose: an install needs a token whether it
      is public or private, and a package made public cannot be made private
      again.
- [ ] Decide whether the OpenSSF Scorecard result is published. It is not:
      `scorecard.yml` has `publish_results: false`. Publishing also needs
      `id-token: write` on that job.

## Before the tag

All of this is done before the change of version reaches `main`: that change
is the decision to publish, and nothing stops the release after it but a
failing check.

- [ ] The version is the same in four places:
      `SCANNER_VERSION` in `packages/scanner/src/scanner-surface.ts`,
      `version` and `appVersion` in `deploy/helm/scanent/Chart.yaml`, the
      examples in `docs/quick-start.md`, and the contract package:
      `version` in `packages/contract/package.json`, with the same version
      where `packages/report/package.json` and `packages/scanner/package.json`
      depend on it, and `package-lock.json` refreshed
      (`npm install --package-lock-only`). The release workflow refuses a tag
      that does not name `SCANNER_VERSION`, and a contract package of any
      other version.
- [ ] The generated pages are current: `npm run build`, then
      `npm run docs:access`, `npm run docs:network` and `npm run docs:examples`
      change nothing (`git status` is clean).
- [ ] If the declared surface changed, the manifest hash changed with it, and
      the release notes say what the scanner can now request that it could not
      before.
- [ ] If a results file, an inventory, a doctor report or the configuration
      changed shape, `docs/scanner.md` says so under "Changes that can stop a
      setup that scanned before".
- [ ] **A compatibility fixture for the version being released** is added under
      `packages/scanner/tests/fixtures/compat/<version>/`, made the way
      `packages/scanner/tests/fixtures/compat/README.md` says, from the commit
      to be tagged. No earlier directory is removed while that version is
      supported.
- [ ] CI is green on the commit to be tagged, every job. `auto-release.yml`
      asks this itself and tags nothing otherwise: a run of the `CI`
      workflow on that exact commit, started by a push to `main`, concluded
      success.
- [ ] The long tests were run on that commit: the **Long tests** workflow
      (`long-tests.yml`), by hand. Record the run's URL in the release notes.
- [ ] The soak was run on the commit, or on one whose scanner code is the
      same: `npm run build && npm run soak -- --hours <n> --every-seconds 60`.
      **Before a 0.x release: at least one hour. Before 1.0, and before every
      release after it: 72 hours**, where a machine can stay up (owner
      decision, 2026-11-12). Record the length, the number of runs, and that
      none failed or was missed, in the release notes.
- [ ] The release notes are written: `docs/releases/<version>.md`, saying
      what changed, what was run before the tag, and what has not been
      tested. The release workflow refuses a tag whose page is missing, and
      the release's own text points at it. `auto-release.yml` does not tag a
      version whose page is missing or empty at the commit.
- [ ] `npm audit --omit=dev` and the two image scans are clean today, not only
      when CI last ran.
- [ ] A manual run of the **Release** workflow (`workflow_dispatch`) on the
      commit, or on the branch that carries the change of version, passes. A
      person's manual run builds, tests, bundles and packs the contract
      package, and pushes, publishes and signs nothing, on any ref, a tag's
      included.

## The tag

Nobody makes it by hand (owner decision, 2026-11-13).

A release publishes the read-only scanner, the contract package and, from
0.31.0, the prober's image (owner decision, 2026-12-22). `build-probe` builds,
smoke-tests and scans `scanent-probe` on both architectures on every run of
the workflow, and nothing at all is published if it fails. `publish-probe`
pushes and signs it on a release tag, after `publish`, in a package of its own.
The bundle, the zips and the launcher hold nothing of it.

- [ ] When CI passes on a push to `main`, `.github/workflows/auto-release.yml`
      runs `scripts/auto-release.sh` on that commit. It reads the version
      from `SCANNER_VERSION` at the commit, and stops, saying why, if the tag
      `v<version>` exists at another commit, if
      `docs/releases/<version>.md` is missing or empty at the commit, if the
      commit is no longer the head of `main`, or if no run of `CI` on that
      exact commit, pushed to `main`, concluded success. Otherwise it makes the annotated tag `v<version>` (message
      `scanent <version>`) on the commit as `github-actions[bot]`, pushes it,
      and dispatches the **Release** workflow on the tag's ref. If the tag
      exists already at this commit, it makes no tag: after the same checks,
      it stops if the **Release** workflow has a run on that tag, whatever
      its status, and otherwise dispatches one. A run that failed because the
      remote or GitHub's API did not answer is retried by running
      **Auto-release** by hand on `main`; it asks the same questions.
- [ ] Why a dispatch: a tag pushed with a workflow's `GITHUB_TOKEN` starts no
      workflow. `release.yml` publishes for a tag that was pushed, or for a
      run on a tag that GitHub Actions dispatched (its actor is
      `github-actions[bot]`); a person's manual run on a tag publishes
      nothing. The run is on `refs/tags/v<version>`, so the release is signed
      as the identity [Verify a release](verify-a-release.md) names.
- [ ] The tag is annotated, not signed (owner decision, 2026-11-13): nothing
      checks a tag signature, the release's artefacts are signed by the
      workflow, the tag ruleset keeps a `v*` tag from being moved or
      deleted, and the `gates` job decides what a tag can release.
- [ ] The **Release** workflow passes: `gates` (the tagged commit is on main
      and passes what main is held to), `build` and `build-probe` on both
      architectures, `bundle`, `sign-bundle`, `publish`, `publish-probe`,
      `contract-package`, `publish-contract`, `release`.

A version is never released twice. If the workflow fails after the images were
pushed or the contract package was published, fix forward with a new patch
version; do not delete and re-push. A failed **Release** run may be re-run from
its page: a re-run keeps the actor of the run's first attempt
(`github-actions[bot]`), so it publishes as the first attempt would have, and
refuses a version already published. If the tag was pushed and the dispatch
then failed, no **Release** run exists for the tag: run **Auto-release** by
hand on `main` (`workflow_dispatch`). It finds the tag at `main`'s head and no
run on it, and dispatches the release on the tag; no new version is needed. It
does not start a second run beside one that is running or that failed: a
failed run is re-run from its page. A person's manual run of **Release**
publishes nothing, so it is never the recovery.

## After the tag

First, at the first release only:

- [x] **Make the image public** (done 2026-11-13, after 0.13.1 created the
      package). The organisation must allow public packages first
      (organisation settings, Packages, Package creation: Public). GitHub
      creates a package private, and the
      image is meant to be pulled with no login. On GitHub: the
      organisation's **Packages** tab, the package `scanent`, **Package
      settings**, then under "Danger Zone" **Change visibility**, and
      **Public**. It cannot be made private again. The `publish` job's last
      step says which it found: before this step it warns that the image did
      not answer without a login.
- [x] **Make the prober's image public** (nothing to do: on 2026-12-22 the
      package 0.31.0 created was public from its first push, and it cannot be
      made private again). The `publish-probe` job's last step says which it
      found.
- [ ] Under the contract package's settings, "Manage Actions access", add
      each repository that installs it, with the Read role
      (`docs/EXTRACTION.md` says which and why).

Then verify what was published, as a client would, with the commands of
`docs/verify-a-release.md`:

- [ ] **With no login** (`docker logout ghcr.io` first):
      `docker pull ghcr.io/rodnapamet/scanent:<version>` succeeds.
- [ ] `cosign verify` of `ghcr.io/rodnapamet/scanent:<version>` passes for the
      identity of that tag, and fails for another version's identity.
- [ ] `cosign verify-attestation --type cyclonedx` passes for each
      architecture's digest, and the SBOM lists `zod`, `js-yaml` and
      `typescript`.
- [ ] `gh attestation verify oci://ghcr.io/rodnapamet/scanent:<version> --repo RodnaPamet/scanent`
      passes, and so does the same for each architecture's digest and
      `gh attestation verify scanent-<version>-airgap.tar --repo RodnaPamet/scanent`.
- [ ] The same four checks for `ghcr.io/rodnapamet/scanent-probe:<version>`:
      the pull with no login, `cosign verify`, the SBOM attestation of each
      architecture (it lists `zod` and `pdfkit`), and the provenance.
- [ ] The release carries forty-two files (thirty-seven before 0.31.0): the
      bundle, its `.sha256`, the two image SBOMs, the prober's two, the bundle's `SHA256SUMS` and its `.sigstore.json`;
      each of the four portable zips (`windows-x64`, `linux-x64`,
      `linux-arm64`, `darwin-arm64`) with its `.sha256`, `.sigstore.json` and
      `.cdx.json`; the launcher zip with its `.sha256` and `.sigstore.json`;
      the contract tarball and its `.sha256`; and thirteen `.provenance.jsonl`
      files (the manifest, each image, the prober's manifest and each of its
      images, the bundle, each portable zip, the
      launcher zip, the contract tarball). Each provenance file holds one attestation, for its own
      subject; if a file holds more than one, correct
      `docs/verify-a-release.md`.
- [ ] `gh attestation verify --bundle <file>` passes for each of the thirteen
      provenance files.
- [ ] Each portable zip: `sha256sum -c` of its `.sha256` and `cosign
      verify-blob` of the zip with its `.sigstore.json` pass, as
      `docs/verify-a-release.md` says. Its SBOM lists `zod`, `js-yaml` and
      `typescript`. The `windows-zip-run`, `portable-zip-run` and
      `portable-zip-vs-image` jobs of CI passed on the tagged commit.
- [ ] The launcher zip: `sha256sum -c` and `cosign verify-blob` pass; the
      digest in `scanent.sh` and `scanent.ps1` is the manifest digest `cosign
      verify` passed for; unpacked, `./scanent.sh hosts --config <a set-up
      of its own>` runs the released image, with `cosign` installed.
- [ ] `sha256sum -c` of the bundle passes, and `cosign verify-blob` of the
      checksum list passes.
- [ ] **On a machine with no network**: unpack the bundle, `./verify.sh`,
      `./load.sh` (with no flag, both require the signature), then
      `deploy/smoke.sh ghcr.io/rodnapamet/scanent:<version>` from a checkout.
      Change one byte of one file and confirm `verify.sh` fails. Remove
      `signatures/` and confirm `verify.sh` and `load.sh` fail. Record whether
      `cosign` needed a trusted root supplied (`SCANENT_TRUSTED_ROOT`), and
      correct `docs/verify-a-release.md` if what it says did not hold.
- [ ] The image runs by its digest: `docker run --rm ghcr.io/rodnapamet/scanent@sha256:<digest> help`.
- [ ] No tag `latest` exists on either image's package.
- [ ] The contract package is published. With a token that can read it
      (`docs/contract.md`):
      `npm view @rodnapamet/scanent-contract@<version> version` prints the
      version, and `npm pack @rodnapamet/scanent-contract@<version>` followed
      by `gh attestation verify rodnapamet-scanent-contract-<version>.tgz --repo RodnaPamet/scanent`
      passes. If the tarball the registry serves is not the one that was
      attested, correct `docs/verify-a-release.md`.
- [ ] An empty project with the two `.npmrc` lines of `docs/contract.md`
      installs the package and loads
      `@rodnapamet/scanent-contract/harness-contract`.

## What has never been run

Listed here so that the first release does them deliberately. Strike a line
when it has happened once, and say in which release.

- ~~Keyless signing, the SBOM attestations and the provenance attestations
  (the manifest, each image, the bundle), and keeping each attestation as a
  file for the release.~~ 0.13.2.
- ~~`verify.sh` against a real Sigstore bundle and a real `cosign`, with and
  without network.~~ 0.13.2, without network given `SCANENT_TRUSTED_ROOT`;
  carrying the `cosign` cache instead has not been tried.
- ~~`sign-bundle.sh` with a real `cosign`.~~ 0.13.0.
- ~~`auto-release.yml` and `scripts/auto-release.sh` on GitHub: the tag made
  and pushed with the workflow's token, and the dispatch of `release.yml` on
  the tag.~~ 0.13.0. The tag ruleset (no move, no delete, creation open) was
  made on 2026-11-27, after 0.18.1: the next release is the first to be
  tagged under it.
- ~~The release workflow by tag, and with it the jobs a manual run skips:
  `sign-bundle`, `publish`, `publish-contract` and `release`, and the `gates`
  job's two tag-only steps.~~ 0.13.2, after 0.13.0 stopped at `publish` and
  0.13.1 at `publish-contract`.
- ~~The provenance attestation of the contract package's tarball, and
  `npm publish` to GitHub Packages.~~ 0.13.2.
- `publish-probe`, the job that pushes and signs the prober's image, and a
  pull of that image. 0.31.0 is the first release to run it.
- An install of the contract package from GitHub Packages, with a person's
  token or a workflow's.
- ~~A pull of the image with no login, and the `publish` job's step that
  tries one.~~ 0.13.2 (a pull with no login, from outside GitHub).
- The last step of the smoke test under rootless Podman: the `image-podman`
  job leaves the egress overlay out.

Run for the first time on 2026-11-12, on `main`: `ci.yml` in its current form
(the `checks` job on Node 22 and Node 24, with the `npm audit` and licence
gates; `image` with Trivy and Grype; `image-podman`; `chart`;
`chart-install` on kind), `codeql.yml` and `scorecard.yml`.

Run for the first time on 2026-11-12, by hand, on `main`:

- The long-test workflow (`long-tests.yml`). It passed then, and again on
  2026-11-13 at commit `8388ff0`:
  https://github.com/RodnaPamet/scanent/actions/runs/43356834306
- The release workflow, which publishes and signs nothing when it is run by
  hand. Its first run failed at the SBOM step on both architectures (the
  action does not create the directory it writes into). Its second passed,
  and so did a run on 2026-11-13 at commit `8388ff0`:
  https://github.com/RodnaPamet/scanent/actions/runs/43356838356
  The second run is the first time these ran: the `gates` job; the image built,
  started and smoke-tested on an arm64 runner; the Syft SBOM of each image
  and the check that it lists the scanner's dependencies; the air-gapped
  bundle built from both images, unpacked, verified with `--allow-unsigned`,
  loaded and scanned with; and the contract package packed and checked on a
  runner.

- The 72-hour soak. It is required before 1.0. For 0.13.0, a 75-minute soak was run on 2026-11-13 at commit `7437554`: 75 scans, one a minute, none failed and none started late (the latest by 64 ms), and resident memory was 110 MiB after the first scan and 110 MiB after the last.
- A pilot at a client, and any pilot against a real Okta, Azure Key Vault,
  LangSmith or MCP server. One pilot was run on 2026-11-12 on the maker's own
  estate: Entra ID, GitHub Actions, Google Cloud, an Inflect register and
  source code.
