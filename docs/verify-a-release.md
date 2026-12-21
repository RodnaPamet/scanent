# Verify a release

How to check that an image, the prober's image, a bundle, a portable zip, the launcher zip, an SBOM
or the contract package of scanent is the one this repository's release
workflow produced, and what each check does and does not prove.

> **Status: run against 0.13.2.** On 2026-11-13 the `cosign`, `gh
> attestation`, image pull and bundle commands on this page were run against
> 0.13.2 from outside GitHub, with `cosign` 3.1.4, and passed
> ([Assurance status](security-pack/assurance-status.md) lists them). The
> `npm` install of the contract package has not been run: it needs a token
> with read access to GitHub Packages. On 2026-12-09 they were run again,
> against 0.20.1, on a Debian 12 machine with no GitHub login, with `cosign`
> 3.1.6 and rootless Podman 4.3.1; that run found the login the online
> `gh attestation verify` needs and the per-architecture digests, both now
> described below.

**The image is public.** Pulling it, and every check of it below, needs no
GitHub account and no login to the registry. The contract package is
different: GitHub Packages asks for a token on every npm install, public or
not ([contract.md](contract.md#install-it-from-github-packages)).

Nothing here needs a key from us. Signing is keyless: the release workflow
asks GitHub for a short-lived token that says which workflow of which
repository is running for which tag, Sigstore's certificate authority issues a
ten-minute certificate for that identity, and the signature is recorded in
Sigstore's public transparency log. You verify by naming the identity you
expect. There is no long-lived signing key to steal or rotate.

You need [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/)
3 or later. `gh` (the GitHub CLI) is needed only for the provenance check, and
needs no GitHub login when it is given the release's attestation files
(`--bundle`, below).

- [The identity](#the-identity)
- [The image](#the-image)
- [The SBOM](#the-sbom)
- [The build's provenance](#the-builds-provenance)
- [The prober's image](#the-probers-image)
- [The air-gapped bundle](#the-air-gapped-bundle)
- [The portable zips](#the-portable-zips)
- [The launcher zip](#the-launcher-zip)
- [The contract package](#the-contract-package)
- [What these checks do not prove](#what-these-checks-do-not-prove)

## The identity

Every signature of a release is made by one workflow, at that release's tag.
For version `<version>` (for example `0.13.2`) the two values to give `cosign`
are:

```
--certificate-identity "https://github.com/RodnaPamet/scanent/.github/workflows/release.yml@refs/tags/v<version>"
--certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

Give the identity in full, with the version you expect. A pattern that accepts
any tag, or any workflow of the repository, accepts more than you mean to.

In the commands below:

```bash
VERSION=<version>
IDENTITY="https://github.com/RodnaPamet/scanent/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER="https://token.actions.githubusercontent.com"
```

## The image

```bash
cosign verify "ghcr.io/rodnapamet/scanent:$VERSION" \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
```

A pass prints the signature's claims and exits 0. The line
`docker-manifest-digest` in them is the digest that was signed.

**Then run the image by that digest, not by the tag.** A signature is for a
digest. A tag can be moved to another image later; a digest cannot.

```bash
docker pull "ghcr.io/rodnapamet/scanent:$VERSION"
docker image inspect --format '{{index .RepoDigests 0}}' "ghcr.io/rodnapamet/scanent:$VERSION"
# ghcr.io/rodnapamet/scanent@sha256:…   use this in Compose, or as the chart's image.digest
```

The pull needs no `docker login`. If it is refused as unauthorized, the
package's visibility has not been set to public yet: that is a step of the
release checklist, taken by hand after the first release.

The release signs three digests: the manifest that names both architectures
(what the tag points to), and each architecture's own image. Verifying the tag
checks the first. To check the image for one architecture, give its digest.

**Each architecture's digest is read from the registry's manifest list**, not
from a pulled image:

```bash
docker buildx imagetools inspect "ghcr.io/rodnapamet/scanent:$VERSION"
# or, with Podman:
podman manifest inspect "ghcr.io/rodnapamet/scanent:$VERSION"
```

Each entry names a platform (`linux/amd64`, `linux/arm64`) and its `digest`.
Do not use `podman image inspect --format '{{.Digest}}'` on a pulled image: it
can print a digest of the local copy, which no signature names, and `cosign`
then reports "no matching signatures" or "no matching attestations".


```bash
cosign verify "ghcr.io/rodnapamet/scanent@sha256:<the amd64 or arm64 digest>" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
```

**It proves** that these exact bytes were pushed by this repository's release
workflow, run for the tag `v<version>`, and that the signing was logged
publicly at that time.

## The SBOM

Each architecture's image carries its software bill of materials as a signed
attestation: a CycloneDX document listing the operating-system packages and
the npm packages in the image.

```bash
cosign verify-attestation --type cyclonedx \
  "ghcr.io/rodnapamet/scanent@sha256:<the amd64 or arm64 digest>" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  | jq -r '.payload' | base64 -d | jq '.predicate' > scanent-sbom.cdx.json
```

The same two documents are attached to the GitHub release as
`scanent-<version>-linux-amd64.cdx.json` and `…-arm64.cdx.json`, and are in
the air-gapped bundle under `sbom/`.

**It proves** that this SBOM was made by the release workflow for that image.
It was made by reading the built image, so it lists what is in it, not what a
manifest says should be.

## The build's provenance

The release attests provenance for each thing it ships: the manifest the tag
points to, each architecture's image, the same three of the prober's image
(from 0.31.0), the air-gapped bundle's archive, each portable zip and the contract package's tarball. Each attestation is attached to the GitHub release
as a file:

| File | Attests |
|---|---|
| `scanent-<version>-image.provenance.jsonl` | The manifest the tag points to |
| `scanent-<version>-linux-amd64.provenance.jsonl`, `…-linux-arm64.provenance.jsonl` | Each architecture's image |
| `scanent-probe-<version>-image.provenance.jsonl`, `…-linux-amd64…`, `…-linux-arm64…` | The prober's manifest and each of its images (from 0.31.0) |
| `scanent-<version>-airgap.provenance.jsonl` | The air-gapped bundle's archive |
| `scanent-<version>-<platform>.zip.provenance.jsonl` | Each portable zip (Windows from 0.26.0 under this name; 0.25.0's was `scanent-0.25.0-windows-x64.provenance.jsonl`) |
| `rodnapamet-scanent-contract-<version>.provenance.jsonl` | The contract package's tarball (from 0.21.0) |

**Give `gh attestation verify` the file with `--bundle`.** That form needs no
GitHub login:

```bash
gh attestation verify "oci://ghcr.io/rodnapamet/scanent:$VERSION" --repo RodnaPamet/scanent \
  --bundle "scanent-$VERSION-image.provenance.jsonl"
gh attestation verify "oci://ghcr.io/rodnapamet/scanent@sha256:<the amd64 digest>" --repo RodnaPamet/scanent \
  --bundle "scanent-$VERSION-linux-amd64.provenance.jsonl"
gh attestation verify "scanent-$VERSION-airgap.tar" --repo RodnaPamet/scanent \
  --bundle "scanent-$VERSION-airgap.provenance.jsonl"
```

Without `--bundle`, `gh attestation verify` fetches the attestation from
GitHub's API, and that **needs a GitHub login even for this public
repository**: with none, it stops and asks for `gh auth login` (exit status
4). If you are signed in to `gh`, the same commands without `--bundle` give the
same answer.

Either way it still needs Sigstore's root of trust, as `cosign` does (see
"Without network at the site" below). The provenance files are not inside the
bundle: the bundle's own attestation cannot be.

**It proves** which repository, workflow, commit and run produced that digest
or that file (a SLSA provenance statement, signed the same keyless way).

## The prober's image

From 0.31.0 a release also publishes `ghcr.io/rodnapamet/scanent-probe`, the
[prober](probe-runner.md): a separate image that sends probes to an agent under
an engagement scope the estate has signed. You need it only if you run one. No
other file of the release holds any of it.

It is signed by the same workflow, for the same identity, and every check above
works on it with its own name:

```bash
cosign verify "ghcr.io/rodnapamet/scanent-probe:$VERSION" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

cosign verify-attestation --type cyclonedx \
  "ghcr.io/rodnapamet/scanent-probe@sha256:<the amd64 or arm64 digest>" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" > /dev/null

gh attestation verify "oci://ghcr.io/rodnapamet/scanent-probe:$VERSION" --repo RodnaPamet/scanent \
  --bundle "scanent-probe-$VERSION-image.provenance.jsonl"
```

Its SBOMs are attached to the release as
`scanent-probe-<version>-linux-amd64.cdx.json` and `…-arm64.cdx.json`.

**It proves** that these bytes were pushed by this repository's release
workflow at that tag. It gives no permission to probe anything: that is the
signed scope's work ([engagement scope](engagement-scope.md)).

## The air-gapped bundle

A release carries these files beside the bundle:

| File | What it is |
|---|---|
| `scanent-<version>-airgap.tar` | The bundle |
| `scanent-<version>-airgap.tar.sha256` | The archive's SHA-256, for `sha256sum -c` |
| `scanent-<version>-airgap.SHA256SUMS` | The list of checksums of every file inside the bundle |
| `scanent-<version>-airgap.SHA256SUMS.sigstore.json` | The signature over that list |
| `scanent-<version>-airgap.provenance.jsonl` | The archive's build provenance (above) |
| `rodnapamet-scanent-contract-<version>.tgz` | The report contract package, as published to GitHub Packages (from 0.15.0) |
| `rodnapamet-scanent-contract-<version>.tgz.sha256` | Its SHA-256 |
| `rodnapamet-scanent-contract-<version>.provenance.jsonl` | Its build provenance (from 0.21.0) |

On a machine with network access, before the bundle is carried anywhere:

```bash
sha256sum -c "scanent-$VERSION-airgap.tar.sha256"

cosign verify-blob "scanent-$VERSION-airgap.SHA256SUMS" \
  --bundle "scanent-$VERSION-airgap.SHA256SUMS.sigstore.json" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
```

At the site, after unpacking:

```bash
tar -xf "scanent-$VERSION-airgap.tar"
cd "scanent-$VERSION-airgap"
./verify.sh
```

With no flag, `verify.sh` requires the signature: a bundle that carries none
fails, and so does a signed one when `cosign` is not on the path. Taking the
signature out and rewriting the list is the first thing someone replacing a
bundle would do, so a missing signature is never accepted unless you say so.
(`--require-signature` is still accepted and means the same.)

`verify.sh` checks every file against `SHA256SUMS`, that no file is present
that the list does not name, that `sbom/` holds one CycloneDX document per
image, and, with `cosign` on the path, the signature over `SHA256SUMS` inside
the bundle (`signatures/SHA256SUMS.sigstore.json`) for the identity above. The
version in the identity is the one the bundle's own `VERSION` file names, and
that file is in the signed list.

| Situation | What `verify.sh` does |
|---|---|
| Signed, `cosign` present, the signature verifies | Passes, and prints the identity |
| Signed, `cosign` present, the signature does not verify | Fails, and shows what `cosign` said |
| Signed, no `cosign` on the path | Fails, and says the signature was not checked. `--no-signature` accepts the checksums alone, and says so |
| Not signed | Fails: nothing shows the bundle is the one the release made. `--unsigned` accepts a bundle you built yourself, on its checksums, and says there is no signature |
| `--unsigned`, and the bundle is signed after all | The signature is checked as with no flag |

`load.sh` runs `verify.sh` first, with the same flag, and loads nothing if it
fails.

**Without network at the site.** The signature file is a Sigstore bundle: it
carries the certificate and the transparency-log proof, so verifying it needs
no connection to Sigstore's log. `cosign` does need Sigstore's root of trust,
which it normally fetches and caches under the user's home directory
(`~/.sigstore`). On a machine that has never had network access, either:

- run `cosign initialize` on a connected machine you trust, and carry the
  cache directory it wrote to the same user's home on the site machine; or
- give `verify.sh` a trusted root file you obtained yourself:
  `SCANENT_TRUSTED_ROOT=/path/to/trusted_root.json ./verify.sh`.

Do not take the root of trust from the bundle or from the same download as the
bundle: whoever could replace one could replace the other.

The second way was exercised on 2026-11-13, for 0.13.2: with networking off
(`unshare -n`), `verify.sh` refused the signature with no root of trust to
hand, and with `SCANENT_TRUSTED_ROOT` pointing at the `trusted_root.json` that
`cosign` had cached on a connected machine it checked the 34 files, the two
SBOMs and the signature, and passed. The first way, carrying the cache
directory, has not been exercised.

**It proves** that the list of checksums was signed by the release workflow
for that tag, and so that every file in the bundle is the one that release
contained. The images in the bundle are the ones the release pushed: the same
archives, saved before the push.

<a id="the-windows-zip"></a>

## The portable zips

A release also carries a zip per platform for running the scanner with no
container: Node.js for that platform, the scanner and its production
dependencies, and a launcher ([Run it](guide/run-it.md#on-windows-without-docker)
says how the Windows one is used). Windows has one from 0.25.0; Linux and
macOS from 0.26.0.

| Platform | Runs on |
|---|---|
| `windows-x64` | Windows 10 or later, or Windows Server, on x64 |
| `linux-x64` | Linux on x64 with glibc 2.28 or later (not musl, so not Alpine) |
| `linux-arm64` | Linux on arm64 with glibc 2.28 or later |
| `darwin-arm64` | macOS on Apple silicon |

Each zip comes with four more files, all named after it:

| File | What it is |
|---|---|
| `scanent-<version>-<platform>.zip` | The zip |
| `scanent-<version>-<platform>.zip.sha256` | Its SHA-256, for `sha256sum -c` |
| `scanent-<version>-<platform>.zip.sigstore.json` | The signature over the zip itself |
| `scanent-<version>-<platform>.zip.cdx.json` | Its SBOM (CycloneDX), made by reading the unpacked folder |
| `scanent-<version>-<platform>.zip.provenance.jsonl` | Its build provenance (above) |

0.25.0 named the Windows zip's SBOM and provenance without `.zip`
(`scanent-0.25.0-windows-x64.cdx.json`, `…-windows-x64.provenance.jsonl`).
From 0.26.0 every zip's files carry `.zip`, so that the Linux arm64 zip's are
not taken for the arm64 image's.

Check it before you unpack it:

```bash
PLATFORM=linux-x64   # or windows-x64, linux-arm64, darwin-arm64
sha256sum -c "scanent-$VERSION-$PLATFORM.zip.sha256"

cosign verify-blob "scanent-$VERSION-$PLATFORM.zip" \
  --bundle "scanent-$VERSION-$PLATFORM.zip.sigstore.json" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

gh attestation verify "scanent-$VERSION-$PLATFORM.zip" --repo RodnaPamet/scanent \
  --bundle "scanent-$VERSION-$PLATFORM.zip.provenance.jsonl"
```

On macOS, `shasum -a 256 -c` reads the same `.sha256` file. `cosign` and `gh`
both ship Windows builds, and the same commands work in PowerShell with a
backtick in place of each `\`. Where neither is available on Windows, compare
the SHA-256 at least, in Windows PowerShell:

```powershell
(Get-FileHash -Algorithm SHA256 .\scanent-<version>-windows-x64.zip).Hash.ToLower()
Get-Content .\scanent-<version>-windows-x64.zip.sha256
```

The first value must equal the first word of the second. A checksum from the
same download proves only that the download is whole; the signature is what
says who made it.

The release workflow builds each zip twice and compares the bytes before it
signs it: its file times are the commit's, and the Node.js archive it is built
from is pinned by its SHA-256 (`deploy/portable/node.json`, one version for
every platform), checked against Node.js's signed list of checksums when the
pin is changed. All four are built on Linux: the scanner and its dependencies
are plain JavaScript, and only Node.js differs. The build then unpacks what it
built and runs the scanner from it with the build machine's own Node.js; CI
runs each zip on its own platform.

**It proves** that the zip was made by the release workflow for that tag, and
which commit and run produced it. The Node.js binary inside it is the one in
the Node.js release named by the pin, unchanged: on Windows with the
Authenticode signature the OpenJS Foundation (Node.js's publisher) put on it,
on macOS with the code signature Node.js's release put on it (CI's macOS
job prints it with `codesign -dv`).

## The launcher zip

From 0.26.0 a release also carries `scanent-launcher-<version>.zip`: two short
scripts, `scanent.sh` (Bash, for Linux and macOS) and `scanent.ps1`
(PowerShell, for Windows), that run the image with Docker or Podman and write
the hardened `docker run` line for you ([Run it](guide/run-it.md#with-the-launcher-zip)
says how they are used). Each names one image by its digest: the release's
manifest, the digest [The image](#the-image) verifies. Three more files come
with it:

| File | What it is |
|---|---|
| `scanent-launcher-<version>.zip` | The zip: the two scripts, a README and VERIFY.md |
| `scanent-launcher-<version>.zip.sha256` | Its SHA-256, for `sha256sum -c` |
| `scanent-launcher-<version>.zip.sigstore.json` | The signature over the zip itself |
| `scanent-launcher-<version>.zip.provenance.jsonl` | Its build provenance (above) |

It has no SBOM of its own: it holds scripts and text and no package, and the
image it runs has its SBOM attached (above).

Check it before you unpack it:

```bash
sha256sum -c "scanent-launcher-$VERSION.zip.sha256"

cosign verify-blob "scanent-launcher-$VERSION.zip" \
  --bundle "scanent-launcher-$VERSION.zip.sigstore.json" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

gh attestation verify "scanent-launcher-$VERSION.zip" --repo RodnaPamet/scanent \
  --bundle "scanent-launcher-$VERSION.zip.provenance.jsonl"
```

Then compare the digest the scripts name with the one you verified:

```bash
unzip -q "scanent-launcher-$VERSION.zip"
grep "^IMAGE=" "scanent-launcher-$VERSION/scanent.sh"
```

When `cosign` is installed, each script also runs `cosign verify` on that
digest, with the identity above, before its first run of it, and records that
it passed (once per digest, in `~/.cache/scanent/verified/` or, on Windows,
`%LOCALAPPDATA%\scanent\verified\`). With no `cosign` it says the image was
not checked and runs it: this page is then the check.

The release workflow builds the zip twice and compares the bytes, then unzips
it and runs both scripts against the image it has just published, with
`cosign` installed, before the zip is signed. A launcher whose digest or
identity were wrong would stop there.

**It proves** that the scripts are the ones the release workflow built for that
tag, naming the image that tag published. It says nothing about the Docker or
Podman they call: that is the computer's own.

## The contract package

A release also publishes the report contract as an npm package,
`@rodnapamet/scanent-contract@<version>`, to GitHub Packages, and attests the
build provenance of the tarball it publishes. **The same tarball is attached
to the GitHub release**, which needs no token to download, with its SHA-256
and (from 0.21.0) its provenance attestation:

```bash
sha256sum -c "rodnapamet-scanent-contract-$VERSION.tgz.sha256"
gh attestation verify "rodnapamet-scanent-contract-$VERSION.tgz" --repo RodnaPamet/scanent \
  --bundle "rodnapamet-scanent-contract-$VERSION.provenance.jsonl"
```

For a release before 0.21.0 there is no attestation file: leave out
`--bundle`, which needs a GitHub login (above). Downloading the tarball from
GitHub Packages instead (`npm pack "@rodnapamet/scanent-contract@$VERSION"`)
needs the `.npmrc` lines and the token of
[contract.md](contract.md#install-it-from-github-packages); the bytes are the
same.

**It proves** which repository, workflow, commit and run produced those
bytes. The tarball carries no signature of its own and no SBOM: its one
dependency is `zod`, named at an exact version in its `package.json`.

Before it is published, the release workflow checks the tarball's own list of
files: the compiled JavaScript and the type declarations of the contract's
modules, `package.json`, `README.md`, `LICENSE` and `NOTICE`, and nothing
else (`scripts/check-contract-package.js`).

## What these checks do not prove

- **That the code is free of defects or does what you need.** A signature says
  where the bytes came from. The tests, the scans in CI and your own review say
  what they do.
- **That the repository or its workflow was not compromised.** A release made
  by an attacker who controls the repository would carry a valid signature for
  the same identity. The provenance names the commit: compare it with the
  commit you reviewed.
- **That a later image is the same one.** Only the digest you verified is
  covered. Pin it.
- **That two builds of the same commit give the same image digest.** They do
  not: layer timestamps and installed-file metadata differ. The compiled
  JavaScript inside is reproducible, and CI checks that on every change
  (`node scripts/check-reproducible-build.js`).
- **That Windows will trust the launchers.** `scanent.cmd` and `scanent.ps1`
  (the Windows zip's, and the launcher zip's) carry no Authenticode signature. The zip's signature covers them, but
  Windows does not read it: the launcher runs PowerShell with
  `-ExecutionPolicy Bypass` for that one script, and an endpoint product may
  still ask for the folder to be allowed.
- **Anything about a bundle or image you built yourself.** It is unsigned.
  `./verify.sh --unsigned` then checks the checksums only, and says so.
