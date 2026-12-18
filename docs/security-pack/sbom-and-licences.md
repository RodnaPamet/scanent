# Software bill of materials and licences

What scanent is made of, under which licences, how the bill of materials
(SBOM) is produced, and what the Business Source License means in plain
words.

This page is not legal advice. The [LICENSE](../../LICENSE) file is the
licence; where this page and that file differ, the file is right.

## Production dependencies

These are the packages that ship in the image, read from `package-lock.json`:
every entry that is not a development dependency. A test
(`packages/scanner/tests/security-pack.test.ts`) fails when this table differs
from the lockfile or from the licence each installed package states, so the
table is updated in the same change as any dependency.

<!-- deps:production -->
| Package | Version | Licence | What it is used for |
|---|---|---|---|
| `@noble/ciphers` | 2.5.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): ciphers for PDF encryption, which scanent does not use |
| `@noble/hashes` | 2.5.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): the hash of the document's identifier |
| `brotli` | 2.2.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): a dependency of `fontkit` |
| `dfa` | 2.0.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): a dependency of `fontkit` |
| `fflate` | 0.8.4 | MIT | Part of `pdfkit`'s tree (`report.pdf`): compresses the PDF's streams |
| `fontkit` | 3.0.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): font handling; scanent uses only the standard fonts, which embed nothing |
| `linebreak` | 2.2.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): where a line of text may break |
| `long` | 5.3.2 | Apache-2.0 | Part of `protobufjs`'s tree: 64-bit integers in the OpenShell gateway's messages |
| `pdfkit` | 0.21.0 | MIT | Writes `report.pdf`, in the scanner's own process. See "The PDF library" below |
| `png-js` | 3.0.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): reads PNG images, which scanent does not embed |
| `protobufjs` | 8.8.1 | BSD-3-Clause | Encodes and decodes the OpenShell gateway's gRPC messages, from the gateway's own `.proto` files kept in `packages/scanner/proto/`. The transport is Node's own `http2`. See "The gRPC library" below |
| `restructure` | 3.0.2 | MIT | Part of `pdfkit`'s tree (`report.pdf`): a dependency of `fontkit` |
| `typescript` | 5.9.3 | Apache-2.0 | Its parser reads JavaScript and TypeScript source as text, for the `code` source. Nothing is compiled or run at run time |
| `unicode-properties` | 2.0.2 | MIT | Part of `pdfkit`'s tree (`report.pdf`): a dependency of `fontkit` |
| `unicode-trie` | 3.0.0 | MIT | Part of `pdfkit`'s tree (`report.pdf`): a dependency of `fontkit` and `linebreak` |
| `zod` | 4.6.7 | MIT | Strict schemas for the report, the configuration and every other input |
| `@rodnapamet/scanent-contract` | 0.29.2 | BUSL-1.1 | scanent's own package: the report contract |
| `@scanent/report` | 0.0.0 | BUSL-1.1 | scanent's own package: local results |
| `@scanent/scanner` | 0.0.0 | BUSL-1.1 | scanent's own package: the scanner and its command line |
| `argparse` | 3.0.4 | PSF-2.0 | A dependency of `js-yaml` |
| `js-yaml` | 5.5.1 | MIT | Reads GitHub Actions workflow files, which are YAML |
<!-- /deps:production -->

Eighteen third-party packages: the four the scanner has always carried,
`pdfkit` with the eleven it brings, which write `report.pdf`, and
`protobufjs` with the one it brings, which read the OpenShell gateway. Each is
pinned to an exact version with an integrity hash in the lockfile.
Development dependencies (the test runner, the linter, type definitions) are
not in the image and are not listed here.

### The gRPC library

The OpenShell gateway speaks gRPC. scanent sends its five read calls over
Node's own `http2` module, with TLS and the client certificate from files,
and uses **protobufjs** 8.8.1 only to encode the requests and decode the
answers. It was chosen over `@grpc/grpc-js` (owner decision, 2026-12-18) for
what it brings: one package (`long`) where `@grpc/grpc-js` brings its own
loader and a dozen more, and no transport of its own, so the connection, the
proxy, the deadline and the byte cap are scanent's code, as they are for
every other source. Neither is a native module.

### The PDF library

`report.pdf` is written in the scanner's own process by **pdfkit** 0.21.0: a
JavaScript library, with no native module, no headless browser and nothing it
fetches, so it runs in the distroless image as it runs in a test. It was
chosen over the other pure-JavaScript PDF writers on four counts:

| | pdfkit 0.20.2 | pdf-lib 1.17.1 | jsPDF 4.2.1 |
|---|---|---|---|
| Licence of the library | MIT | MIT | MIT |
| Licences of what it brings | MIT and Apache-2.0; one manifest states none (`png-js`, MIT by its file) | `pako`: the expression `(MIT AND Zlib)`, which the gate does not evaluate | `pako` as for pdf-lib, and four optional packages npm installs by default (`canvg`, `core-js`, `dompurify`, `html2canvas`) |
| Packages installed | 19 | 5 | 23, with its optional ones |
| Size on disk (npm install, 2026-11-13) | 26 MB | 26 MB | 59 MB |
| Maintained | Released September 2026 | Last release May 2022 | Released March 2026 |

That comparison was made on 2026-11-13, with pdfkit 0.20.2. pdfkit 0.21.0
(2026-12-10) brings eleven packages rather than eighteen, all MIT, and each
states its licence in its own manifest. Several of them are published only as
ES modules, which Node 24 loads from the scanner's CommonJS natively; the
tests transform them (`jest.config.js`).

pdf-lib is the smallest tree, and it is unmaintained: a defect found in it
would stay in an image that runs in a client's estate. jsPDF installs browser
rendering packages scanent has no use for. pdfkit is maintained, its tree is
all permissive, and its output is the same bytes for the same input once its
dates are set, which the tests rely on: the document's creation and
modification dates are the scan's own time, and its identifier is pdfkit's
hash of those fields.

No font is embedded. The PDF uses the standard Helvetica and Courier, which
every PDF viewer supplies, so its text is real text a reader selects and
searches, and no font licence applies. Those fonts cover Latin-1 and the
Windows-1252 punctuation; any other character is written as a visible
`\u{…}` escape, and `summary.html` and the CSV files hold it as it was.

`@scanent/report` and `@scanent/scanner` show version `0.0.0` because they
are never published. `@rodnapamet/scanent-contract` is the one package a
release publishes, to GitHub Packages, and it carries the scanner's version;
it has been published from 0.13.2 on, and each release also attaches it as a
file. The scanner's version is a constant
in the code (`packages/scanner/src/scanner-surface.ts`, `SCANNER_VERSION`),
currently
0.29.2.

### What else is in the image

The table above is the npm packages. The image also holds its base: Node.js,
the C library, the certificate-authority bundle and time-zone data, from a
distroless Debian base pinned by digest in `deploy/Dockerfile`. The base
holds no shell and no package manager. The base's own packages are not listed
on this page; the release SBOM lists them (below).

### What else is in the portable zips

Each portable zip (Windows from 0.25.0; Linux x64, Linux arm64 and macOS on
Apple silicon from 0.26.0) carries the same npm packages as the image, and in
place of the image's base, Node.js for that platform: `node.exe` or
`bin/node`, and Node.js's own `LICENSE` (MIT, followed by the licences of the
components Node.js bundles), unchanged from the Node.js release pinned in
`deploy/portable/node.json`. It holds no other program. Each zip's SBOM is
attached to the release as `scanent-<version>-<platform>.zip.cdx.json` (0.25.0
named the Windows one `scanent-0.25.0-windows-x64.cdx.json`).

### The licence gate

`scripts/check-licences.js` runs in CI on every push and pull request. It
fails when a production package states no licence, states one that is not on
the allowlist, or states a different one from the lockfile's copy. The
allowlist is exact identifiers, with no expression evaluated:

`0BSD`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `BlueOak-1.0.0`, `ISC`,
`MIT`, `PSF-2.0`, `Python-2.0`.

scanent's own packages must state `BUSL-1.1`.

One package's manifest states no licence: `png-js` 2.0.0, which pdfkit
uses. Its LICENSE file is the MIT License. The gate does not assume it: an
entry in `LICENCE_READ_FROM_FILE` names that exact version, the file, and the
words it must hold, and the gate reads the installed package's file and
accepts MIT only when the words are there. Another version of `png-js` is not
covered, and fails the gate until somebody reads its file again.

To print the list yourself, after `npm ci`:

```bash
node scripts/check-licences.js
```

### Attribution

[NOTICE](../../NOTICE) carries the third-party attribution: the
run-time packages above, and the receipt format the contract verifies
(the Apache-2.0 core format of pipelock; no pipelock code is included or
depended on). The image holds `LICENSE` and `NOTICE` under `/app`, and each
third-party package travels with its own licence file.

## How the SBOM is produced

**The release pipeline first produced SBOMs for 0.13.2** (2026-11-13): one
per image, attached to the release and attested to each image, and checked
with `cosign verify-attestation` from outside GitHub (1,307 and 1,306
components). What follows describes what `.github/workflows/release.yml` does
for a version tag. See
[Assurance status](assurance-status.md).

At a release, for each architecture (amd64 and arm64):

1. The image is built and smoke-tested, and scanned with Trivy and Grype.
2. Syft reads the **built image** and writes a CycloneDX JSON document. It
   lists what is in the image, operating-system packages and npm packages
   alike, not what a manifest says should be there.
3. The workflow refuses an SBOM that names no component, or that does not
   list `zod`, `js-yaml` and `typescript`.
4. After the image is pushed, the SBOM is attached to it as a signed
   attestation.
5. The same document is attached to the GitHub release as
   `scanent-<version>-linux-<arch>.cdx.json`, and placed in the air-gapped
   bundle under `sbom/`.

From 0.25.0, the Windows zip has its own: Syft reads the folder the zip
unpacks to, the same three packages are required of it, and it is attached
to the release as `scanent-<version>-windows-x64.cdx.json`. It is not an
attestation (there is no registry entry to attach it to); its integrity comes
from the release and from the zip's own signature and provenance.

How to fetch and check a release's SBOM is in
[Verify a release](../verify-a-release.md#the-sbom).

For an image built from source, the table on this page and
`node scripts/check-licences.js` are the bill of materials for the npm
packages, and `deploy/Dockerfile` names the base image by digest. To produce an SBOM of an image you built yourself, run
an SBOM tool of your choice against it; a bundle you build yourself holds
none unless you supply one.

## The Business Source License 1.1, in plain words

scanent is licensed under the **Business Source License 1.1** (BUSL-1.1). The
licensor is **Inflect Ltd.**

**It is not an open-source licence.** The source code is public and you may
read it, but the right to use it in production comes with a condition. Call
it "source-available".

| Question | Answer, in plain words | In the licence |
|---|---|---|
| May I read, copy and modify the code? | Yes | Terms, first paragraph |
| May I use it for testing, evaluation and development? | Yes. Non-production use is allowed | Terms, first paragraph |
| May I use it in production inside my own organisation? | Yes. Running it for your own organisation's, and your affiliates', internal compliance programme is permitted | Additional Use Grant |
| May a consultant or service provider run it for me? | Yes, when they act solely on your behalf | Additional Use Grant |
| What may I not do? | Use it to offer third parties a hosted, managed, embedded or software-as-a-service product or service that competes with a product or service of the licensor. The licence names compliance, governance, risk and audit-management products as examples | Additional Use Grant |
| What if my use does not fit? | You need a commercial licence from the licensor, or you must not use it | Terms, third paragraph |
| Does it ever become open source? | Each version converts to the Apache License 2.0 on its Change Date. For the first version that is 11 November 2030. The licence sets the date separately for each version: four years after that version was first made public, or the stated Change Date, whichever comes first | Change Date, Change License |
| Must I keep the licence with copies? | Yes. Every copy, original or modified, must display the licence | Terms |
| Does it grant trademark rights? | No | Terms |
| Is there a warranty? | No. The work is provided "as is" | The licence's disclaimer |

### Commercial terms

Anything outside the grant above (for example, offering scanent to others as
part of a competing service, or terms with a warranty or support commitment)
is a matter for a commercial licence. **Commercial terms come from the
licensor, Inflect Ltd., and from nobody else.** The contact for alternative
licensing is given in the [LICENSE](../../LICENSE) file. Nothing in this
repository's documents is an offer of commercial terms.

### For an engagement team

If you run scanent for a client, on the client's behalf and for the client's
own internal programme, the licence's grant covers that use. If you plan to
build scanent into a service you offer to many clients, read the Additional
Use Grant with your legal team and ask the licensor first.
