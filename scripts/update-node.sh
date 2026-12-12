#!/usr/bin/env bash
# Move the Node.js the portable zips ship to another release, for maintainers.
#
#   scripts/update-node.sh 24.24.0
#
# It downloads Node's SHASUMS256.txt and its detached signature, checks the
# signature with gpg against Node's release keys, and writes the sha256 of
# each platform's archive into deploy/portable/node.json: the win-x64 zip, and
# the linux-x64, linux-arm64 and darwin-arm64 tarballs. One file, one version:
# every zip ships the same Node. The build (scripts/build-portable-zip.js)
# never checks a signature: it compares the download with that sha256, so
# trusting a Node release is this script's run and the reviewed diff it
# produces, and nothing else.
#
# The keys are the ones github.com/nodejs/release-keys lists, by full
# fingerprint, as they stood when this list was last copied. A release signed
# by a key not in it is refused: compare the new key with Node's README
# ("Release keys") and add it here in the same pull request.
set -euo pipefail

version="${1:-}"
[[ "$version" =~ ^24\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 24.<minor>.<patch>  (the image's Node major is 24)" >&2; exit 2; }

KEYS=(4ED778F539E3634C779C87C6D7062848A1AB005C 94AE36675C464D64BAFA68DD7434390BDBE9B9C5 1C050899334244A8AF75E53792EF661D867B9DFA B9AE9905FFD7803F25714661B63B535A4C206CA9 77984A986EBC2AA786BC0F66B01FBB92821C587A 71DCFD284A79C3B38668286BC97EC7A07EDE3FC1 61FC681DFB92A079F1685E77973F295594EC4689 FD3A5288F042B6850C66B31F09FE44734EB7990E 8FCCA13FEF1D0C2E91008E09770F7A9A5AE15600 C4F0DFFF4E8C1A8236409D08E73BC641CC11F4C8 890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4 C82FA3AE1CBEDC6BE46B9360C43CEC45C17AB93C DD8F2338BAE7501E3DD5AC78C273792F7D83545D A48C2BEE680E841632CD4E44F07496B3EB3C1762 B9E2F5981AA6E0CD28160D9FF13993A75599653C 108F52B48DB57BB0CC439B2997B01419BD92F80A 9554F04D7259F04124DE6B476D5A82AC7E37093B 93C7E9E91B49E432C2F75674B0A78B0A6C481CF6 56730D5401028683275BD23C23EFEFE93C4CFFFE 114F43EE0176B71C7BC219DD50A3051F888C628D 7937DFD2AB06298B2293C3187D33FF9D0246406D 74F12602B6F1C4E913FAA37AD3A89613643B6201 141F07595B7B3FFE74309A937405533BE57C7D57 DD792F5973C6DE52C432CBDAC77ABFA00DDBF2B7 A363A499291CBBC940DD62E41F10027AF002F8B0 CC68F5A3106FF448322E48ED27F5E38D5B0A215F C0D6248439F1D5604AAFFB4021D900FFDB233756 5BE8A3F6C8A5C01D106C0AD820B1A390B168D356 655F3B5C1FB3FA8D1A0CA6BDE4A7D232B936D2FD )

here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"

for k in "${KEYS[@]}"; do
    curl -fsS "https://raw.githubusercontent.com/nodejs/release-keys/HEAD/keys/$k.asc" | gpg -q --import 2>/dev/null
done

base="https://nodejs.org/dist/v$version"
curl -fsS -o "$work/SHASUMS256.txt" "$base/SHASUMS256.txt"
curl -fsS -o "$work/SHASUMS256.txt.sig" "$base/SHASUMS256.txt.sig"

signer="$(gpg --status-fd 1 --verify "$work/SHASUMS256.txt.sig" "$work/SHASUMS256.txt" 2>/dev/null | awk '$2 == "VALIDSIG" { print $NF }')"
[ -n "$signer" ] || { echo "the signature on SHASUMS256.txt did not verify" >&2; exit 1; }
printf '%s\n' "${KEYS[@]}" | grep -qx "$signer" || { echo "signed by $signer, which is not in this script's key list" >&2; exit 1; }

entry() {
    local platform="$1" file="$2" sha
    sha="$(awk -v f="$file" '$2 == f { print $1 }' "$work/SHASUMS256.txt")"
    [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "$file is not in SHASUMS256.txt" >&2; exit 1; }
    printf '    "%s": { "file": "%s", "sha256": "%s" }' "$platform" "$file" "$sha"
}

{
    printf '{\n'
    printf '  "comment": "The Node.js the portable zips ship, one version for every platform. Written by scripts/update-node.sh after it checked the GPG signature on Node'"'"'s SHASUMS256.txt; the build only compares each download with its sha256. Same major as deploy/Dockerfile'"'"'s image.",\n'
    printf '  "version": "%s",\n' "$version"
    printf '  "signedBy": "%s",\n' "$signer"
    printf '  "files": {\n'
    entry windows-x64 "node-v$version-win-x64.zip"; printf ',\n'
    entry linux-x64 "node-v$version-linux-x64.tar.gz"; printf ',\n'
    entry linux-arm64 "node-v$version-linux-arm64.tar.gz"; printf ',\n'
    entry darwin-arm64 "node-v$version-darwin-arm64.tar.gz"; printf '\n'
    printf '  }\n'
    printf '}\n'
} > "$here/deploy/portable/node.json"
echo "deploy/portable/node.json: Node $version, four platforms (signed by $signer)"
