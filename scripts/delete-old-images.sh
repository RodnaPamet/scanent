#!/usr/bin/env bash
# Lists, and with --delete removes, the ghcr.io/rodnapamet/scanent image
# versions older than a release the caller names.
#
#   scripts/delete-old-images.sh --keep-from 0.24.1            # prints the plan, deletes nothing
#   scripts/delete-old-images.sh --keep-from 0.24.1 --delete   # deletes exactly that plan
#
# It is run by .github/workflows/delete-old-images.yml, by hand, with the
# repository's own token. It reads and deletes through the gh CLI, so a person
# can also run it with their own gh login (read:packages, delete:packages).
#
# Kept, always:
#   - every version carrying a release tag (x.y.z, x.y.z-amd64, x.y.z-arm64) of
#     --keep-from or later, or a floating x.y tag of --keep-from's x.y or later;
#   - every signature or attestation tag (sha256-<digest>, .sig, .att) of a kept version;
#   - every untagged version: listed and counted, never deleted.
# Deleted: every other tagged version.
#
# Refused, deleting nothing: a --keep-from that is not x.y.z; a plan that would
# keep no release (a --keep-from above the newest release); a listing that fails.
set -euo pipefail
ORG="${PACKAGE_OWNER:-RodnaPamet}" PKG="${PACKAGE_NAME:-scanent}"
DELETE=0 KEEP_FROM=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --delete) DELETE=1 ;;
    --keep-from) [ "$#" -ge 2 ] || { echo "--keep-from needs a release, x.y.z" >&2; exit 2; }; KEEP_FROM="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$KEEP_FROM" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "--keep-from must be a release, x.y.z (got '${KEEP_FROM}')" >&2; exit 2; }
command -v gh >/dev/null || { echo "gh is not installed" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is not installed" >&2; exit 2; }

all=$(mktemp); trap 'rm -f "$all" "$all.tmp"' EXIT
echo "[]" > "$all"
page=1
while :; do
  chunk=$(gh api "/orgs/$ORG/packages/container/$PKG/versions?per_page=100&page=$page")
  n=$(jq 'length' <<<"$chunk")
  jq -s '.[0] + .[1]' "$all" <(printf '%s' "$chunk") > "$all.tmp" && mv "$all.tmp" "$all"
  [ "$n" -lt 100 ] && break
  page=$((page + 1))
done

plan=$(jq --arg from "$KEEP_FROM" '
  ($from | split(".") | map(tonumber)) as $f
  | def ver($t): ($t | capture("^(?<a>[0-9]+)\\.(?<b>[0-9]+)(\\.(?<c>[0-9]+))?(-(amd64|arm64))?$")
                  | [(.a|tonumber), (.b|tonumber), ((.c // "-1")|tonumber)]);
    def release($t): $t | test("^[0-9]+\\.[0-9]+\\.[0-9]+(-(amd64|arm64))?$");
    def keeptag($t):
      if ($t | test("^[0-9]+\\.[0-9]+$")) then (ver($t)[0:2] >= $f[0:2])
      elif release($t) then (ver($t) >= $f)
      else false end;
    def sig($t): $t | test("^sha256-[0-9a-f]{64}(\\.sig|\\.att)?$");
    def sigdigest($t): "sha256:" + ($t | sub("^sha256-"; "") | sub("\\.(sig|att)$"; ""));
  [ .[] | {id, digest: .name, tags: (.metadata.container.tags // [])} ] as $v
  | ($v | map(select(any(.tags[]; keeptag(.))) | .digest)) as $kept
  | $v | map(
      if (.tags | length) == 0 then . + {action: "keep-untagged"}
      elif any(.tags[]; keeptag(.)) then . + {action: "keep", release: any(.tags[]; release(.) and keeptag(.))}
      elif all(.tags[]; sig(.)) and any(.tags[]; sigdigest(.) as $d | $kept | index($d)) then . + {action: "keep"}
      else . + {action: "delete"} end)
' "$all")

count() { jq "[.[] | select($1)] | length" <<<"$plan"; }
link() { echo "https://github.com/orgs/$ORG/packages/container/$PKG/$1"; }
echo "Versions: $(jq length <<<"$plan")  keep: $(count '.action=="keep"')  untagged (kept): $(count '.action=="keep-untagged"')  delete: $(count '.action=="delete"')  (keeping $KEEP_FROM and later)"
if [ "$(count '.release == true')" -eq 0 ]; then
  echo "refused: this would keep no release of $KEEP_FROM or later; nothing deleted" >&2
  exit 3
fi
echo
echo "To delete:"
jq -r '.[] | select(.action=="delete") | "\(.id)\t\(.tags|join(", "))"' <<<"$plan" | while IFS=$'\t' read -r id tags; do
  printf '  %-40s %s\n' "$tags" "$(link "$id")"
done
echo
echo "Untagged, kept (check by hand if you want them gone):"
jq -r '.[] | select(.action=="keep-untagged") | .id' <<<"$plan" | while read -r id; do echo "  $(link "$id")"; done

echo
if [ "$DELETE" = 1 ]; then
  jq -r '.[] | select(.action=="delete") | .id' <<<"$plan" | while read -r id; do
    gh api -X DELETE "/orgs/$ORG/packages/container/$PKG/versions/$id" >/dev/null
    echo "deleted $id"
  done
else
  echo "Nothing deleted. Run again with --delete to delete the list above."
fi
