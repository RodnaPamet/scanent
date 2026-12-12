#!/usr/bin/env bash
# scanent launcher: runs the scanner's container image with the hardened line
# the documentation gives, and mounts what the configuration names (#104).
#
#   ./scanent.sh [--runtime docker|podman] [--env-file <file>] <command> [arguments]
#
# The image is pinned by digest when this file is built for a release
# (scripts/build-launcher-zip.js); nothing else is ever run. Every path the
# configuration names is mounted at the SAME path inside the container, so a
# configuration written through this launcher names this computer's own
# paths, and reads the same here, in a portable zip and on the host. The
# paths come from the scanner's own `mounts` command: there is one parser of
# the configuration, the scanner's.
#
# Every run: --rm --read-only --cap-drop ALL --security-opt no-new-privileges,
# as the invoking user. Commands that need no network (init, keygen, hosts,
# mounts, verify, diff, share, public-key, help) run with --network none.
# Credentials reach the container only through --env-file; this script never
# reads or prints a value, only the NAME_FILE paths.
#
# Read it before you run it. Bash 3.2 or later (macOS's own bash is enough).
set -euo pipefail

IMAGE='@IMAGE@'
VERSION='@VERSION@'
IDENTITY_PREFIX='https://github.com/RodnaPamet/scanent/.github/workflows/release.yml@refs/tags/v'
ISSUER='https://token.actions.githubusercontent.com'

die() {
    printf 'scanent.sh: %s\n' "$1" >&2
    exit "${2:-1}"
}

# A test may run an image it built; a released launcher never does.
if [ "${SCANENT_LAUNCHER_TEST:-}" = 1 ] && [ -n "${SCANENT_IMAGE:-}" ]; then
    IMAGE="$SCANENT_IMAGE"
fi
case "$IMAGE" in
    @*) die 'this launcher was not built for a release: no image is pinned in it' ;;
esac

# --- The launcher's own options, anywhere before the command ---------------
runtime=''
env_file=''
args=()
while [ $# -gt 0 ]; do
    case "$1" in
        --runtime) [ $# -ge 2 ] || die '--runtime takes docker or podman' 2; runtime="$2"; shift 2 ;;
        --runtime=*) runtime="${1#--runtime=}"; shift ;;
        --env-file) [ $# -ge 2 ] || die '--env-file takes a file' 2; env_file="$2"; shift 2 ;;
        --env-file=*) env_file="${1#--env-file=}"; shift ;;
        *) args+=("$1"); shift ;;
    esac
done
case "$runtime" in
    '') if command -v podman > /dev/null 2>&1; then runtime=podman
        elif command -v docker > /dev/null 2>&1; then runtime=docker
        else die 'neither podman nor docker is installed'
        fi ;;
    docker | podman) command -v "$runtime" > /dev/null 2>&1 || die "$runtime is not installed" ;;
    *) die '--runtime takes docker or podman' 2 ;;
esac

# --- Who the scanner runs as -----------------------------------------------
uid="$(id -u)"
gid="$(id -g)"
run=(run --rm --read-only --cap-drop ALL --security-opt no-new-privileges)
if [ "$runtime" = podman ]; then
    # keep-id maps this user to the same uid inside: the files it writes are yours.
    run+=(--userns=keep-id --user "$uid:$gid")
elif "$runtime" info --format '{{.SecurityOptions}}' 2> /dev/null | grep -q 'name=rootless'; then
    # Rootless Docker: uid 0 inside is this user outside, and holds no capability.
    run+=(--user 0:0)
else
    run+=(--user "$uid:$gid")
fi
# SELinux enforcing: no label is changed on your files; this one container is
# not SELinux-confined instead. Its other limits stay.
if command -v getenforce > /dev/null 2>&1 && [ "$(getenforce 2> /dev/null || true)" = Enforcing ]; then
    run+=(--security-opt label=disable)
fi

# --- Paths -----------------------------------------------------------------
# Absolute, with links and .. resolved: the scanner refuses a `..` segment, and
# a path must be the same on both sides of the mount.
absolute_existing() {
    [ -e "$1" ] || die "$1 does not exist" 4
    if [ -d "$1" ]; then (cd -P -- "$1" && pwd -P); else
        printf '%s/%s\n' "$(cd -P -- "$(dirname -- "$1")" && pwd -P)" "$(basename -- "$1")"
    fi
}
check_path() {
    case "$1" in
        *,* | *:*) die "$1: a path with a comma or a colon cannot be mounted" 4 ;;
    esac
}
make_private_dir() {
    if [ ! -e "$1" ]; then
        mkdir -p -- "$1"
        chmod 0700 -- "$1"
    fi
    [ -d "$1" ] || die "$1 is not a folder" 4
}
mounts=()
mount_ro() { check_path "$1"; mounts+=(--mount "type=bind,src=$1,dst=$1,readonly"); }
mount_rw() { check_path "$1"; mounts+=(--mount "type=bind,src=$1,dst=$1"); }

# --- Verify the image once per digest, when cosign is here ------------------
verify_image() {
    [ "${SCANENT_LAUNCHER_TEST:-}" = 1 ] && return 0
    local digest="${IMAGE##*@}"
    local marker="${XDG_CACHE_HOME:-$HOME/.cache}/scanent/verified/${digest#sha256:}"
    [ -e "$marker" ] && return 0
    if ! command -v cosign > /dev/null 2>&1; then
        printf 'scanent.sh: cosign is not installed, so the image was not checked here; VERIFY.md says how\n' >&2
        return 0
    fi
    cosign verify "$IMAGE" --certificate-identity "$IDENTITY_PREFIX$VERSION" --certificate-oidc-issuer "$ISSUER" > /dev/null \
        || die "the image's signature did not verify; nothing was run"
    mkdir -p -- "$(dirname -- "$marker")" && : > "$marker"
}

# --- The NAME_FILE paths of an env file, never a value ----------------------
file_vars=()
read_file_vars() {
    local line name
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in '#'* | '') continue ;; esac
        name="${line%%=*}"
        case "$name" in
            *_FILE | NODE_EXTRA_CA_CERTS) ;;
            *) continue ;;
        esac
        printf '%s' "$name" | grep -Eq '^[A-Za-z_][A-Za-z0-9_]*$' || continue
        file_vars+=(-e "$line")
    done < "$1"
}

set -- ${args[@]+"${args[@]}"}
command="${1:-help}"
[ $# -gt 0 ] && shift
out_args=()
network=()

case "$command" in
    help | --help | -h)
        verify_image
        exec "$runtime" "${run[@]}" --network none "$IMAGE" help ;;

    init)
        dir="$PWD/scanent"
        while [ $# -gt 0 ]; do
            case "$1" in
                --dir) [ $# -ge 2 ] || die '--dir takes a folder' 2; dir="$2"; shift 2 ;;
                --dir=*) dir="${1#--dir=}"; shift ;;
                --answers | --returned)
                    [ $# -ge 2 ] || die "$1 takes a file" 2
                    file="$(absolute_existing "$2")"; mount_ro "$file"; out_args+=("$1" "$file"); shift 2 ;;
                --answers=* | --returned=*)
                    file="$(absolute_existing "${1#*=}")"; mount_ro "$file"; out_args+=("${1%%=*}" "$file"); shift ;;
                *) out_args+=("$1"); shift ;;
            esac
        done
        make_private_dir "$dir"
        dir="$(absolute_existing "$dir")"
        mount_rw "$dir"
        tty=(-i)
        [ -t 0 ] && [ -t 1 ] && tty=(-it)
        verify_image
        # SCANENT_PORTABLE: the results folder defaults to <dir>/out, a path of this computer's.
        exec "$runtime" "${run[@]}" "${tty[@]}" --network none -e SCANENT_PORTABLE=1 "${mounts[@]}" \
            "$IMAGE" init --dir "$dir" ${out_args[@]+"${out_args[@]}"} ;;

    keygen)
        while [ $# -gt 0 ]; do
            case "$1" in
                --out | --add-ml-dsa)
                    [ $# -ge 2 ] || die "$1 takes a file" 2
                    parent="$(dirname -- "$2")"; [ -d "$parent" ] || die "$parent does not exist" 4
                    file="$(absolute_existing "$parent")/$(basename -- "$2")"
                    mount_rw "$(dirname -- "$file")"; out_args+=("$1" "$file"); shift 2 ;;
                *) out_args+=("$1"); shift ;;
            esac
        done
        verify_image
        exec "$runtime" "${run[@]}" --network none ${mounts[@]+"${mounts[@]}"} "$IMAGE" keygen ${out_args[@]+"${out_args[@]}"} ;;

    verify | diff)
        while [ $# -gt 0 ]; do
            case "$1" in
                --trust-key | --format) [ $# -ge 2 ] || die "$1 takes a value" 2; out_args+=("$1" "$2"); shift 2 ;;
                -*) out_args+=("$1"); shift ;;
                *) file="$(absolute_existing "$1")"; mount_ro "$(dirname -- "$file")"; out_args+=("$file"); shift ;;
            esac
        done
        verify_image
        exec "$runtime" "${run[@]}" --network none ${mounts[@]+"${mounts[@]}"} "$IMAGE" "$command" ${out_args[@]+"${out_args[@]}"} ;;

    doctor | hosts | mounts | scan | schedule | public-key | share | assess | support-bundle) ;;

    *) die "unknown command: $command; run './scanent.sh help' for every command" 2 ;;
esac

# --- A command that reads a configuration ----------------------------------
config=''
mounts_out=()
while [ $# -gt 0 ]; do
    case "$1" in
        --config) [ $# -ge 2 ] || die '--config takes a file' 2; config="$(absolute_existing "$2")"; out_args+=(--config "$config"); shift 2 ;;
        --config=*) config="$(absolute_existing "${1#--config=}")"; out_args+=(--config "$config"); shift ;;
        --out | --runs)
            [ $# -ge 2 ] || die "$1 takes a path" 2
            if [ "$command" = support-bundle ] && [ "$1" = --out ]; then
                # support-bundle --out is a new file: its folder is written.
                parent="$(absolute_existing "$(dirname -- "$2")")"
                mount_rw "$parent"; out_args+=(--out "$parent/$(basename -- "$2")")
            elif [ "$1" = --runs ]; then
                runs="$(absolute_existing "$2")"; mount_ro "$runs"; out_args+=(--runs "$runs")
            else
                make_private_dir "$2"
                out="$(absolute_existing "$2")"; mounts_out=(--out "$out"); out_args+=(--out "$out")
            fi
            shift 2 ;;
        *) out_args+=("$1"); shift ;;
    esac
done
[ -n "$config" ] || die "usage: ./scanent.sh $command --config <file> ..." 2
config_dir="$(dirname -- "$config")"

if [ -z "$env_file" ] && [ -f "$config_dir/scanent.env" ]; then env_file="$config_dir/scanent.env"; fi
envs=()
if [ -n "$env_file" ]; then
    env_file="$(absolute_existing "$env_file")"
    read_file_vars "$env_file"
    envs=(--env-file "$env_file")
fi

verify_image

# Ask the scanner what to mount: offline, and given the NAME_FILE paths only.
check_path "$config_dir"
listed="$("$runtime" "${run[@]}" --network none ${file_vars[@]+"${file_vars[@]}"} \
    --mount "type=bind,src=$config_dir,dst=$config_dir,readonly" \
    "$IMAGE" mounts --config "$config" --format lines ${mounts_out[@]+"${mounts_out[@]}"})" \
    || die 'the scanner could not read the configuration; run doctor for the reason' 4
while IFS="$(printf '\t')" read -r access path; do
    [ -n "$path" ] || continue
    if [ "$access" = rw ]; then
        make_private_dir "$path"
        mount_rw "$path"
    else
        [ -e "$path" ] || die "the configuration names $path, which does not exist on this computer; a configuration for this launcher names this computer's own paths" 4
        mount_ro "$path"
    fi
done <<EOF
$listed
EOF

case "$command" in
    hosts | mounts | share | public-key) network=(--network none) ;;
esac
exec "$runtime" "${run[@]}" ${network[@]+"${network[@]}"} ${envs[@]+"${envs[@]}"} ${mounts[@]+"${mounts[@]}"} \
    "$IMAGE" "$command" ${out_args[@]+"${out_args[@]}"}
