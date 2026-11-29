#!/usr/bin/env bash
# build-release.sh — build the echoeye release binary with the release
# pubkey baked in (DECISIONS §6, §7: binary-releases).
#
# Usage:
#   ./build-release.sh [--pubkey <file>] [--target <triple>]
#
#   --pubkey <file>   64 hex chars — the PUBLIC key printed by
#                     `echoeye release keygen`. Default: `release.pubkey`
#                     next to this script (the production key). Stand builds
#                     pass the file with the stand key instead. A relative
#                     path is relative to the caller's directory.
#   --target <triple> target triple for `cargo build --release --target`.
#                     Default: the host target (x86_64-unknown-linux-gnu
#                     today — musl is a separate decision, DECISIONS §11).
#                     With --target the artifact is target/<triple>/release/.
#
# ECHOEYE_RELEASE_PUBKEY already set in the environment wins over --pubkey.
#
# Prints the artifact path, version, sha256, size and the pubkey, and fails
# if the key did not make it into the binary. Nothing secret is read here:
# the private key belongs to `echoeye release publish`, not to the build.
#
# Runs from the script's directory (the repo root), never the caller's cwd.
# Errors are explicit, so no `set -e`; an unset variable is an error (`set -u`).

set -u

fail() {
    echo "build-release: $*" >&2
    exit 1
}

self=$(readlink -f "$0") || fail "cannot resolve $0"
here=$(dirname "$self") || fail "cannot resolve the script directory"
caller=$PWD
cd "$here" || fail "cannot cd to $here"

pubkey_file=$here/release.pubkey
target=
while [ $# -gt 0 ]; do
    case "$1" in
        --pubkey)
            [ $# -ge 2 ] || fail "--pubkey needs a file"
            pubkey_file=$2
            case "$pubkey_file" in
                /*) ;;
                *) pubkey_file=$caller/$pubkey_file ;;
            esac
            shift 2
            ;;
        --target)
            [ $# -ge 2 ] || fail "--target needs a triple"
            target=$2
            shift 2
            ;;
        *)
            fail "unknown argument: $1 (usage: build-release.sh [--pubkey <file>] [--target <triple>])"
            ;;
    esac
done

if [ -n "${ECHOEYE_RELEASE_PUBKEY:-}" ]; then
    pubkey=$ECHOEYE_RELEASE_PUBKEY
    source=environment
else
    [ -f "$pubkey_file" ] || fail "no pubkey file $pubkey_file: run 'echoeye release keygen', keep the private key outside the repo (DECISIONS §6) and put the printed public key into that file"
    pubkey=$(tr -d '[:space:]' < "$pubkey_file") || fail "cannot read $pubkey_file"
    source=$pubkey_file
fi
printf '%s' "$pubkey" | grep -q -E '^[0-9a-fA-F]{64}$' || fail "$source is not a 64-hex ed25519 public key"
pubkey=$(printf '%s' "$pubkey" | tr 'A-F' 'a-f') || fail "cannot normalize the pubkey"
export ECHOEYE_RELEASE_PUBKEY=$pubkey

cargo_bin=$(command -v cargo 2>/dev/null || true)
if [ -z "$cargo_bin" ] && [ -x "$HOME/.cargo/bin/cargo" ]; then
    cargo_bin=$HOME/.cargo/bin/cargo
fi
[ -n "$cargo_bin" ] || fail "cargo not found in PATH"

build_cmd=("$cargo_bin" build --release)
if [ -n "$target" ]; then
    build_cmd+=(--target "$target")
    artifact=target/$target/release/echoeye
else
    artifact=target/release/echoeye
fi
"${build_cmd[@]}" || fail "cargo build failed (see the cargo output above)"
[ -f "$artifact" ] || fail "no artifact at $artifact"

# The key must be IN the binary: an artifact that cargo did not rebuild with
# this key is worse than no artifact. The exported value is lower-case, so is
# the baked-in one.
if ! grep -q -a -F "$pubkey" "$artifact"; then
    fail "the artifact does not contain the release pubkey: it was not baked in, do not publish it"
fi

sha=$(sha256sum "$artifact") || fail "cannot hash $artifact"
sha=${sha%% *}
size=$(stat -c %s "$artifact") || fail "cannot stat $artifact"
version=$("$artifact" --version) || fail "$artifact --version failed"

echo "artifact : $here/$artifact"
echo "version  : $version"
echo "sha256   : $sha"
echo "size     : $size bytes"
echo "pubkey   : $pubkey"
echo "next     : echoeye release publish --artifact $here/$artifact --dir <seed node directory> --key ~/.config/echoeye/release.key"
