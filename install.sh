#!/bin/sh
set -eu

fail() {
    printf 'litedrop installer: %s\n' "$*" >&2
    exit 1
}

[ "$(uname -s)" = Linux ] || fail 'this installer is for Linux'

cpu=$(uname -m)
case "$cpu" in
    x86_64) arch=amd64 ;;
    i[3-6]86) arch=386 ;;
    aarch64) arch=arm64 ;;
    armv7l|armv8l) arch=arm-v7 ;;
    riscv64) arch=riscv64 ;;
    *) fail "no Linux build for $cpu" ;;
esac

for tool in curl awk sha256sum tar mktemp install; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

bin_dir=${LITEDROP_BIN_DIR:-"$HOME/.local/bin"}
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/litedrop-install.XXXXXX")
staged=''

cleanup() {
    if [ -n "$staged" ]; then
        rm -f -- "$staged"
    fi
    rm -f -- "$work_dir/SHA256SUMS.txt" "$work_dir/archive.tar.gz" "$work_dir/litedrop"
    rmdir -- "$work_dir"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

download() {
    curl --fail --silent --show-error --location --retry 2 \
        --proto '=https' --proto-redir '=https' --output "$2" "$1"
}

releases=https://github.com/mitiya/litedrop/releases
manifest="$work_dir/SHA256SUMS.txt"
download "$releases/latest/download/SHA256SUMS.txt" "$manifest" ||
    fail 'could not download SHA256SUMS.txt'

suffix="-linux-$arch.tar.gz"
entry=$(awk -v suffix="$suffix" '
    NF == 2 && length($1) == 64 && $1 !~ /[^0-9A-Fa-f]/ &&
        $2 ~ /^litedrop-v[0-9][0-9A-Za-z.+-]*$/ &&
        substr($2, length($2) - length(suffix) + 1) == suffix {
        print $1, $2
        matches++
    }
    END { if (matches != 1) exit 1 }
' "$manifest") || fail "expected one checksum for Linux $arch"

checksum=${entry%% *}
asset=${entry#* }
tag=${asset#litedrop-}
tag=${tag%"$suffix"}

# Use the version from the manifest so both downloads come from the same release.
download "$releases/download/$tag/$asset" "$work_dir/archive.tar.gz" ||
    fail "could not download $asset"
(cd "$work_dir" && printf '%s  archive.tar.gz\n' "$checksum" | sha256sum -c --status) ||
    fail "SHA-256 check failed for $asset"

tar -xOzf "$work_dir/archive.tar.gz" litedrop > "$work_dir/litedrop" ||
    fail "could not extract litedrop from $asset"
[ -s "$work_dir/litedrop" ] || fail "the binary in $asset is empty"

mkdir -p -- "$bin_dir"
staged=$(mktemp "$bin_dir/.litedrop.XXXXXX")
install -m 0755 -- "$work_dir/litedrop" "$staged"
mv -fT -- "$staged" "$bin_dir/litedrop"
staged=''

printf 'Installed litedrop %s to %s\n' "$tag" "$bin_dir/litedrop"
case ":${PATH:-}:" in
    *":$bin_dir:"*) ;;
    *) printf 'Add %s to PATH to run litedrop by name.\n' "$bin_dir" ;;
esac
