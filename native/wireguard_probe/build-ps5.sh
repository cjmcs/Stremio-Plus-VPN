#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"
: "${PS5_PAYLOAD_SDK:?Set PS5_PAYLOAD_SDK to the PS5 Payload SDK directory}"
: "${PS5_GO_ROOT:?Set PS5_GO_ROOT to a patched Go 1.27.1 root for PS5}"

if [[ ! -x "$PS5_GO_ROOT/bin/go" || ! -x "$PS5_PAYLOAD_SDK/bin/prospero-clang" ]]; then
    echo "PS5_GO_ROOT or PS5_PAYLOAD_SDK is incomplete" >&2
    exit 2
fi

build_dir="$repo_root/build/wireguard-probe"
output="${OUTPUT:-$script_dir/wireguard-probe.elf}"
mkdir -p -- "$build_dir" "$(dirname -- "$output")"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/wireguard-probe.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT

launcher_archive="$tmp/ps5-tailscale.tar.gz"
launcher_sha256=f46185013815438e84f05bcd03174a0a9faec80664fa456028d933dd2f36a3fd
launcher_cache="$repo_root/.deps/downloads/ps5-tailscale-872a4e9e.tar.gz"
if [[ -f $launcher_cache ]]; then
    cp -- "$launcher_cache" "$launcher_archive"
else
    curl -fL --retry 3 --connect-timeout 20 --max-time 600 \
        -o "$launcher_archive" \
        https://github.com/holdmysocks/ps5-tailscale/archive/872a4e9e9b25fa2605ed21a0c59161654cd24715.tar.gz
fi
printf '%s  %s\n' "$launcher_sha256" "$launcher_archive" | sha256sum --check --strict
mkdir "$tmp/ps5-tailscale"
tar -xzf "$launcher_archive" --strip-components=1 -C "$tmp/ps5-tailscale"
patch -d "$tmp/ps5-tailscale" -p1 --forward < "$script_dir/launcher.patch"

# Use the module copies restored by tools/restore-deps.sh; go.sum still applies.
if [[ -d $repo_root/.deps/go-modules/download ]]; then
    export GOPROXY="file://$repo_root/.deps/go-modules/download"
fi
go_bin="$build_dir/wireguard-probe.bin"
(
    cd -- "$script_dir"
    GOROOT="$PS5_GO_ROOT" GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 \
        GOTOOLCHAIN=local GOFLAGS= \
        "$PS5_GO_ROOT/bin/go" build -mod=readonly -buildmode=pie -trimpath \
        -ldflags='-s -w' -o "$go_bin" .
)

temporary_output="$output.tmp.$$"
trap 'rm -rf -- "$tmp"; rm -f -- "$temporary_output"' EXIT
"$PS5_PAYLOAD_SDK/bin/prospero-clang" -O2 -Wall \
    -I"$tmp/ps5-tailscale/launcher" \
    "-DGO_IMAGE=\"$go_bin\"" \
    '-DPROCESS_NAME="wireguard-probe.elf"' \
    '-DGO_MAXPROCS="2"' \
    -o "$temporary_output" \
    "$tmp/ps5-tailscale/launcher/main.c" \
    "$tmp/ps5-tailscale/launcher/goload.c" \
    "$tmp/ps5-tailscale/launcher/homeicon.c" \
    "$script_dir/launcher/report.c"
mv -- "$temporary_output" "$output"
echo "Built $output"
