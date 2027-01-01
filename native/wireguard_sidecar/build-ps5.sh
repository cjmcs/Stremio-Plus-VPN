#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"
: "${PS5_PAYLOAD_SDK:?Set PS5_PAYLOAD_SDK to the PS5 Payload SDK directory}"
: "${PS5_GO_ROOT:?Set PS5_GO_ROOT to the patched Go root for PS5}"
mode="${MODE:-sidecar}"
case "$mode" in
    sidecar|diagnostic) ;;
    *) echo "MODE must be sidecar or diagnostic" >&2; exit 2 ;;
esac

if [[ ! -x "$PS5_GO_ROOT/bin/go" || ! -x "$PS5_PAYLOAD_SDK/bin/prospero-clang" ]]; then
    echo "PS5_GO_ROOT or PS5_PAYLOAD_SDK is incomplete" >&2
    exit 2
fi

build_dir="$repo_root/build/wireguard-sidecar"
launcher_dir="$build_dir/ps5-tailscale"
output="${OUTPUT:-$script_dir/wireguard-$mode.elf}"
mkdir -p -- "$build_dir" "$(dirname -- "$output")"
rm -rf -- "$launcher_dir"
mkdir -p -- "$launcher_dir"

launcher_archive="$build_dir/ps5-tailscale.tar.gz"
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
tar -xzf "$launcher_archive" --strip-components=1 -C "$launcher_dir"
patch -d "$launcher_dir" -p1 --forward < "$script_dir/launcher.patch"

# Use the module copies restored by tools/restore-deps.sh; go.sum still applies.
if [[ -d $repo_root/.deps/go-modules/download ]]; then
    export GOPROXY="file://$repo_root/.deps/go-modules/download"
fi
go_bin="$build_dir/wireguard-$mode.bin"
(
    cd -- "$script_dir"
    GOROOT="$PS5_GO_ROOT" GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 \
        GOTOOLCHAIN=local GOFLAGS= \
        "$PS5_GO_ROOT/bin/go" build -mod=readonly -buildmode=pie -trimpath \
        -ldflags="-s -w -X main.buildMode=$mode" -o "$go_bin" .
)

temporary_output="$output.tmp.$$"
trap 'rm -f -- "$temporary_output"' EXIT
"$PS5_PAYLOAD_SDK/bin/prospero-clang" -O2 -Wall \
    -I"$launcher_dir/launcher" \
    "-DGO_IMAGE=\"$go_bin\"" \
    "-DPROCESS_NAME=\"wireguard-$mode.elf\"" \
    '-DGO_MAXPROCS="2"' \
    -o "$temporary_output" \
    "$launcher_dir/launcher/main.c" \
    "$launcher_dir/launcher/goload.c" \
    "$launcher_dir/launcher/homeicon.c" \
    "$script_dir/launcher/report.c"
mv -- "$temporary_output" "$output"
echo "Built $output"
