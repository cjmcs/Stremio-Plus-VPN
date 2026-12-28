#!/usr/bin/env bash
# Restore the build caches under .deps/ from the archives kept in
# source-archives/, without network access. Safe to run again.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/toolchain-env.sh"
export TAR_OPTIONS="${TAR_OPTIONS:-} --no-same-owner"
SRC="$STREMIO_ROOT/source-archives"
DEPS="$STREMIO_ROOT/.deps"
BP_REV=f98de734b68b0b980d38ff03a330066afd6ae16d
MKPFS_REV=6cb8313dfe0c988ac52617794553f343243d3a56
PORTS_HASH=a85f65de418a8e6a898c6c3e3c870d50fff7618a200e4dd59ea9692af6ecec4d
GO_ROOT="$DEPS/go1.27.1-ps5"

for tool in git python3 sha256sum tar patch; do
    command -v "$tool" >/dev/null || { echo "Missing $tool; see BUILDING.md" >&2; exit 2; }
done
(cd "$SRC" && sha256sum --check --strict --quiet SHA256SUMS)

put() { # source destination; never replaces a different cached file
    if [[ -e $2 ]]; then
        cmp -s -- "$1" "$2" || { echo "Cached file differs, not replaced: $2" >&2; exit 2; }
        return
    fi
    mkdir -p -- "$(dirname -- "$2")"
    cp -- "$1" "$2.part"
    mv -- "$2.part" "$2"
}

restore_git() { # name directory revision
    local bundle="$SRC/git/$1.bundle" dir=$2 rev=$3
    if ! git -C "$dir" rev-parse --verify HEAD >/dev/null 2>&1; then
        mkdir -p -- "$dir"
        git -C "$dir" init -q
        # The snapshot is shallow; Git needs its boundary to accept the fetch.
        cp -- "$SRC/git/$1.shallow" "$dir/.git/shallow"
        git -C "$dir" fetch -q --no-tags "$bundle" HEAD
        git -C "$dir" checkout -q --detach FETCH_HEAD
    fi
    [[ $(git -C "$dir" rev-parse HEAD) == "$rev" ]] || {
        echo "$dir is not at $rev" >&2; exit 2;
    }
}

# Media sources for tools/setup-vlc.sh.
while read -r _ name; do
    put "$SRC/$name" "$DEPS/vlc/dl/$name"
done < "$STREMIO_ROOT/vendor/vlc-ps5/sources.sha256"

# SDK, PacBrew ports and OpenGL for tools/setup-toolchain.sh.
put "$SRC/toolchain/ps5-payload-sdk-v0.42.zip" "$DEPS/downloads/ps5-payload-sdk-v0.42.zip"
put "$SRC/toolchain/ps5-opengl-sdk-1.0.0-repack.tar.gz" \
    "$DEPS/downloads/ps5-opengl-sdk-1.0.0-repack.tar.gz"
PORTS="$DEPS/downloads/ps5-payload-dev-v0.40.2.tar.gz"
if ! printf '%s  %s\n' "$PORTS_HASH" "$PORTS" | sha256sum --check --status 2>/dev/null; then
    # Stored in pieces: GitHub rejects files larger than 100 MB.
    cat "$SRC"/toolchain/ps5-payload-dev-v0.40.2.tar.gz.part* > "$PORTS.part"
    printf '%s  %s\n' "$PORTS_HASH" "$PORTS.part" | sha256sum --check --strict --quiet
    mv -- "$PORTS.part" "$PORTS"
fi

restore_git ps5-native-app-boilerplate "$BOILERPLATE_DIR" "$BP_REV"
put "$SRC/toolchain/zlib-1.3.2.tar.gz" "$BOILERPLATE_DIR/.deps/native/zlib/zlib-1.3.2.tar.gz"

# MkPFS, installed as the boilerplate's packaging step would install it.
MKPFS="$BOILERPLATE_DIR/.deps/MkPFS"
restore_git MkPFS "$MKPFS" "$MKPFS_REV"
VENV="$MKPFS/.venv-linux"
if [[ ! -f $VENV/.boilerplate-revision || $(<"$VENV/.boilerplate-revision") != "$MKPFS_REV" ]]; then
    [[ -x $VENV/bin/python ]] || python3 -m venv "$VENV"
    PIP_NO_INDEX=1 PIP_FIND_LINKS="$SRC/wheels" "$VENV/bin/python" -m pip install \
        --disable-pip-version-check --quiet "$MKPFS"
    printf '%s\n' "$MKPFS_REV" > "$VENV/.boilerplate-revision"
fi

# WireGuard sidecar inputs: launcher source, Go modules and the patched Go.
put "$SRC/go/ps5-tailscale-872a4e9e.tar.gz" "$DEPS/downloads/ps5-tailscale-872a4e9e.tar.gz"
if [[ ! -d $DEPS/go-modules/download ]]; then
    mkdir -p -- "$DEPS/go-modules"
    tar -xf "$SRC/go/go-modules.tar" -C "$DEPS/go-modules"
fi
if [[ ! -x $GO_ROOT/bin/go ]]; then
    if command -v go >/dev/null; then
        rm -rf -- "$GO_ROOT.build"
        mkdir -p -- "$GO_ROOT.build"
        tar -xzf "$SRC"/go/go-1.27.1-*.tar.gz -C "$GO_ROOT.build" --strip-components=1
        patch -d "$GO_ROOT.build" -p1 --quiet < "$SRC/go/go1.27.1-ps5.patch"
        (cd "$GO_ROOT.build/src" &&
            GOROOT_BOOTSTRAP=$(GOTOOLCHAIN=local go env GOROOT) GOTOOLCHAIN=local \
            GOROOT_FINAL= ./make.bash >"$DEPS/go1.27.1-ps5.build.log" 2>&1) || {
            echo "Patched Go build failed; see $DEPS/go1.27.1-ps5.build.log" >&2; exit 2;
        }
        mv -- "$GO_ROOT.build" "$GO_ROOT"
    else
        echo "Host Go not found: the patched Go was not built and the WireGuard sidecar will be skipped." >&2
    fi
fi
echo "Dependency caches restored under $DEPS."
