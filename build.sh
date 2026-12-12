#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: ./build.sh <command>

Commands:
    setup      One-time: submodule init (recursive), player dist fetch, BoringSSL fetch+build, CMake configure (release)
    lib        Build the tree (libquicsrt + srt fork + lsquic)
    gateway    Build the QuicSRT-gateway binary
    test       Run tests via ctest (release)
    web-dist   Fetch the player dist (pinned WEB_DIST_TAG; WEB_DIST_TAG=latest tracks the newest release) into web/dist, then re-run cmake configure
EOF
}

# Same pin libquicsrt builds with (its build.sh): 0.20261105.0, whose default
# key exchange is the ML-KEM hybrid. lsquic's CI still pins 0.20250807.0;
# this repo tracks libquicsrt.
BORINGSSL_COMMIT=3dc4b63808921e914a3fb1fa61869abc3938781b

# The player (web/dist) is EMBEDDED into the binary at compile time.
# The dist is never built here: it is fetched from a QuicSRT-wasm
# release artifact — the C++/emscripten player (its ci publishes every
# master push as dev-<sha>, v* tags as stable cuts), engineered in the
# same zip shape. One source of truth for the player, matching what
# the deployed gateway serves via web_root.
# The pin keeps CI reproducible: releases/latest can move between a
# commit and its CI run, shipping an untested player. Bump it in the
# commit that refreshes the dist; WEB_DIST_TAG=latest restores tracking.
WEB_DIST_TAG="${WEB_DIST_TAG:-dev-fbddb8f}"
WEB_DIST_LATEST_RELEASE=https://github.com/maxolgi/QuicSRT-wasm/releases/latest
WEB_DIST_ASSET=quicsrt-wasm-dist.zip

# Fetch the player dist into web/dist (gitignored). Requires curl + unzip.
fetch_web_dist() {
    command -v curl >/dev/null 2>&1 || { echo "build.sh: curl is required to fetch the player dist" >&2; exit 1; }
    command -v unzip >/dev/null 2>&1 || { echo "build.sh: unzip is required to unpack the player dist" >&2; exit 1; }
    local tag
    if [ -n "${WEB_DIST_TAG}" ] && [ "${WEB_DIST_TAG}" != "latest" ]; then
        tag=${WEB_DIST_TAG}
    else
        # Resolve the tag WITHOUT the REST API: api.github.com is rate-limited
        # per IP (60/h unauthenticated; shared CI runner IPs exhaust it - seen
        # as a curl 22 / HTTP 403 killing ./build.sh setup in tsan runs).
        # /releases/latest redirects to /releases/tag/<tag> and github.com
        # serves that redirect freely. The || true matters: with pipefail a
        # failed curl would abort the script before the friendly error below.
        tag=$(curl -fsSL -o /dev/null -w '%{url_effective}' "${WEB_DIST_LATEST_RELEASE}" | sed -n 's|.*/tag/||p' || true)
        [ -n "${tag}" ] || { echo "build.sh: cannot resolve the latest QuicSRT-wasm release" >&2; exit 1; }
    fi
    local tmp
    tmp=$(mktemp -d)
    if ! curl -fsSL "https://github.com/maxolgi/QuicSRT-wasm/releases/download/${tag}/${WEB_DIST_ASSET}" -o "${tmp}/dist.zip"; then
        rm -rf "${tmp}"
        echo "build.sh: cannot download ${WEB_DIST_ASSET} from ${tag}" >&2
        exit 1
    fi
    rm -rf web/dist
    mkdir -p web/dist
    unzip -q "${tmp}/dist.zip" -d web/dist
    rm -rf "${tmp}"
    echo "build.sh: player dist ${tag} -> web/dist (embedded at compile time)"
}

# BoringSSL is fetched (not a submodule, gitignored by libquicsrt) into the
# libquicsrt checkout and built out-of-source; idempotent: no-op clone when
# the pin matches, fetch+checkout otherwise, incremental rebuild when
# already built.
setup_boringssl() {
    local bssl=deps/libquicsrt/deps/boringssl
    if [ ! -d "$bssl/.git" ]; then
        git clone https://github.com/google/boringssl.git "$bssl"
    fi
    if [ "$(git -C "$bssl" rev-parse HEAD)" != "$BORINGSSL_COMMIT" ]; then
        git -C "$bssl" fetch origin
        git -C "$bssl" checkout -f "$BORINGSSL_COMMIT"
    fi
    cmake -S "$bssl" -B "$bssl/build" \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
    cmake --build "$bssl/build" -j "$(nproc)"
}

case "${1:-}" in
    setup)
        # libquicsrt declares the srt fork and lsquic submodules; lsquic in
        # turn declares ls-qpack/ls-hpack, so --recursive.
        git submodule update --init --recursive
        fetch_web_dist
        setup_boringssl
        cmake --preset release -DQUICSRT_ENABLE_WT=ON
        ;;
    lib)
        cmake --build --preset release
        ;;
    gateway)
        cmake --build --preset release --target QuicSRT-gateway
        ;;
    test)
        # --parallel with no count = one job per core. Tests that share a
        # preferred port (4434/9100...) probe-bind and fall back to
        # ephemeral, so concurrent runs are safe by design.
        ctest --preset release --parallel
        ;;
    web-dist)
        # Refresh the embedded player: fetch + re-configure (the asset
        # table is generated at configure time), then rebuild via lib/gateway.
        fetch_web_dist
        cmake --preset release -DQUICSRT_ENABLE_WT=ON
        ;;
    -h | --help | help)
        usage
        ;;
    *)
        usage >&2
        exit 1
        ;;
esac
