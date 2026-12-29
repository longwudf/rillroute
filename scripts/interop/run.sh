#!/bin/sh
set -eu
# Linux x86_64, Docker, curl, sha256sum. All private material lives in tmpfs.
root=$(dirname "$(realpath "$0")")
bin=$(realpath "$1")
peers=${RILLROUTE_PEERS:-}
if [ -n "$peers" ]; then peers=$(realpath "$peers"); fi
scripts=$(dirname "$root")
entry=/scripts/interop/check.py
if [ "${2:-}" = bench ]; then entry=/scripts/bench/bench.py; fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$bin" "$tmp/x86_64-unknown-linux-musl"
chmod 755 "$tmp/x86_64-unknown-linux-musl"
cd "$tmp"
if [ -n "$peers" ]; then
    for f in sing-box-1.14.12-linux-amd64-musl.tar.gz xray-25.zip Xray-linux-64.zip; do
        cp "$peers/$f" .
    done
else
    curl -fLsS --retry 3 -O https://github.com/SagerNet/sing-box/releases/download/v1.14.12/sing-box-1.14.12-linux-amd64-musl.tar.gz
    curl -fLsS --retry 3 -o xray-25.zip https://github.com/XTLS/Xray-core/releases/download/v25.6.8/Xray-linux-64.zip
    curl -fLsS --retry 3 -o Xray-linux-64.zip https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip
fi
sha256sum -c "$root/peers.sha256" >&2
if [ -n "$peers" ]; then
    docker image inspect rr-interop:local >/dev/null
else
    docker build -t rr-interop:local "$root" >&2
fi
if command -v cygpath >/dev/null; then
    scripts=$(cygpath -am "$scripts")
    input=$(cygpath -am "$tmp")
    export MSYS_NO_PATHCONV=1
else
    input=$tmp
fi
docker run --rm --network none --cap-add NET_ADMIN --tmpfs /lab:exec -w /lab \
    -v "$input:/input:ro" -v "$scripts:/scripts:ro" rr-interop:local python -Bu "$entry"
