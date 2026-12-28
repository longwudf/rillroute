#!/bin/sh
set -eu
# Linux x86_64, Docker, curl, sha256sum. All private material lives in tmpfs.
root=$(dirname "$(realpath "$0")")
bin=$(realpath "$1")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$bin" "$tmp/x86_64-unknown-linux-musl"
chmod 755 "$tmp/x86_64-unknown-linux-musl"
cd "$tmp"
curl -fLsS --retry 3 -O https://github.com/SagerNet/sing-box/releases/download/v1.14.12/sing-box-1.14.12-linux-amd64-musl.tar.gz
curl -fLsS --retry 3 -o xray-25.zip https://github.com/XTLS/Xray-core/releases/download/v25.6.8/Xray-linux-64.zip
sha256sum -c "$root/peers.sha256"
docker build -t rr-interop:local "$root"
docker run --rm --network none --cap-add NET_ADMIN --tmpfs /lab:exec -w /lab \
    -v "$tmp:/input:ro" -v "$root:/suite:ro" rr-interop:local python -u /suite/check.py
