#!/bin/sh
set -eu
# Input directory contains the seven original release artifacts.
version=$1
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
out=$(realpath "$2")
src=$(dirname "$(realpath "$0")")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for cpu in aarch64 armv7 x86_64; do
    case "$cpu" in
        aarch64) arch=aarch64_generic; suffix=musl-default ;;
        armv7) arch=arm_cortex-a7_neon-vfpv4; suffix=musleabihf ;;
        x86_64) arch=x86_64; suffix=musl ;;
    esac
    xz -dc "$out/rillroute-v$version-linux-$cpu-$suffix.xz" > "$tmp/rillroute"
    chmod 755 "$tmp/rillroute"
    docker run --rm --network none -v "$src:/pkg:ro" -v "$tmp:/input:ro" -v "$out:/dist" \
        alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 \
        sh /pkg/package.sh "$version" "$arch" /input/rillroute /dist
done
