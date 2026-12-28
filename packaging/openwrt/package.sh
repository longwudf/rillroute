#!/bin/sh
# Run inside the pinned apk-tools container. Arguments: version, architecture, ELF, output directory.
set -eu
umask 022
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1704067200
version=$1
arch=$2
bin=$(realpath "$3")
out=$(realpath "$4")
src=$(dirname "$(realpath "$0")")
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
case "$arch" in
    aarch64_generic) machine=183 ;;
    arm_cortex-a7_neon-vfpv4) machine=40 ;;
    x86_64) machine=62 ;;
    *) exit 2 ;;
esac
test "$(od -An -tu2 -j18 -N2 "$bin" | tr -d ' ')" = "$machine"
grep -Fq "$version" "$bin"
if [ "$arch" = x86_64 ]; then
    test "$("$bin" -v)" = "RillRoute $version"
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
mkdir -p root/usr/bin root/etc/init.d root/etc/rillroute control ipk check/ipk check/apk
cp "$bin" root/usr/bin/rillroute
cp "$src/rillroute.init" root/etc/init.d/rillroute
cp "$src/config.yaml" root/etc/rillroute/config.yaml
chmod 755 root/usr/bin/rillroute root/etc/init.d/rillroute
chmod 600 root/etc/rillroute/config.yaml
sh -n root/etc/init.d/rillroute
v=$version-r1
base=$out/rillroute_$v"_"$arch
cat > control/control <<EOF
Package: rillroute
Version: $v
Architecture: $arch
Maintainer: RillRoute
Section: net
Priority: optional
License: GPL-3.0-only
Installed-Size: $(wc -c < "$bin")
Description: Lightweight Rust routing engine
EOF
echo /etc/rillroute/config.yaml > control/conffiles
echo 2.0 > ipk/debian-binary
find root control -exec touch -t 202401010000.00 {} \;
tar -czf ipk/control.tar.gz -C control ./control ./conffiles
tar -czf ipk/data.tar.gz -C root ./etc/init.d/rillroute ./etc/rillroute/config.yaml ./usr/bin/rillroute
touch -t 202401010000.00 ipk/*
tar -czf "$base.ipk" -C ipk ./debian-binary ./control.tar.gz ./data.tar.gz
apk mkpkg -I name:rillroute -I version:"$v" -I arch:"$arch" -I license:GPL-3.0-only \
    -I description:'Lightweight Rust routing engine' -F root -o "$base.apk"
tar -xzf "$base.ipk" -C check
test "$(cat check/debian-binary)" = 2.0
tar -xzf check/control.tar.gz -C check
cmp control/control check/control
cmp control/conffiles check/conffiles
tar -xzvf check/data.tar.gz -C check/ipk
apk verify --allow-untrusted "$base.apk"
apk adbdump "$base.apk" > metadata
grep -Fx '  name: rillroute' metadata
grep -Fx "  arch: $arch" metadata
grep -Fx "  version: $v" metadata
apk extract --allow-untrusted --destination check/apk "$base.apk"
for path in usr/bin/rillroute etc/init.d/rillroute etc/rillroute/config.yaml; do
    for format in ipk apk; do
        cmp "root/$path" "check/$format/$path"
        test "$(stat -c %a "root/$path")" = "$(stat -c %a "check/$format/$path")"
    done
done
