#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Baut das Synology-Paket (.spk) für DNS Sync.
#   ./build.sh                       → dist/DNSSync-x86_64-<version>.spk
#   VERSION=1.0.0-0002 ./build.sh
# Benötigt: go, tar, gzip, sed, md5sum
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
VERSION=${VERSION:-0.9.0-0005}
ARCH=x86_64
DIST="$ROOT/dist"

printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[0-9]{4}$' || {
    echo "VERSION muss wie 1.0.0-0001 aussehen" >&2
    exit 1
}

echo "Tests …"
(cd "$ROOT/src" && go vet ./... && go test ./...)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
mkdir -p "$work/pkg/bin" "$work/pkg/ui" "$work/spk"

echo "Baue Programm …"
(cd "$ROOT/src" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o "$work/pkg/bin/dnssync" .)
cp "$work/pkg/bin/dnssync" "$work/pkg/ui/api.cgi"

cp -R "$ROOT/package/ui/images" "$ROOT/package/ui/texts" "$work/pkg/ui/"
cat "$ROOT/package/ui/src/panel.js" "$ROOT/package/ui/src/window.js" > "$work/pkg/ui/app.js"
# Version in der App-Beschreibung: DSM lädt app.js damit nach einem Update neu
sed "s/\"version\": \"[^\"]*\"/\"version\": \"$VERSION\"/" "$ROOT/package/ui/config" > "$work/pkg/ui/config"
grep -q "\"version\": \"$VERSION\"" "$work/pkg/ui/config"
cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$work/pkg/"

find "$work/pkg" -type d -exec chmod 0755 {} +
find "$work/pkg" -type f -exec chmod 0644 {} +
chmod 0755 "$work/pkg/bin/dnssync" "$work/pkg/ui/api.cgi"

echo "Packe …"
TAR="tar --owner=0 --group=0 --numeric-owner"
$TAR -C "$work/pkg" -czf "$work/spk/package.tgz" bin ui LICENSE THIRD_PARTY_NOTICES.md
sum=$(md5sum "$work/spk/package.tgz" | cut -d' ' -f1)
sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$ARCH/" -e "s/@CHECKSUM@/$sum/" \
    "$ROOT/package/INFO.in" > "$work/spk/INFO"
cp -R "$ROOT/package/scripts" "$ROOT/package/conf" "$work/spk/"
cp "$ROOT/package/PACKAGE_ICON.PNG" "$ROOT/package/PACKAGE_ICON_256.PNG" "$work/spk/"
chmod 0755 "$work/spk/scripts" "$work/spk/conf" "$work/spk/scripts/"*
chmod 0644 "$work/spk/conf/"* "$work/spk/INFO" "$work/spk/"*.PNG

mkdir -p "$DIST"
out="$DIST/DNSSync-$ARCH-$VERSION.spk"
$TAR -C "$work/spk" -cf "$out" INFO package.tgz scripts conf PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG
echo "  → $out ($(du -h "$out" | cut -f1))"
