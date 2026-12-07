#!/usr/bin/env bash
# Builds release binaries into dist/ and, with --android, the app library.
#   bash scripts/build.sh [--android]
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=${VERSION:-$(git describe --tags 2>/dev/null || echo 2.0.0)}
LDFLAGS="-s -w -X main.version=$VERSION"
mkdir -p dist

for target in linux/amd64 linux/arm64 windows/amd64 darwin/arm64; do
    os=${target%/*}; arch=${target#*/}
    out=dist/ligend-$os-$arch
    [[ $os == windows ]] && out+=.exe
    echo "build $out"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/ligend
done
cp scripts/install.sh dist/install.sh

# Windows app (resources: cmd/ligend-app/rsrc_windows_*.syso, see go:generate there)
echo "build dist/LigendApp-windows-amd64.exe"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS -H windowsgui"     -o dist/LigendApp-windows-amd64.exe ./cmd/ligend-app

if [[ ${1:-} == --android ]]; then
    echo "build ../android/app/libs/ligend.aar"
    mkdir -p ../android/app/libs
    gomobile bind -target=android/arm64,android/arm,android/amd64 -androidapi 26 \
        -javapkg com.ligend.core -ldflags="-s -w" -trimpath \
        -o ../android/app/libs/ligend.aar ./mobile
fi
ls -la dist
