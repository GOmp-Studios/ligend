#!/usr/bin/env bash
# Builds ios/Frameworks/Ligend.xcframework from the Go core. Run on macOS with Xcode.
#   bash scripts/build-ios.sh
set -euo pipefail
cd "$(dirname "$0")/.."

GOMOBILE_VERSION=v0.1.13 # must match github.com/sagernet/gomobile in go.mod
if ! command -v gomobile >/dev/null || ! command -v gobind >/dev/null; then
    go install github.com/sagernet/gomobile/cmd/gomobile@$GOMOBILE_VERSION
    go install github.com/sagernet/gomobile/cmd/gobind@$GOMOBILE_VERSION
    export PATH="$PATH:$(go env GOPATH)/bin"
fi

rm -rf ../ios/Frameworks/Ligend.xcframework
gomobile bind -target=ios,iossimulator -ldflags="-s -w" -trimpath \
    -o ../ios/Frameworks/Ligend.xcframework ./mobile
echo "OK: ios/Frameworks/Ligend.xcframework"
