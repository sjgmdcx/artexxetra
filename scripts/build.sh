#!/usr/bin/env bash
# Builds the console into dist/ and the server into bin/artexxetra.
set -euo pipefail
cd "$(dirname "$0")/.."

npm ci
npm run build
release=$(cat ARTEX_RELEASE)
go -C defensive build -trimpath -ldflags "-X main.artexRelease=$release" -o ../bin/artexxetra ./cmd/artexxetra
echo "Built. Start it with: bin/artexxetra"
