#!/usr/bin/env bash
# Builds the console into dist/, and the server and host collector into bin/.
set -euo pipefail
cd "$(dirname "$0")/.."

npm ci
npm run build
release=$(cat ARTEX_RELEASE)
go -C defensive build -trimpath -ldflags "-X main.artexRelease=$release" -o ../bin/artexxetra ./cmd/artexxetra
go -C defensive build -trimpath -o ../bin/artexxetra-collect ./cmd/artexxetra-collect
go -C defensive build -trimpath -o ../bin/artexxetra-waf ./cmd/artexxetra-waf
go -C defensive build -trimpath -o ../bin/artexxetra-enforce ./cmd/artexxetra-enforce
go -C defensive build -trimpath -o ../bin/artexxetra-identity ./cmd/artexxetra-identity
echo "Built. Start it with: bin/artexxetra"
