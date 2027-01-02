#!/usr/bin/env bash
# Starts ARTEXXETRA over HTTPS with one command: builds if needed, starts Caddy in Docker
# on ports 443 and 80, and runs the service on 127.0.0.1:8080 in this terminal. Ctrl+C stops both.
# Settings come from deploy/serve.env (git-ignored). See deploy/serve.env.example.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f deploy/serve.env ]; then
	set -a
	# shellcheck disable=SC1091
	. deploy/serve.env
	set +a
fi

site="${SITE_ADDRESS:-localhost}"
container=artexxetra-proxy

if ! command -v docker >/dev/null 2>&1; then
	echo "Docker is needed for the HTTPS proxy. Install it, or run bin/artexxetra alone on 127.0.0.1:8080 for plain HTTP on this machine." >&2
	exit 1
fi
if [ ! -x bin/artexxetra ] || [ ! -d dist ]; then
	scripts/build.sh
fi

args=(-addr 127.0.0.1:8080 -console dist)
if [ "$site" != localhost ]; then
	args+=(-host-name "$site")
fi
if [ -n "${OIDC_ISSUER:-}" ]; then
	: "${OIDC_CLIENT_ID:?Set OIDC_CLIENT_ID in deploy/serve.env to turn sign-in on}"
	args+=(-oidc-issuer "$OIDC_ISSUER" -oidc-client-id "$OIDC_CLIENT_ID" -oidc-redirect-url "https://$site/auth/callback")
	if [ -n "${FIRST_ADMIN:-}" ]; then
		args+=(-first-admin "$FIRST_ADMIN")
	fi
fi

docker rm -f "$container" >/dev/null 2>&1 || true
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$container" --network host \
	-e SITE_ADDRESS="$site" \
	-v "$PWD/deploy/Caddyfile:/etc/caddy/Caddyfile:ro" \
	-v artexxetra-caddy:/data \
	caddy:2.8-alpine >/dev/null

sleep 2
if [ "$(docker inspect -f '{{.State.Running}}' "$container")" != true ]; then
	docker logs "$container" >&2 || true
	echo "The HTTPS proxy did not start. Ports 80 and 443 must be free." >&2
	exit 1
fi

echo "ARTEXXETRA: https://$site (Ctrl+C stops it)"
bin/artexxetra "${args[@]}"
