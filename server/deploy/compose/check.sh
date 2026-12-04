#!/bin/sh
# SPDX-License-Identifier: CC0-1.0
#
# Runs the compose install as a person would, on a throwaway machine with Docker (CI's), under the
# names kinfold.localhost and map.kinfold.localhost, for which Caddy makes its own certificates:
# the image built from server/Dockerfile, the server healthy, health, discovery and a stream
# upgrade through Caddy, TLS 1.2 refused, the operator's commands through `docker compose exec`,
# a backup written to its volume, and the web map's page and calls on its own name. Then removes
# everything it made, volumes included.
#
# usage: deploy/compose/check.sh    (KINFOLD_NO_BUILD=1 uses an image kinfold:local already built)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
fail() { echo "FAILED: $*" >&2; docker compose logs --no-color 2>&1 | tail -40 >&2; exit 1; }
cd "$here"
[ ! -e .env ] || { echo "a .env is here already; this check would replace it" >&2; exit 1; }
{
    echo KINFOLD_DOMAIN=kinfold.localhost
    echo KINFOLD_MAP_DOMAIN=map.kinfold.localhost
    echo COMPOSE_PROFILES=map
} > .env
cleanup() {
    docker compose down -v --remove-orphans > /dev/null 2>&1 || true
    rm -f .env
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

docker compose config --quiet
docker compose run --rm --no-deps -T caddy caddy fmt /etc/caddy/Caddyfile | cmp -s - Caddyfile || fail "the Caddyfile isn't formatted (caddy fmt)"
if [ "${KINFOLD_NO_BUILD:-}" = 1 ]; then
    docker compose up -d --no-build --wait --wait-timeout 120 || fail "it didn't come up"
else
    docker compose up -d --build --wait --wait-timeout 300 || fail "it didn't come up"
fi
echo "compose: up, the server healthy"

# Caddy's own authority signs the .localhost names; the check trusts it and nothing else.
for _ in $(seq 1 30); do
    docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$work/ca.pem" 2> /dev/null && [ -s "$work/ca.pem" ] && break
    sleep 1
done
c() { curl -sS --noproxy "*" --resolve kinfold.localhost:443:127.0.0.1 --resolve map.kinfold.localhost:443:127.0.0.1 --cacert "$work/ca.pem" "$@"; }
url=https://kinfold.localhost
for _ in $(seq 1 30); do
    [ "$(c "$url/healthz" 2> /dev/null)" = '{"ok":true}' ] && break
    sleep 1
done
[ "$(c "$url/healthz")" = '{"ok":true}' ] || fail "healthz through Caddy"
c "$url/.well-known/kinfold" | grep -q '"server_info"' || fail "discovery document"
status=$(c --http1.1 -i "$url/v1/stream" -H 'Kinfold-Api: 1' -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' | head -n 1 | tr -d '\r')
[ "$status" = "HTTP/1.1 401 Unauthorized" ] || fail "the stream's upgrade answered '$status', not 401"
if c --tls-max 1.2 -o /dev/null "$url/healthz" 2> /dev/null; then fail "TLS 1.2 accepted"; fi
echo "caddy: healthz, discovery, stream upgrade 401, TLS 1.2 refused"

# The operator's commands, as the README gives them.
docker compose exec -T kinfold kinfold status | grep -q 'server key fingerprint' || fail "kinfold status"
docker compose exec -T kinfold kinfold setup | grep -q 'KFS0' || fail "kinfold setup gave no code"
docker compose exec -T kinfold kinfold backup /var/backups/kinfold/check.tar > /dev/null || fail "kinfold backup"
docker compose cp kinfold:/var/backups/kinfold/check.tar "$work/check.tar" > /dev/null 2>&1 || fail "the backup isn't in its volume"
[ -s "$work/check.tar" ] || fail "the backup is empty"
echo "operator: status, a setup code, a backup in its volume"

# The family web map, on its own name, with web devices switched on.
docker compose exec -T kinfold kinfold settings --web-devices on > /dev/null
map=https://map.kinfold.localhost
c -o /dev/null -w '%{http_code}' "$map/" | grep -q '^200$' || fail "web map: no page"
c "$map/api/.well-known/kinfold" | grep -q '"web_devices"' || fail "web map: the server's discovery didn't come through, or lacks web devices"
code=$(c -o /dev/null -w '%{http_code}' -H 'Origin: https://attacker.test' -H 'Content-Type: application/json' -d '{}' "$map/api/v1/auth/challenge")
[ "$code" = 403 ] || fail "web map: another origin's call got $code"
echo "web map: its page, the server's discovery through it, another origin's call refused"
echo "PASSED"
