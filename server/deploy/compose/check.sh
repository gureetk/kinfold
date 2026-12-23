#!/bin/sh
# SPDX-License-Identifier: CC0-1.0
#
# Runs the compose install as a person would, on a throwaway machine with Docker (CI's), under the
# names kinfold.localhost and map.kinfold.localhost, for which Caddy makes its own certificates:
# the image built from server/Dockerfile, the server healthy, health, discovery and a stream
# upgrade through Caddy, TLS 1.2 refused, the operator's commands through `docker compose exec`,
# a backup written to its volume, the web map's page and calls on its own name, and two phones on
# IPv6 that count apart for the limits; then the operator's guide (docs/running-a-server.md):
# member tokens on, a map region added from maps/, and the backup restored; and last the install
# without IPv6. Then removes everything it made, volumes included.
#
# usage: deploy/compose/check.sh    (KINFOLD_NO_BUILD=1 uses an image kinfold:local already built)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
ns=
fail() {
    echo "FAILED: $*" >&2
    docker compose logs --no-color 2>&1 | tail -40 >&2
    # Caddy needs both ports, and Docker doesn't say who has them.
    echo "Listening on ports 80 and 443:" >&2
    sudo -n ss -Htulnp '( sport = :80 or sport = :443 )' >&2 || true
    exit 1
}
cd "$here"
[ ! -e .env ] || { echo "a .env is here already; this check would replace it" >&2; exit 1; }
{
    echo KINFOLD_DOMAIN=kinfold.localhost
    echo KINFOLD_MAP_DOMAIN=map.kinfold.localhost
    echo COMPOSE_PROFILES=map
} > .env
cleanup() {
    docker compose down -v --remove-orphans > /dev/null 2>&1 || true
    if [ -n "$ns" ]; then sudo ip netns del "$ns" 2> /dev/null || true; fi
    rm -f .env maps/check.pmtiles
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
# The nightly line of the install guide.
docker compose exec -T kinfold kinfold backup /var/backups/kinfold --keep 14 | grep -q '/var/backups/kinfold/kinfold-20' || fail "kinfold backup into a folder"
echo "operator: status, a setup code, a backup in its volume"

# The family web map, on its own name, with web devices switched on.
docker compose exec -T kinfold kinfold settings --web-devices on > /dev/null
map=https://map.kinfold.localhost
c -o /dev/null -w '%{http_code}' "$map/" | grep -q '^200$' || fail "web map: no page"
c "$map/api/.well-known/kinfold" | grep -q '"web_devices"' || fail "web map: the server's discovery didn't come through, or lacks web devices"
code=$(c -o /dev/null -w '%{http_code}' -H 'Origin: https://attacker.test' -H 'Content-Type: application/json' -d '{}' "$map/api/v1/auth/challenge")
[ "$code" = 403 ] || fail "web map: another origin's call got $code"
echo "web map: its page, the server's discovery through it, another origin's call refused"

# Every phone counts by its own address, on IPv6 as on IPv4: one that uses up a minute's login
# challenges leaves none short on another network. The two phones are addresses of two networks in a
# network namespace, joined to this machine by a cable of its own, which takes root to make.
if [ -e /proc/net/if_inet6 ] && sudo -n true 2> /dev/null; then
    ns=kinfold-check
    sudo ip netns add "$ns"
    sudo ip link add kinfold0 type veth peer name kinfold1 netns "$ns"
    for i in 1 2; do
        sudo ip address add "fd0a:$i::1/64" dev kinfold0 nodad
        sudo ip -n "$ns" address add "fd0a:$i::2/64" dev kinfold1 nodad
    done
    sudo ip link set kinfold0 up
    sudo ip -n "$ns" link set kinfold1 up
    # challenge N: what phone N's login challenge is answered with.
    challenge() {
        sudo ip netns exec "$ns" curl -sS --max-time 10 --noproxy "*" --interface "fd0a:$1::2" --resolve "kinfold.localhost:443:[fd0a:$1::1]" \
            --cacert "$work/ca.pem" -o /dev/null -w '%{http_code}' -H 'Kinfold-Api: 1' -H 'Content-Type: application/json' \
            -d '{"device_id":"AAAAAAAAAAAAAAAAAAAAAA"}' "$url/v1/auth/challenge"
    }
    n=0
    while code=$(challenge 1) && [ "$code" = 200 ] && [ "$n" -lt 100 ]; do n=$((n + 1)); done
    [ "$code" = 429 ] && [ "$n" -gt 0 ] || fail "IPv6: after $n login challenges one phone got '$code', not 429"
    code=$(challenge 2)
    [ "$code" = 200 ] || fail "IPv6: a phone on another network got '$code' for the first one's $n login challenges"
    echo "IPv6: one phone's limit is its own"
else
    echo "IPv6: not checked, which takes a machine with IPv6 and sudo"
fi

# The operator's guide, step by step.
docker compose exec -T kinfold kinfold settings --member-tokens on | grep -q '^member tokens true' || fail "member tokens on"
c "$url/.well-known/kinfold" | grep -q '"member_tokens"' || fail "discovery lacks member tokens"
cp "$here/../../../apps/maps/assets/world.pmtiles" maps/check.pmtiles
docker compose exec -T kinfold kinfold region add check /maps/check.pmtiles --name Check > /dev/null || fail "kinfold region add from maps/"
rm maps/check.pmtiles
docker compose exec -T kinfold kinfold region list | grep -q '^check  "Check"' || fail "the region isn't listed"
c "$url/.well-known/kinfold" | grep -q '"tiles"' || fail "discovery lacks tiles"
echo "guide: member tokens, a region from maps/"
docker compose stop kinfold > /dev/null 2>&1
code=$(docker inspect -f '{{.State.ExitCode}}' "$(docker compose ps -aq kinfold)")
[ "$code" = 0 ] || fail "the server didn't stop by itself: exit $code"
docker compose run --rm --no-deps -T kinfold restore /var/backups/kinfold/check.tar | grep -q 'starts in repair mode' || fail "kinfold restore"
docker compose start kinfold > /dev/null 2>&1
for _ in $(seq 1 60); do
    docker compose exec -T kinfold kinfold status > /dev/null 2>&1 && break
    sleep 1
done
docker compose exec -T kinfold kinfold settings | grep -q 'repair until 2' || fail "no repair mode after the restore"
[ "$(c "$url/healthz")" = '{"ok":true}' ] || fail "healthz after the restore"
echo "guide: the backup restored, in repair mode"

# For a machine with no IPv6 at all.
docker compose down > /dev/null 2>&1
echo KINFOLD_IPV6=false >> .env
docker compose up -d --no-build --wait --wait-timeout 120 || fail "it didn't come up without IPv6"
[ "$(docker network inspect -f '{{.EnableIPv6}}' kinfold_kinfold)" = false ] || fail "KINFOLD_IPV6=false left IPv6 on"
for _ in $(seq 1 30); do
    [ "$(c "$url/healthz" 2> /dev/null)" = '{"ok":true}' ] && break
    sleep 1
done
[ "$(c "$url/healthz")" = '{"ok":true}' ] || fail "healthz without IPv6"
echo "KINFOLD_IPV6=false: up, the server healthy"
echo "PASSED"
