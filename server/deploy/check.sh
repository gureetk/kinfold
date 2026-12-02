#!/bin/sh
# SPDX-License-Identifier: CC0-1.0
#
# Installs the server as the files beside this script describe, on a throwaway Linux machine with
# systemd and sudo (CI's), then makes the install checks through Caddy and through nginx:
# health, the discovery document, a WebSocket upgrade that reaches the server, TLS 1.2 refused,
# no access log, the server's status, and the nightly backup run as the cron file runs it.
#
# usage: deploy/check.sh CADDY    (CADDY: the caddy binary; nginx comes from the system)
set -eu
caddy=$(realpath "$1")
here=$(cd "$(dirname "$0")" && pwd)
host=kinfold.test
work=$(mktemp -d)
fail() { echo "FAILED: $*" >&2; exit 1; }

# 1. Build and install, as the install guide does.
(cd "$here/.." && CGO_ENABLED=0 go build -trimpath -o "$work/kinfold" ./cmd/kinfold)
sudo install -m 0755 "$work/kinfold" /usr/local/bin/kinfold
sudo useradd --system --home-dir /var/lib/kinfold --shell /usr/sbin/nologin kinfold
sudo install -d -o kinfold -g kinfold -m 0700 /var/lib/kinfold /var/backups/kinfold
sudo install -d -o root -g kinfold -m 0750 /etc/kinfold

# 2. The service, with the test's address in --url and nothing else changed.
sed "s#https://kinfold.example.org#https://$host:8443#" "$here/kinfold.service" | sudo tee /etc/systemd/system/kinfold.service > /dev/null
sudo systemd-analyze verify /etc/systemd/system/kinfold.service
sudo systemctl daemon-reload
sudo systemctl start kinfold
for _ in $(seq 1 30); do
    curl -fsS http://127.0.0.1:8080/healthz > /dev/null 2>&1 && break
    sleep 1
done
[ "$(curl -fsS http://127.0.0.1:8080/healthz)" = '{"ok":true}' ] || { sudo journalctl -u kinfold --no-pager | tail -20; fail "the service doesn't answer"; }
echo "service: running under systemd's sandbox"
sudo systemd-analyze security kinfold --no-pager | tail -1

# The checks of the install guide's section 5, through a proxy at https://$host:PORT with
# certificate authority CA. LOG is the proxy's log, which must not mention a request.
through() {
    name=$1 port=$2 ca=$3 log=$4
    url=https://$host:$port
    c() { curl -sS --resolve "$host:$port:127.0.0.1" --cacert "$ca" "$@"; }
    [ "$(c "$url/healthz")" = '{"ok":true}' ] || fail "$name: healthz"
    c "$url/.well-known/kinfold" | grep -q '"server_info"' || fail "$name: discovery document"
    status=$(c --http1.1 -i "$url/v1/stream" -H 'Kinfold-Api: 1' -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
        -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' | head -n 1 | tr -d '\r')
    [ "$status" = "HTTP/1.1 401 Unauthorized" ] || fail "$name: the stream's upgrade answered '$status', not 401"
    if c --tls-max 1.2 -o /dev/null "$url/healthz" 2> /dev/null; then fail "$name: TLS 1.2 accepted"; fi
    # Kinfold-Time comes back unchanged
    c -i "$url/healthz" | grep -qi '^kinfold-time: [0-9]' || fail "$name: no Kinfold-Time"
    if [ -s "$log" ] && grep -E -q 'v1/stream|healthz|well-known' "$log"; then fail "$name: its log names requests"; fi
    echo "$name: healthz, discovery, stream upgrade 401, TLS 1.2 refused, Kinfold-Time passed, no access log"
}

# 3. Caddy, with the Caddyfile as shipped. The test adds what a throwaway machine needs:
#    Caddy's own authority for the certificate, and ports a user may open.
{
    printf '{\n\tlocal_certs\n\tskip_install_trust\n\thttp_port 8081\n\thttps_port 8443\n\tstorage file_system %s/caddy\n}\n\n' "$work"
    sed "s#^kinfold.example.org #$host #" "$here/Caddyfile"
} > "$work/Caddyfile"
"$caddy" validate --config "$here/Caddyfile" --adapter caddyfile > /dev/null 2>&1 || fail "the shipped Caddyfile doesn't validate"
"$caddy" fmt "$here/Caddyfile" | cmp -s - "$here/Caddyfile" || fail "the Caddyfile isn't formatted (caddy fmt --overwrite)"
"$caddy" run --config "$work/Caddyfile" --adapter caddyfile > "$work/caddy.log" 2>&1 &
caddy_pid=$!
ca="$work/caddy/pki/authorities/local/root.crt"
for _ in $(seq 1 30); do
    [ -f "$ca" ] && curl -sS --resolve "$host:8443:127.0.0.1" --cacert "$ca" -o /dev/null "https://$host:8443/healthz" 2> /dev/null && break
    sleep 1
done
# Caddy's own log is about Caddy; an access log line would carry "handled request".
grep -q 'handled request' "$work/caddy.log" && fail "Caddy logs requests"
through Caddy 8443 "$ca" /dev/null
grep -q 'handled request' "$work/caddy.log" && fail "Caddy logs requests"
kill "$caddy_pid"

# 4. nginx, with nginx.conf as shipped but for the certificate's paths and the port. Before
#    nginx 1.25.1, `http2 on;` becomes the listen parameter, as the file's comment says.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=$host" \
    -addext "subjectAltName=DNS:$host" -keyout "$work/key.pem" -out "$work/cert.pem" 2> /dev/null
sed -e "s#/etc/letsencrypt/live/kinfold.example.org/fullchain.pem#$work/cert.pem#" \
    -e "s#/etc/letsencrypt/live/kinfold.example.org/privkey.pem#$work/key.pem#" \
    -e "s#kinfold.example.org#$host#" -e "s#listen 443 ssl#listen 9443 ssl#" -e "s#listen \[::\]:443 ssl#listen [::]:9443 ssl#" \
    -e "s#/var/log/nginx/kinfold-error.log#$work/nginx-error.log#" "$here/nginx.conf" > "$work/site.conf"
version=$(nginx -v 2>&1 | sed 's#.*nginx/##')
if [ "$(printf '%s\n1.25.1\n' "$version" | sort -V | head -n 1)" != 1.25.1 ]; then
    sed -i -e '/http2 on;/d' -e 's#listen 9443 ssl;#listen 9443 ssl http2;#' -e 's#listen \[::\]:9443 ssl;#listen [::]:9443 ssl http2;#' "$work/site.conf"
fi
cat > "$work/nginx-main.conf" <<EOF
pid $work/nginx.pid;
error_log $work/nginx-main-error.log;
events {}
http {
    access_log $work/nginx-access.log;
    client_body_temp_path $work/nginx-body;
    proxy_temp_path $work/nginx-proxy;
    include $work/site.conf;
}
EOF
sudo nginx -t -c "$work/nginx-main.conf" 2>&1 | tail -n 1
sudo nginx -c "$work/nginx-main.conf"
sleep 1
through "nginx $version" 9443 "$work/cert.pem" "$work/nginx-access.log"
sudo nginx -c "$work/nginx-main.conf" -s stop

# 5. The operator's view, and the nightly backup as the cron file runs it.
sudo -u kinfold kinfold status | head -n 3
line=$(grep -v '^#' "$here/kinfold-backup.cron" | grep .)
[ "$(echo "$line" | awk '{print $6}')" = kinfold ] || fail "the cron line doesn't run as kinfold"
cmd=$(echo "$line" | cut -d ' ' -f 7- | sed 's#\\%#%#g')
sudo -u kinfold sh -c "$cmd"
sudo sh -c "ls /var/backups/kinfold/kinfold-*.tar" > /dev/null 2>&1 || fail "the backup wasn't written"
echo "backup: $(sudo ls /var/backups/kinfold)"

sudo systemctl stop kinfold
echo "PASSED"
