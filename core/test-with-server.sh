#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
#
# Runs the core's tests on the JVM against a real server: builds the server from ../server, starts
# it on 127.0.0.1 with TLS on a throwaway certificate and member tokens on, prints a setup code,
# and passes the server's URL, the code and the throwaway authority that signed the certificate to
# Gradle, which hands them to the client layer's tests, with the server's command and data directory
# for the operator's commands on the JVM. Needs Go, OpenSSL, curl, JDK 21, Gradle 9.9.1 and an
# Android SDK. On a Mac, KINFOLD_TEST_TASKS=iosSimulatorArm64Test runs them in the iOS simulator;
# OpenSSL there means Homebrew's, since the system's LibreSSL makes keys differently.
#
# Usage: ./test-with-server.sh [more Gradle arguments]
#
# KINFOLD_TEST_DIR and KINFOLD_TEST_TASKS run other tests against the same kind of server: the
# harness's, for one, with KINFOLD_TEST_DIR=../tools/harness KINFOLD_TEST_TASKS=test.
# KINFOLD_TEST_CMD runs a command instead of Gradle, in KINFOLD_TEST_DIR, with the server's URL,
# the setup code and the authority's certificate file in KINFOLD_SERVER, KINFOLD_SETUP and KINFOLD_CACERT.
# KINFOLD_TEST_REGION, a PMTiles file, makes the server offer it as the map region "test" (API.md §13).
# Where Python 3 is installed, fake-photon.py stands in for the search add-on (API.md §13), on the
# next port up; without Python the server offers no search, and the tests of it are skipped.
# Gradle also gets kinfold.restore, a script that stops the server, restores the backup file it is
# given (`kinfold restore`, which starts repair mode) and starts the server again on the same port.
# And kinfold.web, kinfold-web built from the same tree, whose `map` the web map's test runs.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dir=$(cd "${KINFOLD_TEST_DIR:-$here}" && pwd)
tasks=${KINFOLD_TEST_TASKS:-jvmTest}
port=${KINFOLD_TEST_PORT:-8443}
url="https://127.0.0.1:$port"
work=$(mktemp -d)
cleanup() {
    if [ -f "$work/photon.pid" ]; then
        kill "$(cat "$work/photon.pid")" 2> /dev/null || true
    fi
    # The server may have been restarted from a backup since, by another process.
    if [ -f "$work/server.pid" ]; then
        running=$(cat "$work/server.pid")
        kill "$running" 2> /dev/null || true
        tries=0
        while kill -0 "$running" 2> /dev/null && [ "$tries" -lt 50 ]; do
            tries=$((tries + 1))
            sleep 0.1
        done
    fi
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

(cd "$here/../server" && CGO_ENABLED=0 go build -trimpath -o "$work/kinfold" ./cmd/kinfold && CGO_ENABLED=0 go build -trimpath -o "$work/kinfold-web" ./cmd/kinfold-web)

# A certificate authority that lives a day, and a certificate for 127.0.0.1 that it signs. The tests
# trust the authority and nothing else. The server's certificate is laid out as Apple's systems
# require of a TLS server's: not an authority's, for serverAuth, with the address in subjectAltName.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=Kinfold test CA" \
    -keyout "$work/ca-key.pem" -out "$work/ca.pem" 2> /dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=127.0.0.1 \
    -keyout "$work/key.pem" -out "$work/request.pem" 2> /dev/null
printf '%s\n' basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth \
    subjectAltName=IP:127.0.0.1 > "$work/server.ext"
openssl x509 -req -in "$work/request.pem" -CA "$work/ca.pem" -CAkey "$work/ca-key.pem" -CAcreateserial -days 1 -sha256 \
    -extfile "$work/server.ext" -out "$work/cert.pem" 2> /dev/null

search=""
if command -v python3 > /dev/null 2>&1; then
    photon_port=$((port + 1))
    python3 -I "$here/fake-photon.py" "$photon_port" > /dev/null 2>&1 < /dev/null &
    echo $! > "$work/photon.pid"
    search="--search http://127.0.0.1:$photon_port"
fi

# Starting the server and restarting it from a backup are one script, so that a test can do the second.
cat > "$work/server.sh" << SCRIPT
#!/bin/sh
# Usage: server.sh start | server.sh restore FILE
set -eu
if [ "\$1" = restore ]; then
    running=\$(cat "$work/server.pid")
    kill "\$running"
    while kill -0 "\$running" 2> /dev/null; do sleep 0.1; done
    "$work/kinfold" restore "\$2" --data "$work/data" >> "$work/server.log" 2>&1
fi
"$work/kinfold" serve --url "$url" --listen "127.0.0.1:$port" --data "$work/data" \\
    --tls-cert "$work/cert.pem" --tls-key "$work/key.pem" --no-clock-check $search >> "$work/server.log" 2>&1 < /dev/null &
echo \$! > "$work/server.pid"
tries=0
until curl -fsS --cacert "$work/ca.pem" "$url/healthz" > /dev/null 2>&1; do
    tries=\$((tries + 1))
    if [ "\$tries" -gt 100 ]; then
        echo "The server didn't start:" >&2
        cat "$work/server.log" >&2
        exit 1
    fi
    sleep 0.2
done
SCRIPT
chmod +x "$work/server.sh"
printf '#!/bin/sh\nexec "%s" restore "$1"\n' "$work/server.sh" > "$work/restore.sh"
chmod +x "$work/restore.sh"
"$work/server.sh" start

"$work/kinfold" settings --member-tokens on --data "$work/data" > /dev/null
# Every test logs in from this one address, nearly a hundred times in half a minute, which is far
# more than the devices behind one address ever do: the limit on login challenges per address
# (API.md §3) is raised so that the tests don't run into it. The limit per device ID stays.
# Every test's accounts register from it too, so the limit on registrations per address is raised.
"$work/kinfold" limits set challenges_per_address 1000 --data "$work/data" > /dev/null
"$work/kinfold" limits set accounts_per_address 1000 --data "$work/data" > /dev/null
# And the tests send in seconds what a phone sends in an hour, so the limit on envelopes per device
# (20 a minute) is raised too. Not for KINFOLD_TEST_CMD: the apps' own tests fail when it is hit.
if [ -z "${KINFOLD_TEST_CMD:-}" ]; then
    "$work/kinfold" limits set envelopes_per_minute 1000 --data "$work/data" > /dev/null
fi
if [ -n "${KINFOLD_TEST_REGION:-}" ]; then
    "$work/kinfold" region add test "$KINFOLD_TEST_REGION" --name "Test region" --data "$work/data" > /dev/null
fi
code=$("$work/kinfold" setup --data "$work/data" | grep -o 'KFS0[A-Za-z0-9_-]*' | head -n 1)
[ -n "$code" ] || { echo "No setup code" >&2; exit 1; }
# A second account's, for a Gradle test that needs a family of its own (kinfold.setup.spare).
spare=$("$work/kinfold" setup --data "$work/data" | grep -o 'KFS0[A-Za-z0-9_-]*' | head -n 1)

cd "$dir"
status=0
if [ -n "${KINFOLD_TEST_CMD:-}" ]; then
    KINFOLD_SERVER="$url" KINFOLD_SETUP="$code" KINFOLD_CACERT="$work/ca.pem" "$KINFOLD_TEST_CMD" "$@" || status=$?
else
    # shellcheck disable=SC2086 # the tasks are words
    gradle --console=plain $tasks -Pkinfold.server="$url" -Pkinfold.setup="$code" -Pkinfold.setup.spare="$spare" -Pkinfold.cacert="$work/ca.pem" \
        -Pkinfold.bin="$work/kinfold" -Pkinfold.data="$work/data" -Pkinfold.restore="$work/restore.sh" -Pkinfold.web="$work/kinfold-web" "$@" || status=$?
fi
if [ "$status" -ne 0 ]; then
    echo "The server's log:" >&2
    cat "$work/server.log" >&2
fi
exit "$status"
