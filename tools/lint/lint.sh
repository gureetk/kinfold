#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
#
# Checks the Kotlin code with detekt, the JavaScript with ESLint and the Python with ruff, each at
# a pinned version checked against a pinned hash. The Go code has staticcheck and go vet, in the
# server workflow. Needs a JDK (17 or later), Node 22 or later, Python 3 and curl.
#
# Usage: tools/lint/lint.sh [kotlin] [js] [python]     (all three without arguments)
set -eu -o pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
tools="$here/build"
mkdir -p "$tools"

kotlin() {
    version=1.23.8
    jar="$tools/detekt-cli-$version-all.jar"
    sum="3afe89a11120303c73c9bdda3d8fe558dd9070a6937d27819ddc04b275381245  $jar"
    if ! echo "$sum" | shasum -a 256 -c --status 2> /dev/null; then
        curl -fsSL --retry 5 --retry-delay 20 --retry-all-errors -o "$jar" \
            "https://repo1.maven.org/maven2/io/gitlab/arturbosch/detekt/detekt-cli/$version/detekt-cli-$version-all.jar"
        echo "$sum" | shasum -a 256 -c
    fi
    java -jar "$jar" --input core/src,apps/android/src,tools/harness/src \
        --config "$here/detekt.yml" --baseline "$here/detekt-baseline.xml" "$@"
}

js() {
    npm ci --prefix "$here" --ignore-scripts --no-audit --no-fund
    "$here/node_modules/.bin/eslint" --config "$here/eslint.config.mjs" --max-warnings 0 .
}

python() {
    [ -x "$tools/venv/bin/pip" ] || python3 -m venv "$tools/venv"
    "$tools/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes -r "$here/requirements.txt"
    "$tools/venv/bin/ruff" check --config "$here/ruff.toml" .
}

[ $# -gt 0 ] || set -- kotlin js python
for what in "$@"; do
    case "$what" in
        kotlin | js | python) ;;
        *) echo "Usage: tools/lint/lint.sh [kotlin] [js] [python]" >&2; exit 2 ;;
    esac
    echo "== $what"
    "$what"
done
