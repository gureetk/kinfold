#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
#
# Prints the number and the commit of a build of the apps, as "NUMBER COMMIT", so that a report from
# a phone says what runs on it. Both builds call it.
#
# The number is how many commits main had where this one branched off: it grows with main, as Google
# Play and TestFlight ask, and a build of a branch installs over one of main and back again. The
# commit tells two of the same number apart; a "+" after it says the files had changes of their own.
# Without the whole history, as in CI's checkouts, which nobody installs, the number is 1.
#
# Usage: apps/version.sh
cd "$(dirname "$0")" || exit 1

if ! commit=$(git describe --always --exclude='*' --abbrev=8 --dirty=+ 2> /dev/null); then
    echo "1 unknown"
    exit 0
fi
number=1
if [ "$(git rev-parse --is-shallow-repository)" = false ]; then
    for main in origin/main main; do
        if base=$(git merge-base HEAD "$main" 2> /dev/null); then
            number=$(git rev-list --count "$base")
            break
        fi
    done
fi
echo "$number $commit"
