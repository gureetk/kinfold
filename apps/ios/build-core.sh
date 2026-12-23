#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
#
# Builds KinfoldCore.xcframework, which the app links, on a Mac with Apple silicon, Xcode 26, JDK 21
# and Gradle 9.9.1. It checks Kotlin/Native's own downloads first, and writes which build this is
# for the app to show (Config/Version.xcconfig). Run it before building in Xcode, and again after
# each pull or change to the core.
#
# Usage: apps/ios/build-core.sh [more Gradle arguments]
set -eu

here=$(cd "$(dirname "$0")" && pwd)
"$here/../version.sh" | {
    read -r number commit
    printf '// Written by build-core.sh.\nCURRENT_PROJECT_VERSION = %s\nKINFOLD_COMMIT = %s\n' "$number" "$commit"
} > "$here/Config/Version.xcconfig"
"$here/../../core/kotlin-native-deps.sh"
cd "$here/../../core"
gradle --console=plain assembleKinfoldCoreReleaseXCFramework "$@"
