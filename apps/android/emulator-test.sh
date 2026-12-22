#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
#
# The Android app on an emulator, against a real server and the spikes' harness as the other
# family member. KINFOLD_TEST_ROLE picks how the phone gets in:
#
#   joiner   (the default) the harness sets up from the setup code and invites the phone, which
#            joins with the invite;
#   creator  the phone sets up from the setup code, founds the circle and invites the harness,
#            which joins; the phone lets it in.
#
# Either way the phone names itself, agrees to a silence watch, and shares while the emulator walks
# north; it downloads the map region the server offers (KINFOLD_TEST_REGION, which test-with-server.sh
# hands the server) and draws the map from it; it answers the harness's live-view requests; it checks
# in, keeps an SOS on for a while as it walks, then ends it, and shares approximately, then exactly
# again; it reads its walk back from its history and draws the home-screen widget as a launcher
# would; it makes a share link that a viewer opens, then ends it; it answers a live-view request in
# deep Doze; and with sharing off and the app closed it still hears from the harness, whether it
# stays connected or only visits the server. The harness's log must show all of it, and
# the phone's own log must hold no coordinate. Last, the joiner deletes its account, which erases
# the app's data.
#
# Run it through core/test-with-server.sh, which builds and starts the server, from apps/android/:
#
#   adb reverse tcp:8443 tcp:8443
#   KINFOLD_TEST_DIR=. KINFOLD_TEST_CMD=./emulator-test.sh ../../core/test-with-server.sh
#
# Needs one booted emulator that adb sees (the walk goes through its console), and what the server
# script needs. Arguments go to Gradle, which builds a test build of the app: one that trusts the
# test server's certificate and takes its first steps from adb.
set -eu

role=${KINFOLD_TEST_ROLE:-joiner}
# A test build is an app of its own, beside the real one (build.gradle.kts).
pkg=ca.gureet.kinfold.test
activity=$pkg/ca.gureet.kinfold.ui.MainActivity
work=$(mktemp -d)
data="$work/harness"
harness_pid=
walker_pid=
cleanup() {
    if [ -n "$walker_pid" ]; then kill "$walker_pid" 2> /dev/null || true; fi
    if [ -n "$harness_pid" ]; then kill "$harness_pid" 2> /dev/null || true; fi
    adb shell dumpsys deviceidle unforce > /dev/null 2>&1 || true
    adb shell dumpsys battery reset > /dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

here=$(cd "$(dirname "$0")" && pwd)
gradle --console=plain -p "$here" assembleRelease -Pkinfold.cacert="$KINFOLD_CACERT" -Pkinfold.abis=x86_64 "$@"
gradle --console=plain -p "$here/../../spikes" :harness:installDist "$@"
harness="$here/../../spikes/harness/build/install/kinfold-harness/bin/kinfold-harness"
apk="$here/build/outputs/apk/release/kinfold-android-release.apk"

journal() { cat "$data"/logs/*.jsonl 2> /dev/null || true; }
applog() { adb logcat -d -s kinfold:I 2> /dev/null || true; }

fail() {
    echo "FAILED: $1" >&2
    echo "The harness's log:" >&2
    journal >&2
    if [ -f "$work/harness.out" ]; then
        echo "The harness's output:" >&2
        cat "$work/harness.out" >&2
    fi
    echo "The app's log:" >&2
    adb logcat -d -s kinfold:I kinfold-test:I AndroidRuntime:E >&2 || true
    echo "MapLibre's and the graphics' lines:" >&2
    adb logcat -d 2> /dev/null | grep -i -E 'mbgl|maplibre|egl|gles' | tail -n 60 >&2 || true
    echo "What the screen shows:" >&2
    adb shell dumpsys window 2> /dev/null | grep -E 'mCurrentFocus|mFocusedApp|mShowingLockscreen|mDreamingLockscreen|KeyguardShowing|isKeyguardShowing' >&2 || true
    adb shell dumpsys activity activities 2> /dev/null | grep -E 'ResumedActivity|mLastPausedActivity' >&2 || true
    exit 1
}

# Waits up to $3 seconds for $4 (default 1) lines matching $2 in the log $1 (journal or applog).
await() {
    waited=0
    until [ "$($1 | grep -c -E "$2")" -ge "${4:-1}" ]; do
        waited=$((waited + 2))
        [ "$waited" -gt "$3" ] && fail "nothing in $3 s matching $2"
        sleep 2
    done
    echo "Seen after $waited s: $2"
}

# Waits up to $2 seconds for the screen to show $1. A screen that moves can't be read, and is asked again.
shows() {
    waited=0
    until adb shell uiautomator dump /data/local/tmp/screen.xml > /dev/null 2>&1 &&
        adb shell cat /data/local/tmp/screen.xml 2> /dev/null | tr -d '\n' | grep -q -E "$1"; do
        waited=$((waited + 2))
        if [ "$waited" -gt "$2" ]; then
            echo "The last screen read: $(adb shell cat /data/local/tmp/screen.xml 2> /dev/null | tr -d '\n' | grep -o -E 'text="[^"]+"' | tr '\n' ' ')" >&2
            fail "the screen didn't show in $2 s: $1"
        fi
        sleep 2
    done
    echo "On the screen after $waited s: $1"
}

# Opens the app after its process ended. Until Android has noticed the end, it hands the start to the
# activity that is gone, and nothing opens: so again, until the app runs.
open_again() {
    waited=0
    until adb shell am start -n "$activity" && sleep 2 && adb shell pidof "$pkg" > /dev/null 2>&1; do
        waited=$((waited + 2))
        if [ "$waited" -gt 60 ]; then fail "the app didn't open again"; fi
    done
}

run_harness() {
    "$harness" run --data "$data" --cacert "$KINFOLD_CACERT" --locate-every 90s --alert-every 0 --ping 20s --quiet > "$work/harness.out" 2>&1 &
    harness_pid=$!
}

# The phone: the test build, its permissions as a person would grant them, and the battery exemption.
# Some emulators refuse to clear a log; the test reads only its own lines anyway.
adb logcat -c || true
adb install -r -g "$apk"
adb shell pm grant "$pkg" android.permission.ACCESS_BACKGROUND_LOCATION 2> /dev/null || true
adb shell dumpsys deviceidle whitelist +"$pkg"
# The map is drawn only where the app shows: the screen on and unlocked until the test turns it off.
adb shell settings put system screen_off_timeout 1800000
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard

case "$role" in
joiner)
    "$harness" setup "$KINFOLD_SETUP" --data "$data" --cacert "$KINFOLD_CACERT"
    code=$("$harness" invite --data "$data" --cacert "$KINFOLD_CACERT" | grep -o 'KFI0[A-Za-z0-9_-]*' | head -n 1)
    [ -n "$code" ] || fail "no invite code from the harness"
    run_harness
    adb shell am start -n "$activity" --es invite "$code" --es name "Test-phone" --ez watch true --ez share true --ez region true
    await journal '"e":"joined"' 120
    ;;
creator)
    adb shell am start -n "$activity" --es setup "$KINFOLD_SETUP" --es circle "Test-family" --es name "Test-phone" \
        --ez admit true --ez watch true --ez share true --ez region true
    waited=0
    code=
    until [ -n "$code" ]; do
        code=$(adb logcat -d -s kinfold-test:I 2> /dev/null | grep -o 'KFI0[A-Za-z0-9_-]*' | head -n 1 || true)
        waited=$((waited + 2))
        [ "$waited" -gt 120 ] && fail "the phone made no invite"
        sleep 2
    done
    echo "The phone's invite after $waited s"
    "$harness" join "$code" --data "$data" --cacert "$KINFOLD_CACERT" --timeout 5m || fail "the phone didn't let the harness in"
    await journal '"e":"joined"' 10
    run_harness
    ;;
*)
    fail "KINFOLD_TEST_ROLE is joiner or creator"
    ;;
esac

# A walk north at about 3 m/s, a fix every 3 seconds.
(
    i=0
    while true; do
        adb emu geo fix -123.1207 "$(awk "BEGIN { printf \"%.6f\", 49.2827 + $i * 0.00008 }")" > /dev/null 2>&1 || true
        i=$((i + 1))
        sleep 3
    done
) &
walker_pid=$!

# The region, downloaded whole and checked, then the map drawn from it and from the world map
# inside the app, with features from both.
await applog '"e":"region".*"state":"done"' 180
await applog '"e":"map".*"state":"(rendered|idle)".*"region":true.*"world_features":[1-9][0-9]*.*"region_features":[1-9]' 120
await journal '"e":"profile"' 120
await journal '"e":"watch"' 120
await journal '"e":"loc".*"moved_m"' 180
await journal '"e":"loc".*"answer_ms"' 240
# The harness also asks the phone to check in, once (PROTOCOL.md §8.2 `checkin_req`): the phone
# shows the ask and sends nothing because of it.
await journal '"e":"checkin_req"' 120
await applog '"e":"checkin_ask".*"state":"shown"' 120

# Phase 2, as the screens would start it: a check-in; an SOS that sends its start, updates as the
# phone walks, and its end; approximate sharing, then exact again, each told with a heartbeat.
adb shell am start -n "$activity" --ez checkin true
await journal '"e":"payload".*"type":"checkin"' 90
adb shell am start -n "$activity" --ez sos true
await journal '"e":"payload".*"type":"sos"' 150 3
await applog '"e":"sos".*"state":"ended_here"' 60
approx=$(journal | grep -c '"e":"hb".*"flags":\["approx"\]' || true)
adb shell am start -n "$activity" --es precision approx
await journal '"e":"hb".*"flags":\["approx"\]' 60 $((approx + 1))
exact=$(journal | grep -c '"e":"hb".*"flags":\["sharing"\]' || true)
adb shell am start -n "$activity" --es precision exact
await journal '"e":"hb".*"flags":\["sharing"\]' 60 $((exact + 1))

# History: the phone kept its own walk, and its history screen draws it.
adb shell am start -n "$activity" --ez history true
await applog '"e":"history".*"points":[1-9][0-9]*' 60

# Android makes the activity anew, here for larger text, as when the phone is turned: the person is
# where they were. A notification then opens its screen from there, and not only from the home screen.
turned=$(applog | grep -c '"e":"app","state":"opened".*"restored":true' || true)
adb shell settings put system font_scale 1.15
await applog '"e":"app","state":"opened".*"restored":true' 30 $((turned + 1))
shows 'text="Your history"' 60
adb shell am start -n "$activity" --es open alerts
shows 'text="Alerts".*text="Back"|text="Back".*text="Alerts"' 60
adb shell settings put system font_scale 1.0

# The home-screen widget, inflated as a launcher would: both people, and Check in.
adb shell am start -n "$activity" --ez widget true
await applog '"e":"widget","rows":[2-4],"check_in":true' 60

# A share link (spec §12): the server gets an update for it, a load of its page shows up on the
# phone as a view, and once the phone ends it the viewer's call answers 410. Only the test build
# prints the link's address, on its own logcat tag.
adb shell am start -n "$activity" --ez link true
waited=0
link=
until [ -n "$link" ]; do
    link=$(adb logcat -d -s kinfold-test:I 2> /dev/null | grep -o 'link https://[^ ]*#[A-Za-z0-9_-]*' | tail -n 1 | cut -c 6- || true)
    waited=$((waited + 2))
    [ "$waited" -gt 60 ] && fail "the phone made no share link"
    sleep 2
done
id=$(printf '%s' "$link" | sed 's|^.*/s/||; s|#.*$||')
latest() {
    curl -s -o /dev/null -w '%{http_code}' --cacert "$KINFOLD_CACERT" -H 'Kinfold-Api: 1' "$KINFOLD_SERVER/v1/shares/$id/latest?after=0&wait=$1" || true
}
got=
for attempt in 1 2 3 4 5 6; do
    got=$(latest 25)
    [ "$got" = 200 ] && break
done
[ "$got" = 200 ] || fail "the share link got no update: $got"
curl -fsS -o /dev/null --cacert "$KINFOLD_CACERT" "$KINFOLD_SERVER/s/$id" || fail "the viewer page didn't load"
await applog '"e":"link".*"state":"opened"' 60
adb shell am start -n "$activity" --ez endlinks true
await applog '"e":"link".*"state":"ended_here"' 60
got=$(latest 0)
[ "$got" = 410 ] || fail "the ended link answers $got, not 410"
if applog | grep -q -e "$id" -e "${link#*#}"; then
    fail "the phone's log holds the link"
fi

# Deep Doze: unplugged, screen off, forced idle. The next live-view request must still reach the
# phone on its stream.
asks=$(applog | grep -c '"e":"live_req".*"state":"received"' || true)
adb shell dumpsys battery unplug
adb shell input keyevent KEYCODE_SLEEP
adb shell dumpsys deviceidle force-idle
await applog '"e":"live_req".*"state":"received"' 200 $((asks + 1))
echo "In Doze: $(adb shell dumpsys deviceidle get deep | tr -d '\r')"

# Sharing off and the app closed. For someone who chose to stay connected the service stays, without
# looking for where the phone is, and the next request reaches the phone at once. For someone who
# didn't, the connection closes and the phone visits the server every so often: every 20 seconds
# here, instead of 15 minutes. The request that waited there arrives with a visit.
adb shell dumpsys deviceidle unforce > /dev/null
adb shell dumpsys battery reset
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb shell am start -n "$activity" --es stay yes --ez unshare true
await applog '"e":"service","state":"now","for":"listen"' 30
adb shell input keyevent KEYCODE_HOME
sleep 5
asks=$(applog | grep -c '"e":"live_req".*"state":"received"' || true)
fixes=$(applog | grep -c '"e":"fix"' || true)
await applog '"e":"live_req".*"state":"received"' 200 $((asks + 1))
[ "$(applog | grep -c '"e":"fix"' || true)" = "$fixes" ] || fail "the phone looked for where it is with sharing off"
closed=$(applog | grep -c '"e":"connection","state":"closed"' || true)
adb shell am start -n "$activity" --es stay no --ei visits 20
await applog '"e":"stay_connected","on":false' 30
adb shell input keyevent KEYCODE_HOME
await applog '"e":"connection","state":"closed"' 60 $((closed + 1))
asks=$(applog | grep -c '"e":"live_req".*"state":"received"' || true)
await applog '"e":"visit","state":"done"' 180
await applog '"e":"live_req".*"state":"received"' 240 $((asks + 1))

# The engine sends no faster than the server takes: no upload was refused for its rate.
if applog | grep -q '"e":"upload".*rate_limited'; then
    fail "uploads went faster than the server allows"
fi

# The phone's log holds times, distances and states: never a coordinate. The walk would show as
# 49.2… and -123.1… in degrees, or as the payloads' whole numbers, 49… and -123… in 10^-7 degree.
# Only the lines themselves are checked, not logcat's prefix, whose clock (07:55:49.041) would match.
if applog | sed -n 's/^.* kinfold *: //p' | grep -E '"(lat|lon|latitude|longitude)"|49\.[0-9]{3}|-123\.[0-9]{3}|[:,[]49[0-9]{7}[],}]|[:,[]-123[0-9]{7}[],}]' > "$work/leak" 2>&1; then
    cat "$work/leak" >&2
    fail "the phone's log holds a coordinate"
fi

# Deleting the account (API.md §5), as Settings does, on the joiner, whom the harness's admin
# needn't hand anything over: the phone saves its export, leaves the family, the server deletes
# the account, and the phone erases everything Kinfold kept and closes. Opened again, it is a phone
# that was never set up.
if [ "$role" = joiner ]; then
    adb shell dumpsys deviceidle unforce > /dev/null
    adb shell dumpsys battery reset
    adb shell input keyevent KEYCODE_WAKEUP
    adb shell wm dismiss-keyguard
    adb shell am start -n "$activity" --ez delete true
    await applog '"e":"export"' 60
    await applog '"e":"circle","state":"left"' 120
    await applog '"e":"account","state":"deleted"' 60
    await applog '"e":"account","state":"erasing"' 30
    waited=0
    while adb shell pidof "$pkg" > /dev/null 2>&1; do
        waited=$((waited + 2))
        [ "$waited" -gt 60 ] && fail "the app didn't close after erasing"
        sleep 2
    done
    fresh=$(applog | grep -c '"e":"process","state":"start".*"set_up":false' || true)
    open_again
    await applog '"e":"process","state":"start".*"set_up":false' 60 $((fresh + 1))

    # An erase that the phone going down cut short, with files left that no key opens: the next
    # start finishes it, and the app opens as on a phone that was never set up.
    fresh=$(applog | grep -c '"e":"process","state":"start".*"set_up":false' || true)
    adb shell am start -n "$activity" --ez cuterase true
    waited=0
    while adb shell pidof "$pkg" > /dev/null 2>&1; do
        waited=$((waited + 2))
        [ "$waited" -gt 60 ] && fail "the app didn't end in the middle of erasing"
        sleep 2
    done
    open_again
    await applog '"e":"account","state":"erased"' 60
    await applog '"e":"process","state":"start".*"set_up":false' 60 $((fresh + 1))
fi

if adb logcat -d -b crash | grep -q "$pkg"; then
    adb logcat -d -b crash >&2
    fail "the app crashed"
fi
echo "The app's log:"
applog | tail -n 60
echo "The Android app passed on the emulator as the $role."
