#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
#
# The iOS app in the simulator, against a real server and the harness as the other family
# member, as apps/android/emulator-test.sh runs the Android app. KINFOLD_TEST_ROLE picks how the
# phone gets in:
#
#   joiner   (the default) the harness sets up from the setup code and invites the phone, which
#            joins with the invite;
#   creator  the phone sets up from the setup code, founds the circle and invites the harness,
#            which joins; the phone lets it in.
#
# Either way the phone names itself, agrees to a silence watch, and shares while the simulator walks
# north; it downloads the map region the server offers (KINFOLD_TEST_REGION, which test-with-server.sh
# hands the server) and draws the map from it; it answers the harness's live-view requests, in front
# and then in the background; it checks in, keeps an SOS on for a while as it walks, then ends it,
# and shares approximately, then exactly again; it reads its walk back from its history and the
# home-screen widget's file back as the widget reads it; and it makes a share link that the test opens as a viewer would, then ends it. The harness's log must show all of it, and the phone's own log must
# hold no coordinate and no link. The joiner starts with its files' key where earlier versions kept it, and moves it. Last, the joiner deletes its account, which erases what the app kept,
# and the creator starts without its files' key, and is set back to a phone never set up.
#
# Run it through core/test-with-server.sh, which builds and starts the server, from apps/ios/:
#
#   SIMULATOR=<udid> KINFOLD_TEST_APP=<path to the simulator's Kinfold.app> \
#     KINFOLD_TEST_DIR=. KINFOLD_TEST_CMD=./simulator-test.sh ../../core/test-with-server.sh
#
# The simulator trusts the test server's certificate through its own keychain (simctl keychain), so
# the app is the one the family runs, built for the simulator in Debug, which reads its first steps
# from launch arguments (Kinfold/TestDriver.swift). Arguments go to Gradle, which builds the harness.
set -eu

role=${KINFOLD_TEST_ROLE:-joiner}
sim=${SIMULATOR:?SIMULATOR is the UDID of the simulator to run in}
app=${KINFOLD_TEST_APP:?KINFOLD_TEST_APP is the Kinfold.app built for the simulator}
bundle=ca.gureet.kinfold
work=$(mktemp -d)
data="$work/harness"
harness_pid=
walker_pid=
cleanup() {
    if [ -n "$walker_pid" ]; then kill "$walker_pid" 2> /dev/null || true; fi
    if [ -n "$harness_pid" ]; then kill "$harness_pid" 2> /dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

here=$(cd "$(dirname "$0")" && pwd)
gradle --console=plain -p "$here/../../tools/harness" installDist "$@"
harness="$here/../../tools/harness/build/install/kinfold-harness/bin/kinfold-harness"

xcrun simctl boot "$sim" 2> /dev/null || true
xcrun simctl bootstatus "$sim" -b > /dev/null
xcrun simctl keychain "$sim" add-root-cert "$KINFOLD_CACERT"
xcrun simctl uninstall "$sim" "$bundle" 2> /dev/null || true
xcrun simctl install "$sim" "$app"
# As a person would grant it: the location, always.
xcrun simctl privacy "$sim" grant location-always "$bundle"
xcrun simctl location "$sim" set 49.2827,-123.1207
container=$(xcrun simctl get_app_container "$sim" "$bundle" data)

journal() { cat "$data"/logs/*.jsonl 2> /dev/null || true; }
# The app and its extensions log in the app group's container; a build without the group, in the app's.
applog() {
    group=$(xcrun simctl get_app_container "$sim" "$bundle" group.ca.gureet.kinfold 2> /dev/null || true)
    if [ -n "$group" ]; then cat "$group/Library/Application Support/logs/"*.jsonl 2> /dev/null || true; fi
    cat "$container/Library/Application Support/logs/"*.jsonl 2> /dev/null || true
}

# Where the app's threads are, the main thread first: taken once a wait runs past 20 seconds, and
# shown if it fails, since iOS may have ended the app by then.
sample_app() {
    pid=$(pgrep -n -f 'Kinfold\.app/Kinfold( |$)' || true)
    if [ -n "$pid" ]; then sample "$pid" 2 -mayDie -file "$work/sample.txt" > /dev/null 2>&1 || true; fi
}

fail() {
    echo "FAILED: $1" >&2
    # A Mac short of time or memory makes everything late, the harness's own requests too.
    echo "What the Mac is busy with:" >&2
    { uptime; sysctl vm.swapusage; top -l 1 -o cpu -n 12 -stats pid,command,cpu,mem | tail -n 13; } >&2 || true
    echo "The harness's log:" >&2
    journal >&2
    if [ -f "$work/harness.out" ]; then
        echo "The harness's output:" >&2
        cat "$work/harness.out" >&2
    fi
    echo "The app's log:" >&2
    applog >&2
    echo "The simulator's lines from the app:" >&2
    xcrun simctl spawn "$sim" log show --last 10m --style compact --predicate 'process == "Kinfold"' 2> /dev/null | tail -n 80 >&2 || true
    # Whether iOS suspended or ended it, and whether it crashed.
    echo "What iOS did with the app:" >&2
    xcrun simctl spawn "$sim" log show --last 10m --style compact --predicate 'process == "runningboardd" AND eventMessage CONTAINS "kinfold"' 2> /dev/null | tail -n 20 >&2 || true
    if [ -f "$work/sample.txt" ]; then
        echo "The app's threads, 20 s into the wait:" >&2
        head -n 250 "$work/sample.txt" >&2
    fi
    for report in "$HOME"/Library/Logs/DiagnosticReports/Kinfold*; do
        if [ -f "$report" ]; then
            echo "$report:" >&2
            head -c 20000 "$report" >&2
        fi
    done
    exit 1
}

# Waits up to $3 seconds for $4 (default 1) lines matching $2 in the log $1 (journal or applog).
await() {
    waited=0
    rm -f "$work/sample.txt"
    until [ "$($1 | grep -c -E "$2")" -ge "${4:-1}" ]; do
        waited=$((waited + 2))
        [ "$waited" -gt "$3" ] && fail "nothing in $3 s matching $2"
        [ "$waited" = 20 ] && sample_app
        sleep 2
    done
    echo "Seen after $waited s: $2"
}

run_harness() {
    "$harness" run --data "$data" --cacert "$KINFOLD_CACERT" --locate-every 90s --alert-every 0 --ping 20s --quiet > "$work/harness.out" 2>&1 &
    harness_pid=$!
}

launch() {
    xcrun simctl launch "$sim" "$bundle" -KinfoldTestName Test-iPhone -KinfoldTestWatch YES -KinfoldTestShare YES -KinfoldTestRegion YES -KinfoldTestExtension YES -KinfoldTestSafety YES -KinfoldTestLink YES -KinfoldTestHistory YES -KinfoldTestWidget YES -KinfoldTestSheets YES "$@"
}

# The app carries both extensions, for the extension points iOS starts them for.
for ext in KinfoldNotifications:com.apple.usernotifications.service KinfoldLocation:com.apple.location.push.service; do
    point=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPointIdentifier' "$app/PlugIns/${ext%%:*}.appex/Info.plist" 2> /dev/null || true)
    [ "$point" = "${ext#*:}" ] || fail "the app doesn't carry ${ext%%:*}.appex for ${ext#*:}"
done

case "$role" in
joiner)
    "$harness" setup "$KINFOLD_SETUP" --data "$data" --cacert "$KINFOLD_CACERT"
    code=$("$harness" invite --data "$data" --cacert "$KINFOLD_CACERT" | grep -o 'KFI0[A-Za-z0-9_-]*' | head -n 1)
    [ -n "$code" ] || fail "no invite code from the harness"
    run_harness
    launch -KinfoldTestInvite "$code" -KinfoldTestDelete YES -KinfoldTestOldKey YES
    # The key of the app's files, left where the widget could read it too, as earlier versions did:
    # the app moves it to a place of its own and goes on with it.
    await applog '"e":"test","state":"old_key","moved":true' 60
    await journal '"e":"joined"' 120
    ;;
creator)
    launch -KinfoldTestSetup "$KINFOLD_SETUP" -KinfoldTestCircle Test-family -KinfoldTestAdmit YES
    waited=0
    until [ -s "$container/Documents/test-invite.txt" ]; do
        waited=$((waited + 2))
        [ "$waited" -gt 120 ] && fail "the phone made no invite"
        sleep 2
    done
    code=$(grep -o 'KFI0[A-Za-z0-9_-]*' "$container/Documents/test-invite.txt" | head -n 1)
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
        xcrun simctl location "$sim" set "$(awk "BEGIN { printf \"%.6f\", 49.2827 + $i * 0.00008 }"),-123.1207" > /dev/null 2>&1 || true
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

# With a sheet open: the question after a possible crash shows over it, and a tapped notification
# closes it for the screen it opens.
touch "$container/Documents/run-sheets"
await applog '"e":"test".*"state":"sheets","sheet":true,"question_over":true,"window_back":true,"sheet_after":false' 60

# In the background: another app in front. Sharing keeps Kinfold running there, so the next
# live-view request must still reach the phone on its stream, and be answered.
asks=$(applog | grep -c '"e":"live_req".*"state":"received"' || true)
answers=$(journal | grep -c '"e":"loc".*"answer_ms"' || true)
xcrun simctl launch "$sim" com.apple.Preferences > /dev/null
await applog '"e":"live_req".*"state":"received"' 200 $((asks + 1))
await journal '"e":"loc".*"answer_ms"' 120 $((answers + 1))

# The extensions' core, run inside the app on the app's files (TestDriver.swift): a push that
# isn't one is dropped; a fix goes up from a second client on the same files, without taking a
# sequence number the app took; and the app reads the files again before it goes on, with its
# stream open again.
connected=$(applog | grep -c '"e":"stream".*"state":"connected"' || true)
touch "$container/Documents/run-extension"
await applog '"e":"test".*"state":"extension_push".*"kind":"dropped"' 60
await applog '"e":"test".*"state":"extension_fix".*"sent":true' 60
await applog '"e":"reload"' 120
await applog '"e":"stream".*"state":"connected"' 120 $((connected + 1))
if applog | grep -E '"e":"upload".*"error"' | grep -q -i 'replay'; then
    fail "an upload took a sequence number already used"
fi

# Safety, as the screens would start it: a check-in; an SOS that sends its start, updates as the
# phone walks, and its end; approximate sharing, then exact again, each told with a heartbeat.
approx=$(journal | grep -c '"e":"hb".*"flags":\["approx"\]' || true)
exact=$(journal | grep -c '"e":"hb".*"flags":\["sharing"\]' || true)
touch "$container/Documents/run-safety"
await journal '"e":"payload".*"type":"checkin"' 90
await journal '"e":"payload".*"type":"sos"' 150 3
await applog '"e":"test".*"state":"sos_ended".*"told":true' 60
await journal '"e":"hb".*"flags":\["approx"\]' 60 $((approx + 1))
await journal '"e":"hb".*"flags":\["sharing"\]' 60 $((exact + 1))

# History: the phone kept its own walk.
touch "$container/Documents/run-history"
await applog '"e":"test".*"state":"history".*"points":[1-9]' 60

# The widget's file, sealed by the app and read back as the widget reads it: both members, and Check in.
touch "$container/Documents/run-widget"
await applog '"e":"test".*"state":"widget","rows":[2-4],"in_family":true' 60

# A share link (spec §12): the server gets an update for it, a load of its page shows up on the
# phone as a view, and once the phone ends it the viewer's call answers 410. Only the test build
# writes the link's address, to a file the test reads.
touch "$container/Documents/run-link"
waited=0
until [ -s "$container/Documents/test-link.txt" ]; do
    waited=$((waited + 2))
    [ "$waited" -gt 60 ] && fail "the phone made no share link"
    sleep 2
done
link=$(cat "$container/Documents/test-link.txt")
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
touch "$container/Documents/run-endlinks"
await applog '"e":"link".*"state":"ended_here"' 60
got=$(latest 0)
[ "$got" = 410 ] || fail "the ended link answers $got, not 410"
if applog | grep -q -e "$id" -e "${link#*#}"; then
    fail "the phone's log holds the link"
fi

# The engine sends no faster than the server takes: no upload was refused for its rate.
if applog | grep -q '"e":"upload".*rate_limited'; then
    fail "uploads went faster than the server allows"
fi

# The phone's log holds times, distances and states: never a coordinate. The walk would show as
# 49.2… and -123.1… in degrees, or as the payloads' whole numbers, 49… and -123… in 10^-7 degree.
if applog | grep -E '"(lat|lon|latitude|longitude)"|49\.[0-9]{3}|-123\.[0-9]{3}|[:,[]49[0-9]{7}[],}]|[:,[]-123[0-9]{7}[],}]' > "$work/leak" 2>&1; then
    cat "$work/leak" >&2
    fail "the phone's log holds a coordinate"
fi

# Deleting the account (API.md §5), as Settings does, on the joiner, whom the harness's admin
# needn't hand anything over: the phone makes its export, leaves the family, the server deletes
# the account, and the phone erases everything Kinfold kept, its log too, then starts again as a
# phone that was never set up, with nothing in its files. The app is still in the background, and
# sharing stops first, so only its background task keeps iOS from suspending it half way.
if [ "$role" = joiner ]; then
    touch "$container/Documents/run-delete"
    await applog '"e":"account","state":"erased","files_left":0,"keychain":0' 120
    await applog '"e":"test","state":"deleted","error":""' 30
    if applog | grep -q '"e":"test","state":"in"'; then
        fail "the log from before the account was deleted is still there"
    fi
fi

# A phone whose Keychain lost the key of the app's files, on the creator, which still has them: the
# app doesn't end at its start or make another key, and starts again as a phone never set up.
if [ "$role" = creator ]; then
    # iOS may start an app that follows the location again as soon as it was ended, and a launch that
    # finds it running only brings it to the front. So the one that runs must have these arguments.
    tries=0
    until
        pid=$(xcrun simctl launch --terminate-running-process "$sim" "$bundle" -KinfoldTestName Test-iPhone -KinfoldTestLostKey YES | sed 's/.*: //')
        ps -ww -o args= -p "$pid" | grep -q KinfoldTestLostKey
    do
        tries=$((tries + 1))
        [ "$tries" -lt 5 ] || fail "the app runs without the test's arguments after $tries launches"
        echo "The app runs without the test's arguments; launching it again"
    done
    await applog '"e":"account","state":"erased","files_left":0,"keychain":0' 60
fi

if ls "$HOME"/Library/Logs/DiagnosticReports/Kinfold* > /dev/null 2>&1; then
    cat "$HOME"/Library/Logs/DiagnosticReports/Kinfold* >&2
    fail "the app crashed"
fi
echo "The app's log:"
applog | tail -n 60
echo "The iOS app passed in the simulator as the $role."
