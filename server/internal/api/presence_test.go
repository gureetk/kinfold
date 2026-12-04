// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/gureetk/kinfold/server/internal/api"
)

// A Home Assistant install receives and never sends: it reads its circles' logs and its own
// inbox and stream, and every other call is refused (API.md §7).
func TestHomeAssistantCalls(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	ha := byLabel(l.devs, "jordan/ha")
	tok := l.login(ha)
	circle := "/v1/circles/" + b64(l.cid)
	for _, c := range []call{{method: "GET", path: "/v1/circles"}, {method: "GET", path: circle + "/head"},
		{method: "GET", path: circle + "/log"}, {method: "GET", path: "/v1/inbox"}} {
		c.token = tok
		expect(t, l.do(c), http.StatusOK, "")
	}
	for _, c := range []call{{method: "GET", path: "/v1/devices"}, {method: "GET", path: "/v1/tiles"},
		{method: "GET", path: circle + "/objects"}, {method: "DELETE", path: "/v1/push"},
		{method: "POST", path: circle + "/envelopes", body: envelopeNamed(t, "f23"), ctype: "application/octet-stream"}} {
		c.token = tok
		expect(t, l.do(c), http.StatusForbidden, "forbidden")
	}
	c, records, _ := l.open(ha, "")
	c.CloseNow()
	if len(records) != 0 {
		t.Fatalf("the install's stream started with %d records", len(records))
	}
}

// An envelope to a presence device never asks for a wake-up, reaches the install's inbox, and
// counts against a limit of its own, so that telling Home Assistant never holds back an alert
// (API.md §3, §7).
func TestPresenceEnvelopes(t *testing.T) {
	limits := generous
	limits.EnvelopesPerMinute, limits.EnvelopesPerHour = -1, -1 // no other envelope gets through
	l := newLive(t, limits, api.StreamTimes{})
	f23 := envelopeNamed(t, "f23") // Jordan's phone tells his install he is home
	expect(t, l.postWake(f23, "notify"), http.StatusBadRequest, "bad_request")
	expect(t, l.postWake(f23, ""), http.StatusCreated, "")
	expect(t, l.postWake(envelopeNamed(t, "f1"), ""), http.StatusTooManyRequests, "rate_limited")
	rec := l.do(call{method: "GET", path: "/v1/inbox", token: l.login(byLabel(l.devs, "jordan/ha"))})
	if !bytes.Contains(rec.Body.Bytes(), f23) {
		t.Fatal("the install's inbox lacks its presence")
	}

	limits = generous
	limits.PresencePerHour = -1
	l = newLive(t, limits, api.StreamTimes{})
	expect(t, l.postWake(f23, ""), http.StatusTooManyRequests, "rate_limited")
	expect(t, l.postWake(envelopeNamed(t, "f1"), ""), http.StatusCreated, "")
}

// Home Assistant installs have a switch of their own: off, the server registers none and the
// discovery document leaves the feature out (API.md §4, §5).
func TestPresenceDevicesSwitch(t *testing.T) {
	e := newEnv(t, generous)
	devs := devices(t)
	e.admin("PATCH", "/settings", `{"presence_devices": false}`)
	if f := decode(t, e.do(call{method: "GET", path: "/.well-known/kinfold"}))["features"].([]any); containsAny(f, "presence_devices") {
		t.Fatalf("features with the switch off: %v", f)
	}
	jordan, ha := byLabel(devs, "jordan/phone"), byLabel(devs, "jordan/ha")
	e.register(map[string]*device{"phone": jordan})
	expect(t, e.octets("POST", "/v1/devices", frames(ha.cert, ha.bundle), e.login(jordan)), http.StatusForbidden, "forbidden")
	e.admin("PATCH", "/settings", `{"presence_devices": true}`)
	if f := decode(t, e.do(call{method: "GET", path: "/.well-known/kinfold"}))["features"].([]any); !containsAny(f, "presence_devices") {
		t.Fatalf("features with the switch on: %v", f)
	}
	expect(t, e.octets("POST", "/v1/devices", frames(ha.cert, ha.bundle), e.login(jordan)), http.StatusCreated, "")
}

func containsAny(list []any, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
