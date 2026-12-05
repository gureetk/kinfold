// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"net/http"
	"strconv"
	"testing"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// What a device sent stays in its account's share of the circle after the device
// deregisters itself, so it can't give the account a fresh share. Scaled down: a share of
// 3,000 bytes and a circle of 6,000 stand for 128 MB and 512 MB. It runs through the API's
// own sweep, with the share it passes to the store.
func TestADeregisteredDeviceStaysInItsAccountsShare(t *testing.T) {
	run := func(deregister bool) (mayaKept bool, jordanKept int) {
		l := newLive(t, generous, api.StreamTimes{})
		defer func(old store.Retention) { api.Retention = old }(api.Retention)
		api.Retention.AccountShare, api.Retention.CircleBytes = 3000, 6000
		jphone, jweb, alex := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "jordan/web"), byLabel(l.devs, "alex/phone")
		head := memberlog.Hash(tv.Hex(tv.Obj(tv.Arr(tv.Obj(tv.Load(t)["log"])["entries"])[20])["raw"]))
		path := "/v1/circles/" + b64(l.cid) + "/envelopes"
		// Maya's envelope waits for Alex's phone: the oldest in the circle.
		f7 := envelopeNamed(t, "f7")
		l.post(f7)
		send := func(d *device, seq uint64) {
			env := signedEnvelope(d, 2, l.cid, seq, l.clk.Now(), 2_592_000, head, [][]byte{alex.id}, 686) // 950 bytes
			expect(t, l.octets("POST", path, env, l.login(d)), http.StatusCreated, "")
		}
		for i := uint64(0); i < 3; i++ {
			send(jweb, 5000+i)
		}
		if deregister {
			expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(jweb.id), token: l.login(jweb)}), http.StatusNoContent, "")
		}
		for i := uint64(0); i < 3; i++ {
			send(jphone, 6000+i)
		}
		if _, err := l.srv.Sweep(); err != nil {
			t.Fatal(err)
		}
		for _, e := range held(t, l.st, alex.id, [][]byte{l.cid}, l.clk.Now()) {
			switch {
			case bytes.Equal(e.Raw, f7):
				mayaKept = true
			case bytes.Equal(e.Sender, jweb.id) || bytes.Equal(e.Sender, jphone.id):
				jordanKept++
			}
		}
		return mayaKept, jordanKept
	}
	for _, deregister := range []bool{false, true} {
		if maya, jordan := run(deregister); !maya || jordan != 3 {
			t.Errorf("web device deregistered %v: Jordan's account keeps %d of 6 (want its newest 3), Maya's envelope kept: %v",
				deregister, jordan, maya)
		}
	}
}

// Leaving keeps nothing stored: a circle's envelopes go when its last member leaves, so an
// account can't found, fill, leave and found again past its 8 circles.
func TestLeavingKeepsNothingStored(t *testing.T) {
	limits := generous
	limits.AppendsPerDevice = 1000
	e := newEnv(t, limits)
	devs := devices(t)
	e.register(devs)
	jordan := byLabel(devs, "jordan/phone")
	genesis := tv.Hex(tv.Obj(tv.Arr(tv.Obj(tv.Load(t)["log"])["entries"])[0])["raw"])
	base := createdAt(genesis)
	e.clk.Set(base)
	tok := e.login(jordan)
	rounds := api.MaxCirclesPerAccount + 2
	var cids [][]byte
	for i := 0; i < rounds; i++ {
		now := base + uint64(i)
		e.clk.Set(now)
		g := redated(jordan, genesis, now) // another created_at: another circle
		expect(t, e.octets("POST", "/v1/circles", g, tok), http.StatusCreated, "")
		cid := kcrypto.H("circle-id", g)[:16]
		cids = append(cids, cid)
		env := signedEnvelope(jordan, 2, cid, 1, now, 2_592_000, memberlog.Hash(g), [][]byte{jordan.id}, 1000)
		expect(t, e.octets("POST", "/v1/circles/"+b64(cid)+"/envelopes", env, tok), http.StatusCreated, "")
		leave := signedEntry(jordan, memberlog.RemoveMember, cid, 1, memberlog.Hash(g), now, 0,
			wire.Concat(jordan.account, make([]byte, 32), wire.Vec32(nil)))
		expect(t, e.octets("POST", "/v1/circles/"+b64(cid)+"/log", leave, tok), http.StatusCreated, "")
		if n := len(held(t, e.st, jordan.id, cids, now)); n != 0 {
			t.Fatalf("after leaving circle %d the server holds %d envelopes", i+1, n)
		}
	}
}

// Ending a watch that nothing registers covers a grant dated up to 10 minutes ahead of the
// server's clock, which the server hasn't seen, whether the watcher took its watch down or
// never registered it.
func TestAnUnregisteredEndingCoversAGrantDatedAhead(t *testing.T) {
	for _, registered := range []bool{true, false} {
		l := newLive(t, generous, api.StreamTimes{})
		jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
		start := l.clk.Now()
		g := grant(maya, l.cid, jordan.account, 60, start+9*minute, start+35*1440*minute) // Maya's clock runs 9 minutes fast
		path := "/v1/circles/" + b64(l.cid) + "/watches/" + b64(maya.id)
		if registered {
			if r := l.putWatch(jordan, maya, g); r.code != http.StatusNoContent {
				t.Fatalf("register: %d %s", r.code, r.body)
			}
			expect(t, l.do(call{method: "DELETE", path: path, token: l.login(jordan)}), http.StatusNoContent, "")
		}
		l.clk.Set(start + 2*minute)
		expect(t, l.do(call{method: "DELETE", path: path + "?watcher=" + b64(jordan.account), token: l.login(maya)}), http.StatusNoContent, "")
		l.clk.Set(start + 10*1440*minute)
		if r := l.putWatch(jordan, maya, g); r.code != http.StatusConflict {
			t.Errorf("registered before: %v; a grant dated ahead, after the ending: %d %s", registered, r.code, r.body)
		}
	}
}

// A second ending also covers a grant dated ahead of the server's clock: the server keeps the
// first ending for 35 days, and the second must not count from its clock alone.
func TestASecondEndingCoversAGrantDatedAhead(t *testing.T) {
	for _, registered := range []bool{true, false} {
		l := newLive(t, generous, api.StreamTimes{})
		jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
		start := l.clk.Now()
		path := "/v1/circles/" + b64(l.cid) + "/watches/" + b64(maya.id)
		ending := path + "?watcher=" + b64(jordan.account)
		g1 := grant(maya, l.cid, jordan.account, 60, start, start+35*1440*minute)
		if r := l.putWatch(jordan, maya, g1); r.code != http.StatusNoContent {
			t.Fatalf("the first watch: %d %s", r.code, r.body)
		}
		expect(t, l.do(call{method: "DELETE", path: ending, token: l.login(maya)}), http.StatusNoContent, "")
		day2 := start + 1440*minute
		l.clk.Set(day2)
		g2 := grant(maya, l.cid, jordan.account, 60, day2+9*minute, day2+35*1440*minute) // Maya's clock runs 9 minutes fast
		if registered {
			if r := l.putWatch(jordan, maya, g2); r.code != http.StatusNoContent {
				t.Fatalf("the second watch: %d %s", r.code, r.body)
			}
			expect(t, l.do(call{method: "DELETE", path: path, token: l.login(jordan)}), http.StatusNoContent, "")
		}
		l.clk.Set(day2 + 2*minute)
		expect(t, l.do(call{method: "DELETE", path: ending, token: l.login(maya)}), http.StatusNoContent, "")
		l.clk.Set(day2 + 10*1440*minute)
		if r := l.putWatch(jordan, maya, g2); r.code != http.StatusConflict {
			t.Errorf("registered before: %v; the grant ended, ten days later: %d %s", registered, r.code, r.body)
		}
	}
}

// An ending that names the newest grant the phone issued covers that grant and every one
// before it, and nothing after: a grant issued a minute later registers at once. An ending
// that names none counts from 10 minutes ahead, so a grant issued within them is refused.
func TestANamedEndingLeavesNoGap(t *testing.T) {
	for _, named := range []bool{true, false} {
		l := newLive(t, generous, api.StreamTimes{})
		jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
		start := l.clk.Now()
		held := grant(maya, l.cid, jordan.account, 60, start+3*minute, start+35*1440*minute) // the watcher holds it, unregistered
		path := "/v1/circles/" + b64(l.cid) + "/watches/" + b64(maya.id) + "?watcher=" + b64(jordan.account)
		if named {
			path += "&issued_at=" + strconv.FormatUint(start+3*minute, 10)
		}
		expect(t, l.do(call{method: "DELETE", path: path, token: l.login(maya)}), http.StatusNoContent, "")
		l.clk.Set(start + minute)
		fresh := l.putWatch(jordan, maya, grant(maya, l.cid, jordan.account, 60, start+4*minute, start+35*1440*minute))
		if want := map[bool]int{true: http.StatusNoContent, false: http.StatusConflict}[named]; fresh.code != want {
			t.Errorf("named: %v; a grant issued after the ending: %d, want %d", named, fresh.code, want)
		}
		if named {
			expect(t, l.do(call{method: "DELETE", path: "/v1/circles/" + b64(l.cid) + "/watches/" + b64(maya.id), token: l.login(jordan)}), http.StatusNoContent, "")
		}
		l.clk.Set(start + 10*1440*minute)
		if r := l.putWatch(jordan, maya, held); r.code != http.StatusConflict {
			t.Errorf("named: %v; the grant the ending covers: %d %s", named, r.code, r.body)
		}
	}
}

// Ending a watch again, with nothing registered, moves the ending later: a grant issued
// between the two endings is refused too.
func TestEndingAgainMovesTheEndingLater(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	start := l.clk.Now()
	path := "/v1/circles/" + b64(l.cid) + "/watches/" + b64(maya.id) + "?watcher=" + b64(jordan.account)
	expect(t, l.do(call{method: "DELETE", path: path, token: l.login(maya)}), http.StatusNoContent, "")
	g := grant(maya, l.cid, jordan.account, 60, start+20*minute, start+35*1440*minute)
	l.clk.Set(start + 30*minute)
	expect(t, l.do(call{method: "DELETE", path: path, token: l.login(maya)}), http.StatusNoContent, "")
	l.clk.Set(start + 60*minute)
	if r := l.putWatch(jordan, maya, g); r.code != http.StatusConflict {
		t.Errorf("a grant issued between two endings: %d %s", r.code, r.body)
	}
}
