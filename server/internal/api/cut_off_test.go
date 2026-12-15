// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// A device that a family took out, and that is in no other, stays out (API.md §5): tests of
// what its key can still do at the server.

const octets = "application/octet-stream"

// refusedStream checks that the device can't open a stream, and answers the status it got.
func (l *live) refusedStream(d *device) int {
	l.t.Helper()
	c, res, err := l.dial(l.login(d), "")
	if err == nil {
		c.CloseNow()
		l.t.Fatalf("%s opened a stream", d.label)
	}
	if res == nil {
		l.t.Fatalf("%s: %v", d.label, err)
	}
	return res.StatusCode
}

// Jordan's tablet was taken out of the family at entry 7, while Jordan stayed. Its key still
// logs in, and from then on it reads its removal and takes itself off the server, and nothing
// else: none of the account's calls, which would let whoever holds a lost phone deregister
// the owner's other devices, register one of their own or replace the identity key.
func TestARemovedDeviceReadsItsRemovalAndLeaves(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	tablet, phone := byLabel(l.devs, "jordan/tablet"), byLabel(l.devs, "jordan/phone")
	now := l.clk.Now()
	circle := "/v1/circles/" + b64(l.cid)
	tok := l.login(tablet)
	own := newDeviceOf(t, phone, identity.Phone, "jordan/of-the-finder", now)
	any := b64(make([]byte, 16))
	for _, c := range []call{
		{method: "GET", path: "/v1/devices"},
		{method: "GET", path: "/v1/circles"},
		{method: "DELETE", path: "/v1/devices/" + b64(phone.id)},
		{method: "POST", path: "/v1/devices", ctype: octets, body: frames(own.cert, own.bundle)},
		{method: "POST", path: "/v1/accounts/me/identity", ctype: octets, body: []byte{0}},
		{method: "DELETE", path: "/v1/accounts/me"},
		{method: "POST", path: "/v1/circles", ctype: octets, body: []byte{0}},
		{method: "GET", path: circle + "/head"},
		{method: "POST", path: circle + "/log", ctype: octets, body: []byte{0}},
		{method: "GET", path: circle + "/objects"},
		{method: "GET", path: circle + "/watches"},
		{method: "POST", path: circle + "/envelopes", ctype: octets, body: []byte{0}},
		{method: "GET", path: "/v1/inbox"},
		{method: "DELETE", path: "/v1/push"},
		{method: "POST", path: "/v1/invites", ctype: "application/json", body: []byte(`{}`)},
		{method: "POST", path: "/v1/invites/" + any + "/requests", ctype: octets, body: []byte{0}},
		{method: "GET", path: "/v1/invites/" + any + "/requests"},
		{method: "PUT", path: "/v1/invites/" + any + "/result", ctype: octets, body: []byte{0}},
		{method: "DELETE", path: "/v1/invites/" + any},
		{method: "POST", path: "/v1/shares", ctype: "application/json", body: []byte(`{}`)},
		{method: "DELETE", path: "/v1/shares/" + any},
		{method: "GET", path: "/v1/tiles"},
	} {
		c.token = tok
		if rec := l.do(c); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s as the removed tablet: %d, want 403", c.method, c.path, rec.Code)
		}
	}
	if code := l.refusedStream(tablet); code != http.StatusForbidden {
		t.Errorf("the stream: %d, want 403", code)
	}
	// The owner's phone is untouched.
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(phone)}), http.StatusOK, "")

	// What is left to it: its removal, logging out, and taking itself off the server.
	rec := l.do(call{method: "GET", path: circle + "/log", token: tok})
	if rec.Code != http.StatusOK || rec.Header().Get("Kinfold-Seq") != "7" {
		t.Fatalf("its removal: %d, seq %q", rec.Code, rec.Header().Get("Kinfold-Seq"))
	}
	expect(t, l.do(call{method: "DELETE", path: "/v1/auth/session", token: tok}), http.StatusNoContent, "")
	expect(t, l.do(call{method: "GET", path: circle + "/log", token: tok}), http.StatusUnauthorized, "unauthorized")
	expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(tablet.id), token: l.login(tablet)}), http.StatusNoContent, "")
	if code, _ := l.loginCode(tablet); code != http.StatusUnauthorized {
		t.Errorf("it logged in after deregistering itself: %d", code)
	}
}

// The removal reaches a device on its stream as an event, and then the server closes the
// stream and forgets where to push: nothing more is sent to it. When its account adds it to
// the family again, it is a device like any other again.
func TestRemovingADeviceEndsItsStreamAndPushes(t *testing.T) {
	relay := newFakeRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, func(c *api.Config) { c.Push.Relay = relay.URL })
	tablet, alex := byLabel(l.devs, "alex/tablet"), byLabel(l.devs, "alex/phone")
	circle := "/v1/circles/" + b64(l.cid)
	l.registerRelay(tablet, "tablet-notify", "")
	conn, _, _ := l.open(tablet, "")
	if code := l.appendAs(alex, memberlog.RemoveDevice, removal(tablet)); code != http.StatusCreated {
		t.Fatalf("removing the tablet: %d", code)
	}
	if ev := awaitEvent(t, conn); ev["type"] != "removed" || ev["circle_id"] != b64(l.cid) {
		t.Fatalf("the event: %v", ev)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		if _, _, err := conn.Read(ctx); err != nil {
			if websocket.CloseStatus(err) != api.CloseSessionEnded {
				t.Fatalf("the stream ended with %v", err)
			}
			break
		}
	}
	l.st.View(func(tx store.Tx) error {
		if _, err := tx.Push(tablet.id); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("its push registration is still there: %v", err)
		}
		return nil
	})
	if code := l.refusedStream(tablet); code != http.StatusForbidden {
		t.Errorf("a new stream: %d, want 403", code)
	}
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), http.StatusForbidden, "forbidden")

	if code := l.appendAs(alex, memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the tablet again: %d", code)
	}
	tok := l.login(tablet)
	expect(t, l.do(call{method: "GET", path: circle + "/head", token: tok}), http.StatusOK, "")
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: tok}), http.StatusOK, "")
}

// The rule is about a device that is in no circle at all. One that a family took out while it
// is in another keeps working there, with its account's rights, until that one takes it out
// too. And an account that leaves a family isn't cut off: it left with its devices, and may
// found or join another, or delete itself.
func TestOnlyADeviceInNoCircleIsCutOff(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	phone, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	now := l.clk.Now()
	tok := l.login(phone)
	// A second family, founded by Jordan's phone, and a tablet of Jordan's in both.
	genesis := redated(phone, tv.Hex(tv.Obj(tv.Arr(tv.Obj(tv.Load(t)["log"])["entries"])[0])["raw"]), now)
	expect(t, l.octets("POST", "/v1/circles", genesis, tok), http.StatusCreated, "")
	second := kcrypto.H("circle-id", genesis)[:16]
	tablet := newDeviceOf(t, phone, identity.Tablet, "jordan/both", now)
	expect(t, l.octets("POST", "/v1/devices", frames(tablet.cert, tablet.bundle), tok), http.StatusCreated, "")
	if code := l.appendAs(phone, memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the tablet to the first family: %d", code)
	}
	add := signedEntry(phone, memberlog.AddDevice, second, 1, memberlog.Hash(genesis), now, 0, wire.Concat(tablet.cert, tablet.bundle))
	expect(t, l.octets("POST", "/v1/circles/"+b64(second)+"/log", add, tok), http.StatusCreated, "")

	// Out of the first family: still a device of the second.
	if code := l.appendAs(phone, memberlog.RemoveDevice, freshRemoval(l.state(), tablet)); code != http.StatusCreated {
		t.Fatalf("removing the tablet from the first family: %d", code)
	}
	ttok := l.login(tablet)
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: ttok}), http.StatusOK, "")
	expect(t, l.do(call{method: "GET", path: "/v1/circles/" + b64(second) + "/head", token: ttok}), http.StatusOK, "")
	expect(t, l.do(call{method: "GET", path: "/v1/circles/" + b64(l.cid) + "/head", token: ttok}), http.StatusNotFound, "not_found")
	// Out of the second too: cut off.
	remove := signedEntry(phone, memberlog.RemoveDevice, second, 2, memberlog.Hash(add), now, 0, freshRemoval(l.stateOf(second), tablet))
	expect(t, l.octets("POST", "/v1/circles/"+b64(second)+"/log", remove, tok), http.StatusCreated, "")
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: ttok}), http.StatusForbidden, "forbidden")

	// Maya leaves the family: her phone keeps her account's calls.
	if code := l.appendAs(maya, memberlog.RemoveMember, wire.Concat(maya.account, make([]byte, 32), wire.Vec32(nil))); code != http.StatusCreated {
		t.Fatalf("leaving: %d", code)
	}
	mtok := l.login(maya)
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: mtok}), http.StatusOK, "")
	expect(t, l.do(call{method: "GET", path: "/v1/circles/" + b64(l.cid) + "/log", token: mtok}), http.StatusOK, "") // her removal
	expect(t, l.do(call{method: "DELETE", path: "/v1/accounts/me", token: mtok}), http.StatusNoContent, "")
}

// A recovery device takes itself off the server and no other device (API.md §5): whoever
// finds a kit could otherwise take every phone of the account off it, with nothing in any
// log to tell the family. It still registers a device, which is what a kit is for.
func TestARecoveryDeviceDeregistersOnlyItself(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	kit, phone, web := byLabel(l.devs, "jordan/recovery"), byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "jordan/web")
	tok := l.login(kit)
	for _, d := range []*device{phone, web} {
		expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(d.id), token: tok}), http.StatusForbidden, "forbidden")
		l.login(d) // it is still registered
	}
	recovered := newDeviceOf(t, phone, identity.Phone, "jordan/recovered", l.clk.Now())
	expect(t, l.octets("POST", "/v1/devices", frames(recovered.cert, recovered.bundle), tok), http.StatusCreated, "")
	expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(kit.id), token: tok}), http.StatusNoContent, "")
	// A phone still takes any device of its account off.
	expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(web.id), token: l.login(phone)}), http.StatusNoContent, "")
}

// A silence alert names the family, the device that went quiet and when it was last heard.
// It goes to the watcher's phones that are in that family, and to no other device of the
// account: not to a phone that was never in it, nor to one it took out.
func TestASilenceAlertStaysInTheFamily(t *testing.T) {
	relay := newFakeRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, func(c *api.Config) { c.Push.Relay = relay.URL })
	jordan, outside, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "jordan/phone2"), byLabel(l.devs, "maya/phone")
	if l.state().Device(outside.id) != nil {
		t.Fatal("the second phone is in the family's log")
	}
	l.registerRelay(jordan, "inside-notify", "")
	l.registerRelay(outside, "outside-notify", "")
	start := l.clk.Now()
	if r := l.putWatch(jordan, maya, grant(maya, l.cid, jordan.account, 15, start, start+1440*minute)); r.code != http.StatusNoContent {
		t.Fatalf("register: %d %s", r.code, r.body)
	}
	for _, at := range []uint64{start + 15*minute, start + 15*minute + api.WakeWait} { // the wake-up, then the alert
		l.clk.Set(at)
		if err := l.srv.CheckSilences(); err != nil {
			t.Fatal(err)
		}
	}
	relay.next(t, "inside-notify")
	relay.none(t, "outside-notify")
}
