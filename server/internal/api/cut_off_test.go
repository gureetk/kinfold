// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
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

// founding is the GENESIS of a family that d founds at now.
func founding(d *device, now uint64) []byte {
	body := wire.Concat(d.cert, wire.Vec16(d.chain), d.bundle, make([]byte, 32), make([]byte, memberlog.DetailsLen))
	return signedEntry(d, memberlog.Genesis, make([]byte, 16), 0, make([]byte, 32), now, 0, body)
}

// nothingMore checks that a stream brings no event for a moment. It is the last thing a test
// does with the stream.
func nothingMore(t *testing.T, c *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		if len(b) > 0 && b[0] == 0x05 {
			t.Fatalf("the stream brought an event: %s", b[1:])
		}
	}
}

// A device its account has removed is out of every circle, not only the one it was taken out
// of. A lost phone can found a family of its own before its owner removes it, which needs no
// key but its own, and nobody else could ever take it out of that one: it must not keep the
// account's calls by it. Nothing the phone can write brings it back either. Its account does,
// by adding it to a circle again.
func TestARemovedDeviceIsOutOfEveryCircle(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	phone, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	now := l.clk.Now()
	tok := l.login(phone)
	tablet := newDeviceOf(t, phone, identity.Tablet, "jordan/lost", now)
	expect(t, l.octets("POST", "/v1/devices", frames(tablet.cert, tablet.bundle), tok), http.StatusCreated, "")
	if code := l.appendAs(phone, memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the tablet to the family: %d", code)
	}
	// The tablet founds a family of its own, and holds a second one back for later.
	ttok := l.login(tablet)
	genesis, later := founding(tablet, now), founding(tablet, now+1)
	expect(t, l.octets("POST", "/v1/circles", genesis, ttok), http.StatusCreated, "")
	own := "/v1/circles/" + b64(kcrypto.H("circle-id", genesis)[:16])
	expect(t, l.do(call{method: "GET", path: own + "/head", token: ttok}), http.StatusOK, "")

	if code := l.appendAs(phone, memberlog.RemoveDevice, freshRemoval(l.state(), tablet)); code != http.StatusCreated {
		t.Fatalf("removing the tablet from the family: %d", code)
	}
	ttok = l.login(tablet)
	for _, c := range []call{
		{method: "GET", path: "/v1/devices"},
		{method: "DELETE", path: "/v1/devices/" + b64(phone.id)},
		{method: "DELETE", path: "/v1/accounts/me"},
		{method: "GET", path: own + "/head"},
		{method: "GET", path: own + "/objects"},
		{method: "POST", path: "/v1/circles", ctype: octets, body: later},
	} {
		c.token = ttok
		if rec := l.do(c); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s as the removed tablet: %d, want 403", c.method, c.path, rec.Code)
		}
	}
	if code := l.refusedStream(tablet); code != http.StatusForbidden {
		t.Errorf("the stream: %d, want 403", code)
	}
	// It reads its removal, and no log besides: not that of the family it is still in.
	rec := l.do(call{method: "GET", path: "/v1/circles/" + b64(l.cid) + "/log", token: ttok})
	if rec.Code != http.StatusOK || rec.Header().Get("Kinfold-Seq") != "22" {
		t.Errorf("its removal: %d, seq %q", rec.Code, rec.Header().Get("Kinfold-Seq"))
	}
	expect(t, l.do(call{method: "GET", path: own + "/log", token: ttok}), http.StatusNotFound, "not_found")

	// A family of its founding doesn't bring it back, whoever posts it: here another phone,
	// to a server in repair mode, which takes back a family it lost from any phone.
	l.admin("POST", "/repair", `{"hours": 1}`)
	expect(t, l.octets("POST", "/v1/circles", later, l.login(maya)), http.StatusCreated, "")
	l.admin("DELETE", "/repair", ``)
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), http.StatusForbidden, "forbidden")

	// Its account adds it to the family again: a device like any other, in each of its circles.
	if code := l.appendAs(phone, memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the tablet again: %d", code)
	}
	ttok = l.login(tablet)
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: ttok}), http.StatusOK, "")
	expect(t, l.do(call{method: "GET", path: own + "/head", token: ttok}), http.StatusOK, "")
}

// Only a device's own account cuts it off, through another of its devices. A family's admin
// takes a member's phone out of the family and no further: the admin has no say over the
// member's account, and could otherwise stop that phone from deleting the account or
// founding a family of its own. A device that takes itself out is in its owner's hands. And
// an account that leaves a family left with its devices: it may found or join another, or
// delete itself.
func TestOnlyItsOwnAccountCutsADeviceOff(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	jordan, alex, tablet, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "alex/phone"), byLabel(l.devs, "alex/tablet"), byLabel(l.devs, "maya/phone")
	circle := "/v1/circles/" + b64(l.cid)
	stays := func(who string) {
		t.Helper()
		tok := l.login(tablet)
		expect(t, l.do(call{method: "GET", path: "/v1/devices", token: tok}), http.StatusOK, "")
		expect(t, l.do(call{method: "GET", path: circle + "/head", token: tok}), http.StatusNotFound, "not_found") // out of the family
		expect(t, l.do(call{method: "GET", path: circle + "/log", token: tok}), http.StatusOK, "")                 // its removal
		c, _, _ := l.open(tablet, "")
		c.Close(websocket.StatusNormalClosure, "")
		if code := l.appendAs(alex, memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle)); code != http.StatusCreated {
			t.Fatalf("adding the tablet again after %s took it out: %d", who, code)
		}
	}
	// Jordan, the family's admin, takes Alex's tablet out.
	if code := l.appendAs(jordan, memberlog.RemoveDevice, freshRemoval(l.state(), tablet)); code != http.StatusCreated {
		t.Fatalf("the admin removing the tablet: %d", code)
	}
	stays("the admin")
	// The tablet takes itself out.
	if code := l.appendAs(tablet, memberlog.RemoveDevice, removal(tablet)); code != http.StatusCreated {
		t.Fatalf("the tablet removing itself: %d", code)
	}
	stays("it")
	// Alex's phone takes it out: Alex has given it up.
	if code := l.appendAs(alex, memberlog.RemoveDevice, removal(tablet)); code != http.StatusCreated {
		t.Fatalf("Alex removing the tablet: %d", code)
	}
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), http.StatusForbidden, "forbidden")

	// Maya leaves the family: her phone keeps her account's calls.
	if code := l.appendAs(maya, memberlog.RemoveMember, wire.Concat(maya.account, make([]byte, 32), wire.Vec32(nil))); code != http.StatusCreated {
		t.Fatalf("leaving: %d", code)
	}
	mtok := l.login(maya)
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: mtok}), http.StatusOK, "")
	expect(t, l.do(call{method: "GET", path: circle + "/log", token: mtok}), http.StatusOK, "") // her removal
	expect(t, l.do(call{method: "DELETE", path: "/v1/accounts/me", token: mtok}), http.StatusNoContent, "")
}

// An invite is to a family, and only the inviter's phones in that family act on it: one the
// family has taken out, which is still a phone of the inviter's account, doesn't hear who
// asks to join, read what they sent, answer them or end the invite.
func TestAnInviteIsForTheInvitersPhonesInTheFamily(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	phone, sam := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "sam/phone")
	now := l.clk.Now()
	tok := l.login(phone)
	tablet := newDeviceOf(t, phone, identity.Tablet, "jordan/out", now)
	expect(t, l.octets("POST", "/v1/devices", frames(tablet.cert, tablet.bundle), tok), http.StatusCreated, "")
	if code := l.appendAs(phone, memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the tablet to the family: %d", code)
	}
	id := bytes.Repeat([]byte{7}, 16)
	invite := "/v1/invites/" + b64(id)
	expect(t, l.json("POST", "/v1/invites", map[string]any{"circle_id": b64(l.cid), "invite_id": b64(id), "expires_at": now + 3_600_000}, tok),
		http.StatusCreated, "")
	// The tablet takes itself out of the family, so it stays a phone of Jordan's account.
	if code := l.appendAs(tablet, memberlog.RemoveDevice, removal(tablet)); code != http.StatusCreated {
		t.Fatalf("the tablet removing itself: %d", code)
	}
	inside, _, _ := l.open(phone, "")
	outside, _, _ := l.open(tablet, "")
	expect(t, l.octets("POST", invite+"/requests", joinMessage(id, 1), l.login(sam)), http.StatusCreated, "")
	if ev := event(t, inside); ev["type"] != "join_request" {
		t.Fatalf("the inviter's phone in the family: %v", ev)
	}
	nothingMore(t, outside)
	ttok := l.login(tablet)
	expect(t, l.do(call{method: "GET", path: invite + "/requests", token: ttok}), http.StatusForbidden, "forbidden")
	expect(t, l.octets("PUT", invite+"/result", joinMessage(id, 2), ttok), http.StatusForbidden, "forbidden")
	expect(t, l.do(call{method: "DELETE", path: invite, token: ttok}), http.StatusForbidden, "forbidden")
	// The phone in the family does all three, and an invite that has ended can be ended again
	// from anywhere: that changes nothing.
	expect(t, l.do(call{method: "GET", path: invite + "/requests", token: tok}), http.StatusOK, "")
	expect(t, l.do(call{method: "DELETE", path: invite, token: tok}), http.StatusNoContent, "")
	expect(t, l.do(call{method: "DELETE", path: invite, token: ttok}), http.StatusNoContent, "")
}

// A restored server takes back the entries it lost, in order, and an old removal among them
// may be followed by the entry that adds the device again. The removal keeps the device out
// until that entry is back too, and leaves its push registration alone: the device, which
// was never told it had gone, has no reason to register again.
func TestARemovalPostedAgainKeepsThePushRegistration(t *testing.T) {
	relay := newFakeRelay(t)
	e := newEnv(t, generous, func(c *api.Config) { c.Push.Relay = relay.URL })
	devs := devices(t)
	e.register(devs)
	cid := e.replayMainLog(devs, 6) // the server lost entry 7, in which Jordan's phone removes Jordan's tablet
	raw7 := tv.Hex(tv.Obj(tv.Arr(tv.Obj(tv.Load(t)["log"])["entries"])[7])["raw"])
	phone, tablet, maya := byLabel(devs, "jordan/phone"), byLabel(devs, "jordan/tablet"), byLabel(devs, "maya/phone")
	expect(t, e.json("PUT", "/v1/push", map[string]any{"kind": "relay", "notify": b64([]byte("tablet-notify"))}, e.login(tablet)), http.StatusNoContent, "")
	registered := func() bool {
		var err error
		e.st.View(func(tx store.Tx) error { _, err = tx.Push(tablet.id); return nil })
		return err == nil
	}
	e.clk.Set(createdAt(raw7) + 60_000)
	e.admin("POST", "/repair", `{"hours": 1}`)
	repair := "/v1/circles/" + b64(cid) + "/log/repair"
	expect(t, e.octets("POST", repair, raw7, e.login(maya)), http.StatusCreated, "")
	expect(t, e.do(call{method: "GET", path: "/v1/devices", token: e.login(tablet)}), http.StatusForbidden, "forbidden")
	if !registered() {
		t.Error("the removal, posted again, dropped the tablet's push registration")
	}
	// The entry that added it again, which the server had lost as well.
	var st *memberlog.State
	e.st.View(func(tx store.Tx) error { c, err := tx.Circle(cid); st = c.State; return err })
	add := signedEntry(phone, memberlog.AddDevice, cid, uint64(st.Seq+1), st.Head, e.clk.Now(), st.Epoch, wire.Concat(tablet.cert, tablet.bundle))
	expect(t, e.octets("POST", repair, add, e.login(maya)), http.StatusCreated, "")
	expect(t, e.do(call{method: "GET", path: "/v1/devices", token: e.login(tablet)}), http.StatusOK, "")
	if !registered() {
		t.Error("the tablet is back without its push registration")
	}
}

// twoFamilies gives Jordan a second family, founded by Jordan's phone, and a tablet that is
// a device of both. It answers the tablet, the second family's ID, and a function that
// appends an entry by Jordan's phone to either family: on the normal path, or on the
// repair path, where Maya's phone posts it to the first family.
func twoFamilies(t *testing.T, l *live) (tablet *device, second []byte, appendTo func(circle []byte, typ uint8, body func(*memberlog.State) []byte, repair bool)) {
	phone, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	now := l.clk.Now()
	appendTo = func(circle []byte, typ uint8, body func(*memberlog.State) []byte, repair bool) {
		t.Helper()
		st := l.stateOf(circle)
		raw := signedEntry(phone, typ, circle, uint64(st.Seq+1), st.Head, now, st.Epoch, body(st))
		path, by := "/v1/circles/"+b64(circle)+"/log", phone
		if repair {
			path += "/repair"
			if bytes.Equal(circle, l.cid) {
				by = maya
			}
		}
		expect(t, l.octets("POST", path, raw, l.login(by)), http.StatusCreated, "")
	}
	tablet = newDeviceOf(t, phone, identity.Tablet, "jordan/both", now)
	genesis := founding(phone, now)
	expect(t, l.octets("POST", "/v1/circles", genesis, l.login(phone)), http.StatusCreated, "")
	second = kcrypto.H("circle-id", genesis)[:16]
	expect(t, l.octets("POST", "/v1/devices", frames(tablet.cert, tablet.bundle), l.login(phone)), http.StatusCreated, "")
	add := func(*memberlog.State) []byte { return wire.Concat(tablet.cert, tablet.bundle) }
	appendTo(l.cid, memberlog.AddDevice, add, false)
	appendTo(second, memberlog.AddDevice, add, false)
	return tablet, second, appendTo
}

// A removed device comes back through the family its account removed it from, and through
// no other. Removed from two, it is back when it is in both again.
func TestARemovedDeviceComesBackWhereItWasRemoved(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	tablet, second, appendTo := twoFamilies(t, l)
	add := func(*memberlog.State) []byte { return wire.Concat(tablet.cert, tablet.bundle) }
	remove := func(st *memberlog.State) []byte { return freshRemoval(st, tablet) }
	devices := func(status int, code string) {
		t.Helper()
		expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), status, code)
	}
	appendTo(l.cid, memberlog.RemoveDevice, remove, false)
	devices(http.StatusForbidden, "forbidden")
	appendTo(second, memberlog.RemoveDevice, remove, false)
	appendTo(second, memberlog.AddDevice, add, false) // back in the second family: the first still has it removed
	devices(http.StatusForbidden, "forbidden")
	appendTo(l.cid, memberlog.AddDevice, add, false)
	devices(http.StatusOK, "")
}

// A restored server takes back what each family's log lost in whatever order the phones
// post it, which need not be the order it was written in. Here the tablet was removed from
// the first family and added again, and later removed from the second as lost. The second
// family's entry comes back first: the tablet still ends up removed.
func TestRepairedFamiliesInAnyOrderLeaveTheSameDevicesRemoved(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	tablet, second, appendTo := twoFamilies(t, l)
	add := func(*memberlog.State) []byte { return wire.Concat(tablet.cert, tablet.bundle) }
	remove := func(st *memberlog.State) []byte { return freshRemoval(st, tablet) }
	l.admin("POST", "/repair", `{"hours": 1}`)
	appendTo(second, memberlog.RemoveDevice, remove, true)
	appendTo(l.cid, memberlog.RemoveDevice, remove, true)
	appendTo(l.cid, memberlog.AddDevice, add, true)
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), http.StatusForbidden, "forbidden")
	appendTo(second, memberlog.AddDevice, add, true)
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), http.StatusOK, "")
}

// Whoever adds a removed device again speaks for its account only as a device the server
// holds for it. In repair mode anyone in the family posts an entry, whoever wrote it, and the
// log may still name a phone that was taken off the server because it was lost: what that one
// writes brings nothing back. A phone the server holds then does, by removing the device and
// adding it once more.
func TestOnlyADeviceTheServerHoldsBringsARemovedOneBack(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	phone, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	now := l.clk.Now()
	tok := l.login(phone)
	tablet, gone := newDeviceOf(t, phone, identity.Tablet, "jordan/tablet-2", now), newDeviceOf(t, phone, identity.Phone, "jordan/gone", now)
	for _, d := range []*device{tablet, gone} {
		expect(t, l.octets("POST", "/v1/devices", frames(d.cert, d.bundle), tok), http.StatusCreated, "")
		if code := l.appendAs(phone, memberlog.AddDevice, wire.Concat(d.cert, d.bundle)); code != http.StatusCreated {
			t.Fatalf("adding %s to the family: %d", d.label, code)
		}
	}
	if code := l.appendAs(phone, memberlog.RemoveDevice, freshRemoval(l.state(), tablet)); code != http.StatusCreated {
		t.Fatalf("removing the tablet: %d", code)
	}
	// The other phone is in the log, and not on the server.
	expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(gone.id), token: tok}), http.StatusNoContent, "")
	l.admin("POST", "/repair", `{"hours": 1}`)
	st := l.state()
	add := signedEntry(gone, memberlog.AddDevice, l.cid, uint64(st.Seq+1), st.Head, now, st.Epoch, wire.Concat(tablet.cert, tablet.bundle))
	expect(t, l.octets("POST", "/v1/circles/"+b64(l.cid)+"/log/repair", add, l.login(maya)), http.StatusCreated, "")
	if l.state().Device(tablet.id) == nil {
		t.Fatal("the entry didn't add the tablet")
	}
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), http.StatusForbidden, "forbidden")
	l.admin("DELETE", "/repair", ``)
	if code := l.appendAs(phone, memberlog.RemoveDevice, freshRemoval(l.state(), tablet)); code != http.StatusCreated {
		t.Fatalf("removing the tablet once more: %d", code)
	}
	if code := l.appendAs(phone, memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the tablet once more: %d", code)
	}
	expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), http.StatusOK, "")
}

// An account that has left the family it removed a device from can't add it there again. Its
// adding the device to another family then brings it back: nothing else could, short of
// registering it again.
func TestARemovedDeviceComesBackElsewhereOnceItsAccountHasLeft(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	alex, tablet := byLabel(l.devs, "alex/phone"), byLabel(l.devs, "alex/tablet")
	now := l.clk.Now()
	tok := l.login(alex)
	// A family of Alex's own, with the tablet in it too.
	genesis := founding(alex, now)
	expect(t, l.octets("POST", "/v1/circles", genesis, tok), http.StatusCreated, "")
	own := kcrypto.H("circle-id", genesis)[:16]
	inOwn := func(typ uint8, body []byte) {
		t.Helper()
		st := l.stateOf(own)
		raw := signedEntry(alex, typ, own, uint64(st.Seq+1), st.Head, now, st.Epoch, body)
		expect(t, l.octets("POST", "/v1/circles/"+b64(own)+"/log", raw, l.login(alex)), http.StatusCreated, "")
	}
	inOwn(memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle))
	devices := func(status int, code string) {
		t.Helper()
		expect(t, l.do(call{method: "GET", path: "/v1/devices", token: l.login(tablet)}), status, code)
	}
	// Alex takes the tablet out of Jordan's family, and out of Alex's own.
	if code := l.appendAs(alex, memberlog.RemoveDevice, removal(tablet)); code != http.StatusCreated {
		t.Fatalf("removing the tablet: %d", code)
	}
	inOwn(memberlog.RemoveDevice, freshRemoval(l.stateOf(own), tablet))
	// Back in Alex's family while Alex is still in Jordan's: not back.
	inOwn(memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle))
	devices(http.StatusForbidden, "forbidden")
	// Alex leaves Jordan's family, and adds the tablet to Alex's own once more.
	if code := l.appendAs(alex, memberlog.RemoveMember, wire.Concat(alex.account, make([]byte, 32), wire.Vec32(nil))); code != http.StatusCreated {
		t.Fatalf("leaving: %d", code)
	}
	devices(http.StatusForbidden, "forbidden")
	inOwn(memberlog.RemoveDevice, freshRemoval(l.stateOf(own), tablet))
	inOwn(memberlog.AddDevice, wire.Concat(tablet.cert, tablet.bundle))
	devices(http.StatusOK, "")
}

// A removal that reaches the server on the repair path doesn't end the device's stream on the
// spot. The stream's own check does, within the minute: the device is out from that entry on.
func TestAStreamEndsOnceItsDeviceIsRemoved(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{Check: 20 * time.Millisecond})
	tablet, alex := byLabel(l.devs, "alex/tablet"), byLabel(l.devs, "alex/phone")
	l.admin("POST", "/repair", `{"hours": 1}`)
	conn, _, _ := l.open(tablet, "")
	st := l.state()
	remove := signedEntry(alex, memberlog.RemoveDevice, l.cid, uint64(st.Seq+1), st.Head, l.clk.Now(), st.Epoch, removal(tablet))
	expect(t, l.octets("POST", "/v1/circles/"+b64(l.cid)+"/log/repair", remove, l.login(alex)), http.StatusCreated, "")
	closedWith(t, conn, api.CloseSessionEnded)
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
