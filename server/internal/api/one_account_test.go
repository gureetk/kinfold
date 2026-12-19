// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"net/http"
	"sort"
	"testing"

	"github.com/coder/websocket"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
	"github.com/gureetk/kinfold/server/internal/watch"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// A device ID belongs to one account (API.md §5): tests of a device's key under an account
// other than the one a circle's log gives it.

// underAccount is x's signing key certified as a device of the person who owns like, by that
// person's identity key from the vectors, with a bundle x's key signed for that account: what
// someone who holds x's key and has an account of their own can make.
func underAccount(t *testing.T, x, like *device, kind uint8, now uint64) *device {
	p := tv.Obj(tv.Obj(tv.Load(t)["identities"])[like.person])
	ik := ed25519.NewKeyFromSeed(tv.Hex(p["ik_seed"]))
	pub := []byte(x.dsk.Public().(ed25519.PublicKey))
	tbs := wire.Concat([]byte{0}, wire.U16(1), like.account, pub, []byte{kind}, wire.U64(now), []byte(ik.Public().(ed25519.PublicKey)))
	d := &device{label: x.label + " under " + like.person, id: x.id, kind: kind, dsk: x.dsk,
		cert: append(tbs, kcrypto.Sign(ik, "device-cert", tbs[:60])...), person: like.person, chain: like.chain, account: like.account}
	if kind != identity.Recovery {
		dek := tv.Hex(tv.Arr(tv.Obj(tv.Obj(p["devices"])["phone"])["bundles"])[0])[35:67] // a valid X25519 key
		btbs := wire.Concat([]byte{0}, wire.U16(1), like.account, x.id, dek, wire.U64(now-1000), wire.U64(now+30*86_400_000),
			[]byte{0}, wire.U32(0), wire.Vec16(nil)) // no X-Wing key
		d.bundle = append(btbs, kcrypto.Sign(x.dsk, "key-bundle", btbs)...)
	}
	return d
}

// newAccount is a person the vectors don't hold, with a phone: an account nobody has seen.
func newAccount(t *testing.T, name string, x *device, now uint64) *device {
	seed := sha256.Sum256([]byte("test identity " + name))
	ik := ed25519.NewKeyFromSeed(seed[:])
	ikPub := []byte(ik.Public().(ed25519.PublicKey))
	account := identity.AccountID(ikPub)
	pub := []byte(x.dsk.Public().(ed25519.PublicKey))
	tbs := wire.Concat([]byte{0}, wire.U16(1), account, pub, []byte{identity.Phone}, wire.U64(now), ikPub)
	dek := x.bundle[35:67]
	btbs := wire.Concat([]byte{0}, wire.U16(1), account, x.id, dek, wire.U64(now-1000), wire.U64(now+30*86_400_000),
		[]byte{0}, wire.U32(0), wire.Vec16(nil))
	return &device{label: name + "/phone", id: x.id, kind: identity.Phone, dsk: x.dsk, cert: append(tbs, kcrypto.Sign(ik, "device-cert", tbs[:60])...),
		bundle: append(btbs, kcrypto.Sign(x.dsk, "key-bundle", btbs)...), person: name, account: account}
}

// loginCode asks for a challenge and logs in, and answers the status and the token.
func (e *env) loginCode(d *device) (int, []byte) {
	e.t.Helper()
	ch := decode(e.t, e.json("POST", "/v1/auth/challenge", map[string]string{"device_id": b64(d.id)}, nil))
	challenge, _ := wire.DecodeB64u(ch["challenge"].(string))
	sig := kcrypto.Sign(d.dsk, "auth", e.srv.ServerKey(), challenge, d.id)
	rec := e.json("POST", "/v1/auth/session", map[string]string{"device_id": b64(d.id), "challenge": b64(challenge), "device_sig": b64(sig)}, nil)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	tok, _ := wire.DecodeB64u(decode(e.t, rec)["token"].(string))
	return rec.Code, tok
}

// appendAs posts the next entry of the family's log, written by d, and answers the status.
func (l *live) appendAs(d *device, typ uint8, body []byte) int {
	l.t.Helper()
	st := l.state()
	raw := signedEntry(d, typ, l.cid, uint64(st.Seq+1), st.Head, l.clk.Now(), st.Epoch, body)
	return l.octets("POST", "/v1/circles/"+b64(l.cid)+"/log", raw, l.login(d)).Code
}

// removal is the body of a REMOVE_DEVICE for the device, as its own account writes it when it
// isn't an admin: no new epoch.
func removal(d *device) []byte { return wire.Concat(d.id, make([]byte, 32), wire.Vec32(nil)) }

// freshRemoval is the body of a REMOVE_DEVICE by an admin, on st: a new epoch, wrapped to the
// receiving devices that stay.
func freshRemoval(st *memberlog.State, d *device) []byte {
	stay := st.ReceivingDevices(func(x *memberlog.Device) bool { return bytes.Equal(x.ID, d.id) })
	sort.Slice(stay, func(i, j int) bool { return bytes.Compare(stay[i].ID, stay[j].ID) < 0 })
	var wraps []byte
	for _, x := range stay {
		wraps = append(wraps, memberlog.Wrap{DeviceID: x.ID, KeyID: x.Bundle.KeyID(), Suite: identity.Suite, Body: make([]byte, 80)}.Bytes()...)
	}
	return wire.Concat(d.id, bytes.Repeat([]byte{7}, 32), wire.Vec32(wraps))
}

func (l *live) state() *memberlog.State { return l.stateOf(l.cid) }

func (l *live) stateOf(circle []byte) *memberlog.State {
	l.t.Helper()
	var st *memberlog.State
	if err := l.st.View(func(tx store.Tx) error { c, err := tx.Circle(circle); st = c.State; return err }); err != nil {
		l.t.Fatal(err)
	}
	return st
}

// A device the server has cut off can't come back under another account. Alex's tablet is in
// the family's log; once it is deregistered, whoever holds its key and has any account on the
// server registers the key as a device of that account, logs in as the tablet, and is let into
// the family as the log names it. The server refuses the registration: while a circle's log
// names a device, its ID is its account's.
func TestACutOffDeviceCantComeBackUnderAnotherAccount(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	tablet, alex, sam := byLabel(l.devs, "alex/tablet"), byLabel(l.devs, "alex/phone"), byLabel(l.devs, "sam/phone")
	now := l.clk.Now()
	circle := "/v1/circles/" + b64(l.cid)

	// The tablet is an active device of the family, and is then deregistered.
	expect(t, l.do(call{method: "GET", path: circle + "/head", token: l.login(tablet)}), http.StatusOK, "")
	expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(tablet.id), token: l.login(tablet)}), http.StatusNoContent, "")
	if code, _ := l.loginCode(tablet); code != http.StatusUnauthorized {
		t.Fatalf("a deregistered device logged in: %d", code)
	}

	// Sam's account, which is in no circle, registers the tablet's key as its own: as a phone,
	// with a bundle the tablet's key signed for Sam's account, and as a recovery device, which
	// takes no more than the public key the log shows every member.
	samTok := l.login(sam)
	asPhone, asKit := underAccount(t, tablet, sam, identity.Phone, now), underAccount(t, tablet, sam, identity.Recovery, now)
	expect(t, l.octets("POST", "/v1/devices", frames(asPhone.cert, asPhone.bundle), samTok), http.StatusConflict, "already_registered")
	expect(t, l.octets("POST", "/v1/devices", frames(asKit.cert), samTok), http.StatusConflict, "already_registered")
	// So does an account the server has never seen, with a registration token.
	stranger := newAccount(t, "stranger", tablet, now)
	tok, _ := wire.DecodeB64u(l.admin("POST", "/tokens", `{}`)["token"].(string))
	expect(t, l.octets("POST", "/v1/accounts", frames(stranger.cert, nil, stranger.bundle, tok), nil), http.StatusConflict, "already_registered")
	if code, _ := l.loginCode(tablet); code != http.StatusUnauthorized {
		t.Fatalf("the tablet's key logged in after another account tried to register it: %d", code)
	}

	// Its own account can put it back.
	expect(t, l.octets("POST", "/v1/devices", frames(tablet.cert, tablet.bundle), l.login(alex)), http.StatusCreated, "")
	expect(t, l.do(call{method: "GET", path: circle + "/head", token: l.login(tablet)}), http.StatusOK, "")

	// Once the log no longer names it and it is deregistered, the ID is anyone's: the family has
	// nothing left that its key opens here.
	if code := l.appendAs(alex, memberlog.RemoveDevice, removal(tablet)); code != http.StatusCreated {
		t.Fatalf("removing the tablet: %d", code)
	}
	expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(tablet.id), token: l.login(alex)}), http.StatusNoContent, "")
	expect(t, l.octets("POST", "/v1/devices", frames(asPhone.cert, asPhone.bundle), samTok), http.StatusCreated, "")
	other := l.login(asPhone)
	expect(t, l.do(call{method: "GET", path: circle + "/head", token: other}), http.StatusNotFound, "not_found")
	// Not even the removal: that is for the account the tablet was removed from.
	expect(t, l.do(call{method: "GET", path: circle + "/log", token: other}), http.StatusNotFound, "not_found")
}

// misregister puts x in the server's registry under the account of like, behind the API's back:
// what a server that took such a registration before it refused them still holds.
func (l *live) misregister(x, like *device, kind uint8) *device {
	l.t.Helper()
	d := underAccount(l.t, x, like, kind, l.clk.Now())
	err := l.st.Update(func(tx store.Tx) error {
		if err := tx.DeleteSessionsOf(x.id); err != nil {
			return err
		}
		return tx.PutDevice(store.Device{ID: d.id, Account: d.account, Kind: kind, DSK: []byte(d.dsk.Public().(ed25519.PublicKey)),
			Cert: d.cert, Bundle: d.bundle, CreatedAt: l.clk.Now()})
	})
	if err != nil {
		l.t.Fatal(err)
	}
	return d
}

// A circle's endpoints want the log and the registration to agree on a device's account. A
// device that the log names under one account and the server holds under another is in no
// circle: it reads no head and no log, appends nothing, uploads and reads nothing, and gets
// nothing on its inbox, its stream or by push.
func TestCircleEndpointsWantTheLogsAccount(t *testing.T) {
	relay := newFakeRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, func(c *api.Config) { c.Push.Relay = relay.URL })
	tablet, alex, maya, sam := byLabel(l.devs, "alex/tablet"), byLabel(l.devs, "alex/phone"), byLabel(l.devs, "maya/phone"), byLabel(l.devs, "sam/phone")
	now := l.clk.Now()
	circle := "/v1/circles/" + b64(l.cid)
	st := l.state()
	others := func(sender *device) [][]byte {
		var ids [][]byte
		for _, d := range st.ReceivingDevices(func(d *memberlog.Device) bool { return bytes.Equal(d.ID, sender.id) }) {
			ids = append(ids, d.ID)
		}
		return ids
	}
	// The family's phones keep sealing to the tablet, which the log still names.
	circleEnvelope := func(seq uint64) []byte {
		return signedEnvelope(maya, 1, l.cid, seq, now, 3600, st.Head, others(maya), 200)
	}
	expect(t, l.octets("POST", circle+"/envelopes", circleEnvelope(9000), l.login(maya)), http.StatusCreated, "")

	// The tablet's key, registered as a phone of Sam's account.
	other := l.misregister(tablet, sam, identity.Phone)
	tok := l.login(other)
	l.registerRelay(other, "tablet-notify", "tablet-locate")

	for _, c := range []call{
		{method: "GET", path: circle + "/head"},
		{method: "GET", path: circle + "/log"},
		{method: "GET", path: circle + "/objects"},
		{method: "GET", path: circle + "/objects/" + b64(bytes.Repeat([]byte{1}, 16))},
		{method: "GET", path: circle + "/watches"},
		{method: "POST", path: circle + "/envelopes", ctype: "application/octet-stream",
			body: signedEnvelope(other, 1, l.cid, 1, now, 3600, st.Head, others(other), 200)},
		{method: "POST", path: circle + "/log", ctype: "application/octet-stream",
			body: signedEntry(other, memberlog.RemoveDevice, l.cid, uint64(st.Seq+1), st.Head, now, st.Epoch,
				wire.Concat(alex.id, make([]byte, 32), wire.Vec32(nil)))},
		{method: "PUT", path: circle + "/watches/" + b64(maya.id), ctype: "application/octet-stream", body: make([]byte, watch.GrantLen)},
		{method: "DELETE", path: circle + "/watches/" + b64(maya.id)},
		{method: "PUT", path: circle + "/objects/" + b64(bytes.Repeat([]byte{1}, 16)), ctype: "application/octet-stream", body: []byte{0}},
	} {
		c.token = tok
		if rec := l.do(c); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s as the tablet under another account: %d, want 404", c.method, c.path, rec.Code)
		}
	}
	if got := l.state(); got.Seq != st.Seq {
		t.Fatalf("the log grew to %d", got.Seq)
	}

	// Its inbox is empty, though envelopes that name it wait on the server, and its stream
	// brings none of them.
	rec := l.do(call{method: "GET", path: "/v1/inbox", token: tok})
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("the inbox: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	conn, records, _ := l.open(other, "")
	if len(records) != 0 {
		t.Errorf("the stream delivered %d records", len(records))
	}
	// Nor does it hear that the family's stored objects changed, as Alex's phone does.
	inFamily, _, _ := l.open(alex, "")
	expect(t, l.octets("PUT", objPath(l.cid, objectID(1)), mkObject(maya, l.cid, objectID(1), 1, st, 300), l.login(maya)), http.StatusOK, "")
	if ev := awaitEvent(t, inFamily); ev["type"] != "objects" {
		t.Errorf("Alex's phone heard %v, not of the objects", ev)
	}
	inFamily.Close(websocket.StatusNormalClosure, "")
	nothingMore(t, conn)
	// With no stream, an upload that wakes its recipients would push it the record.
	wake := circleEnvelope(9001)
	expect(t, l.do(call{method: "POST", path: circle + "/envelopes", body: wake, ctype: "application/octet-stream", token: l.login(maya),
		header: map[string]string{"Kinfold-Wake": "notify"}}), http.StatusCreated, "")
	relay.none(t, "tablet-notify")
	// And nothing it stored counts to the account it sits under: it stored nothing.
	if n := len(held(t, l.st, alex.id, [][]byte{l.cid}, now)); n != 2 {
		t.Errorf("Alex's phone has %d envelopes waiting, want Maya's 2", n)
	}
}

// A member can't get budgets of their own for a device by registering it under a second
// account (API.md §3): storage and location pushes are counted per account, and the account is
// the log's. In either order, the device the log gives to one account and the server holds
// under another stores nothing, and gets nothing, so there is nothing to count under the other.
func TestADeviceUnderASecondAccountHasNoBudgetOfItsOwn(t *testing.T) {
	relay := newFakeRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, func(c *api.Config) { c.Push.Relay = relay.URL })
	alex, maya, sam := byLabel(l.devs, "alex/phone"), byLabel(l.devs, "maya/phone"), byLabel(l.devs, "sam/phone")
	now := l.clk.Now()
	circle := "/v1/circles/" + b64(l.cid)

	// Registered under Sam's account first, then added to the family as Alex's.
	extra := newDeviceOf(t, alex, identity.Phone, "alex/extra", now)
	asSams := underAccount(t, extra, sam, identity.Phone, now)
	expect(t, l.octets("POST", "/v1/devices", frames(asSams.cert, asSams.bundle), l.login(sam)), http.StatusCreated, "")
	l.registerRelay(asSams, "extra-notify", "extra-locate")
	if code := l.appendAs(alex, memberlog.AddDevice, wire.Concat(extra.cert, extra.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the device to the log: %d", code)
	}
	st := l.state()
	if st.Device(extra.id) == nil {
		t.Fatal("the log doesn't name the device")
	}
	upload := signedEnvelope(asSams, 2, l.cid, 1, now, 3600, st.Head, [][]byte{alex.id}, 600)
	expect(t, l.octets("POST", circle+"/envelopes", upload, l.login(asSams)), http.StatusNotFound, "not_found")
	if n := len(held(t, l.st, alex.id, [][]byte{l.cid}, now)); n != 0 {
		t.Errorf("%d envelopes stored for Alex's phone", n)
	}
	// A guardian's locate upload to it sends it no push, so it spends none of the device's
	// location pushes under any account.
	locate := signedEnvelope(maya, 2, l.cid, 9100, now, 3600, st.Head, [][]byte{extra.id}, 100)
	expect(t, l.do(call{method: "POST", path: circle + "/envelopes", body: locate, ctype: "application/octet-stream", token: l.login(maya),
		header: map[string]string{"Kinfold-Wake": "locate"}}), http.StatusCreated, "")
	relay.none(t, "extra-locate")
	// And its own account can't register it while another holds it.
	expect(t, l.octets("POST", "/v1/devices", frames(extra.cert, extra.bundle), l.login(alex)), http.StatusConflict, "already_registered")

	// Added to the family first: the second account's registration is refused.
	second := newDeviceOf(t, alex, identity.Phone, "alex/second", now)
	if code := l.appendAs(alex, memberlog.AddDevice, wire.Concat(second.cert, second.bundle)); code != http.StatusCreated {
		t.Fatalf("adding the second device to the log: %d", code)
	}
	secondAsSams := underAccount(t, second, sam, identity.Phone, now)
	expect(t, l.octets("POST", "/v1/devices", frames(secondAsSams.cert, secondAsSams.bundle), l.login(sam)), http.StatusConflict, "already_registered")
}
