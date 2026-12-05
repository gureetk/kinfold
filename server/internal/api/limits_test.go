// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"net/http"
	"strconv"
	"testing"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// Limits that one device, or someone without an account, could otherwise spend for everyone
// (API.md §3).

// Someone who knows a device's ID, and has no account, can't keep it from logging in: the
// challenges asked for a device ID count per address.
func TestAnOutsiderCantLockADeviceOut(t *testing.T) {
	e := newEnv(t, api.Limits{}) // the defaults
	maya := byLabel(devices(t), "maya/phone")
	tok := e.admin("POST", "/tokens", `{}`)["token"].(string)
	rawTok, _ := wire.DecodeB64u(tok)
	expect(t, e.octets("POST", "/v1/accounts", frames(maya.cert, maya.chain, maya.bundle, rawTok), nil), http.StatusCreated, "")
	ask := func(remote string) int {
		return e.do(call{method: "POST", path: "/v1/auth/challenge", ctype: "application/json",
			body: []byte(`{"device_id":"` + b64(maya.id) + `"}`), remote: remote}).Code
	}
	for m := 0; m < 3; m++ {
		e.clk.Advance(60_000)
		refused := 0
		for i := 0; i < 20; i++ {
			if ask("203.0.113.66:4000") == http.StatusTooManyRequests {
				refused++
			}
		}
		if refused == 0 {
			t.Error("the outsider's address was never refused")
		}
		if code := ask("198.51.100.7:5000"); code != http.StatusOK {
			t.Fatalf("minute %d: Maya's phone, from home, was refused a challenge: %d", m+1, code)
		}
	}
	e.login(maya)
}

// A device's refused log entries count against its own budget, not the circle's: a web
// device posting junk can't use up the day's appends for the phones.
func TestRefusedEntriesDontSpendTheCircle(t *testing.T) {
	l := generous
	l.AppendsPerDevice, l.AppendsPerCircle = 30, 25 // room for the log so far and one more
	e := newEnv(t, l)
	devs := devices(t)
	e.register(devs)
	cid := e.replayMainLog(devs, 19)
	path := "/v1/circles/" + b64(cid) + "/log"
	raw := tv.Hex(tv.Obj(tv.Arr(tv.Obj(tv.Load(t)["log"])["entries"])[20])["raw"])
	at := createdAt(raw)
	if at%86_400_000 < 60_000 {
		t.Fatal("entry 20 is dated in the first minute of a day; the junk must fall in the same day")
	}
	e.clk.Set(at - 60_000)
	tok := e.login(byLabel(devs, "jordan/web"))
	junk := 0
	for ; junk < 40; junk++ { // until the device's own budget runs out
		rec := e.octets("POST", path, bytes.Repeat([]byte{0xff}, 100), tok)
		if rec.Code == http.StatusTooManyRequests {
			break
		}
		expect(t, rec, http.StatusUnprocessableEntity, "malformed")
	}
	if junk < l.AppendsPerCircle {
		t.Fatalf("only %d junk entries were checked", junk)
	}
	e.clk.Set(at)
	expect(t, e.octets("POST", path, raw, e.login(byLabel(devs, "alex/phone"))), http.StatusCreated, "")
}

// An account can found a circle only while it is in fewer than eight: each circle may hold
// its own share of envelopes, and the disk is not the account's to fill.
func TestAnAccountFoundsAtMostEightCircles(t *testing.T) {
	genesis := tv.Hex(tv.Obj(tv.Arr(tv.Obj(tv.Load(t)["log"])["entries"])[0])["raw"])
	for _, c := range []struct {
		others int
		code   int
		reason string
	}{{api.MaxCirclesPerAccount - 1, http.StatusCreated, ""}, {api.MaxCirclesPerAccount, http.StatusForbidden, "forbidden"}} {
		e := newEnv(t, generous)
		devs := devices(t)
		e.register(devs)
		e.clk.Set(createdAt(genesis))
		ns, _, err := memberlog.Append(memberlog.New(), genesis, e.clk.Now(), false)
		if err != nil {
			t.Fatal(err)
		}
		// Circles the founder is already in, stored as a server would hold them.
		err = e.st.Update(func(tx store.Tx) error {
			for i := 0; i < c.others; i++ {
				id := bytes.Repeat([]byte{byte(i + 1)}, 16)
				if err := tx.CreateCircle(store.Circle{ID: id, State: ns, CreatedAt: e.clk.Now()}, genesis); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		expect(t, e.octets("POST", "/v1/circles", genesis, e.login(byLabel(devs, "jordan/phone"))), c.code, c.reason)
	}
}

// The server holds links_per_server direction-2 mailboxes open at once. When it is full, a
// new one takes the place of the oldest that no phone has written an offer to, so addresses
// that only make mailboxes can't keep a family out; with every one claimed, the next waits.
func TestLinkMailboxesOpenAtOnce(t *testing.T) {
	l := generous
	l.LinksPerServer = 2
	e := newEnv(t, l)
	devs := devices(t)
	e.register(devs)
	phone := e.login(byLabel(devs, "jordan/phone"))
	link := func(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }
	create := func(n byte, remote string) int {
		return e.do(call{method: "POST", path: "/v1/links", ctype: "application/json", remote: remote,
			body: []byte(`{"link_id":"` + b64(link(n)) + `","direction":2,"expires_at":` +
				strconv.FormatUint(e.clk.Now()+api.LinkLife2, 10) + `}`)}).Code
	}
	offer := func(n byte) int {
		msg := wire.Concat([]byte{0}, link(n), []byte{1}, make([]byte, 12), wire.Vec32([]byte("sealed offer")))
		return e.octets("PUT", "/v1/links/"+b64(link(n))+"/offer", msg, phone).Code
	}
	if create(1, "203.0.113.1:1") != http.StatusCreated {
		t.Fatal("the first mailbox")
	}
	e.clk.Advance(1000)
	if create(2, "203.0.113.2:1") != http.StatusCreated {
		t.Fatal("the second mailbox")
	}
	e.clk.Advance(1000)
	// Full, and neither is claimed: the third replaces the first.
	if code := create(3, "203.0.113.3:1"); code != http.StatusCreated {
		t.Fatalf("a third with none claimed: %d", code)
	}
	if code := offer(1); code != http.StatusNotFound {
		t.Fatalf("an offer to the mailbox it replaced: %d", code)
	}
	if offer(2) != http.StatusNoContent || offer(3) != http.StatusNoContent {
		t.Fatal("the offers")
	}
	// Every one claimed: the next waits for one to end.
	if code := create(4, "203.0.113.4:1"); code != http.StatusTooManyRequests {
		t.Fatalf("a third with both claimed: %d", code)
	}
	e.clk.Advance(api.LinkLife2)
	if code := create(4, "203.0.113.4:1"); code != http.StatusCreated {
		t.Fatalf("once the two have ended: %d", code)
	}
	// Each address still has its own budget of attempts an hour, refused ones included.
	for i := 0; i < 4; i++ { // the third to sixth
		if code := create(byte(10+i), "203.0.113.4:1"); code != http.StatusCreated {
			t.Fatalf("attempt %d from one address: %d", i+3, code)
		}
	}
	if code := create(20, "203.0.113.4:1"); code != http.StatusTooManyRequests {
		t.Fatalf("a seventh attempt from one address in the hour: %d", code)
	}
}

// The recipient's own account may spend at most half of a device's location-push budget, so
// that a guardian's request still gets through (TestPushLocateBudget has the rest).
func TestOwnAccountSpendsHalfTheLocateBudget(t *testing.T) {
	for _, c := range []struct {
		budget int
		code   int
		reason string
	}{{1, http.StatusTooManyRequests, "rate_limited"}, {2, http.StatusCreated, ""}} {
		relay := newFakeRelay(t)
		limits := generous
		limits.WakeLocateDevice = c.budget
		l := newLive(t, limits, api.StreamTimes{}, func(c *api.Config) { c.Push.Relay = relay.URL })
		l.registerRelay(byLabel(l.devs, "alex/tablet"), "tablet-notify", "tablet-locate")
		// From Alex's phone to his tablet: his own account.
		expect(t, l.postWake(envelopeNamed(t, "f5"), "locate"), c.code, c.reason)
		if c.code == http.StatusCreated {
			relay.next(t, "tablet-locate")
		} else {
			relay.none(t, "tablet-locate")
		}
	}
}

// Each account mints only so many registration tokens a day with its invites, retries
// included; past that an invite is made without one.
func TestTokensPerAccount(t *testing.T) {
	l := generous
	l.TokensPerAccount = 2
	e := newEnv(t, l)
	devs := devices(t)
	e.register(devs)
	cid := e.replayMainLog(devs, 13)
	jordan := e.login(byLabel(devs, "jordan/phone"))
	invite := func(n byte, token bool) map[string]any {
		rec := e.json("POST", "/v1/invites", map[string]any{"circle_id": b64(cid), "invite_id": b64(bytes.Repeat([]byte{n}, 16)),
			"expires_at": e.clk.Now() + 3_600_000, "reg_token": token}, jordan)
		if rec.Code != http.StatusCreated {
			return map[string]any{"code": float64(rec.Code)}
		}
		return decode(t, rec)
	}
	for i := 0; i < 2; i++ { // the same invite twice: a retry mints a new token, and counts
		if invite(1, true)["reg_token"] == nil {
			t.Fatalf("token %d", i+1)
		}
	}
	// Past the cap the invite is made, without a token, and a retry leaves the last token
	// working.
	if out := invite(2, true); out["code"] != nil || out["reg_token"] != nil {
		t.Fatalf("a third token in the day: %v", out)
	}
	if out := invite(1, true); out["code"] != nil || out["reg_token"] != nil {
		t.Fatalf("a retry past the cap: %v", out)
	}
	var tokens []store.Token
	e.st.View(func(tx store.Tx) (err error) { tokens, err = tx.Tokens(); return })
	held := 0
	for _, tk := range tokens {
		if bytes.Equal(tk.Invite, bytes.Repeat([]byte{1}, 16)) {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("the first invite has %d tokens, want the second", held)
	}
	if out := invite(4, false); out["code"] != nil || out["reg_token"] != nil {
		t.Fatalf("an invite without a token: %v", out)
	}
	e.clk.Advance(86_400_000)
	jordan = e.login(byLabel(devs, "jordan/phone"))
	if invite(3, true)["reg_token"] == nil {
		t.Fatal("a token the next day")
	}
}
