// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/store"
)

// countingStore counts the write transactions a store is asked for.
type countingStore struct {
	store.Store
	updates atomic.Int32
}

func (c *countingStore) Update(fn func(store.Tx) error) error {
	c.updates.Add(1)
	return c.Store.Update(fn)
}

// Calls anyone can make with made-up values don't take the write lock: a login with a
// challenge the server never gave, and a load of a viewer page for a link that isn't live.
func TestMadeUpValuesTakeNoWriteLock(t *testing.T) {
	var counted *countingStore
	e := newEnv(t, generous, func(c *api.Config) {
		counted = &countingStore{Store: c.Store}
		c.Store = counted
	})
	before := counted.updates.Load()
	body, _ := json.Marshal(map[string]string{"device_id": b64(bytes.Repeat([]byte{1}, 16)),
		"challenge": b64(bytes.Repeat([]byte{2}, 32)), "device_sig": b64(bytes.Repeat([]byte{3}, 64))})
	expect(t, e.do(call{method: "POST", path: "/v1/auth/session", body: body, ctype: "application/json"}), http.StatusUnauthorized, "")
	e.do(call{method: "GET", path: "/s/" + b64(bytes.Repeat([]byte{4}, 16))})
	if n := counted.updates.Load() - before; n != 0 {
		t.Errorf("%d write transactions for made-up values", n)
	}
}

// The address's limit on challenges is checked before the device's, so calls the address
// isn't allowed don't spend the budget of a device ID the caller names.
func TestChallengesCountTheAddressFirst(t *testing.T) {
	e := newEnv(t, api.Limits{ChallengesPerDevice: 3, ChallengesPerAddress: 2})
	body, _ := json.Marshal(map[string]string{"device_id": b64(bytes.Repeat([]byte{9}, 16))})
	challenge := func(remote string) int {
		return e.do(call{method: "POST", path: "/v1/auth/challenge", body: body, ctype: "application/json", remote: remote}).Code
	}
	for i, want := range []int{200, 200, 429, 429, 429} {
		if got := challenge("198.51.100.1:1000"); got != want {
			t.Fatalf("call %d from the first address: %d, want %d", i+1, got, want)
		}
	}
	if got := challenge("203.0.113.1:1000"); got != http.StatusOK {
		t.Errorf("the device's own address: %d, want 200", got)
	}
}

// A device registers at most push_per_hour Web Push addresses an hour: each one is looked
// up, for up to ten seconds, before it is taken.
func TestWebPushRegistrationsPerHour(t *testing.T) {
	limits := generous
	limits.PushPerHour = 2
	vapid, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	l := newLive(t, limits, api.StreamTimes{}, func(c *api.Config) {
		c.Push.VAPID = vapid
		c.Push.Resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	})
	jordan := byLabel(l.devs, "jordan/phone")
	tok := l.login(jordan)
	sub := newSubscription()
	reg := map[string]any{"kind": "webpush", "endpoint": "https://push.example/x", "p256dh": b64(sub.key.PublicKey().Bytes()), "auth": b64(sub.auth)}
	for i, want := range []int{400, 400, 429} {
		if got := l.json("PUT", "/v1/push", reg, tok).Code; got != want {
			t.Fatalf("registration %d: %d, want %d", i+1, got, want)
		}
	}
}

// A made-up session is refused in a read on every route that writes with one, before its
// body is read, and so is a registration with a made-up token: neither waits for, or holds,
// the one writer that every upload, append and login needs.
func TestAMadeUpSessionTakesNoWriteLock(t *testing.T) {
	var counted *countingStore
	e := newEnv(t, generous, func(c *api.Config) {
		counted = &countingStore{Store: c.Store}
		c.Store = counted
	})
	id := b64(bytes.Repeat([]byte{1}, 16))
	circle := "/v1/circles/" + id
	binary := func(method, path string) call {
		return call{method: method, path: path, ctype: octets, body: []byte{0}}
	}
	text := func(method, path, body string) call {
		return call{method: method, path: path, ctype: "application/json", body: []byte(body)}
	}
	before := counted.updates.Load()
	for _, c := range []call{
		{method: "DELETE", path: "/v1/accounts/me"},
		binary("POST", "/v1/accounts/me/identity"),
		binary("POST", "/v1/devices"),
		{method: "DELETE", path: "/v1/devices/" + id},
		{method: "DELETE", path: "/v1/auth/session"},
		binary("POST", "/v1/circles"),
		binary("POST", circle+"/log"),
		binary("PUT", circle+"/objects/"+id),
		binary("POST", circle+"/envelopes"),
		binary("PUT", circle+"/watches/"+id),
		{method: "DELETE", path: circle + "/watches/" + id},
		text("PUT", "/v1/push", `{"kind":"relay","notify":"AAAA"}`),
		{method: "DELETE", path: "/v1/push"},
		text("POST", "/v1/invites", `{}`),
		binary("POST", "/v1/invites/"+id+"/requests"),
		binary("PUT", "/v1/invites/"+id+"/result"),
		{method: "DELETE", path: "/v1/invites/" + id},
		text("POST", "/v1/shares", `{}`),
		binary("POST", "/v1/shares/"+id+"/updates"),
		{method: "DELETE", path: "/v1/shares/" + id},
	} {
		c.token = bytes.Repeat([]byte{9}, 32)
		if rec := e.do(c); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s with a made-up session: %d, want 401", c.method, c.path, rec.Code)
		}
	}
	jordan := byLabel(devices(t), "jordan/phone")
	registration := frames(jordan.cert, jordan.chain, jordan.bundle, bytes.Repeat([]byte{5}, 32))
	expect(t, e.octets("POST", "/v1/accounts", registration, nil), http.StatusForbidden, "bad_token")
	if n := counted.updates.Load() - before; n != 0 {
		t.Errorf("%d write transactions for made-up sessions and a made-up token", n)
	}
}

// Registrations count against the address they come from, refused ones too, and an IPv6
// address counts by its /48: each costs signature checks, and nothing else bounds a caller
// who makes up tokens.
func TestRegistrationsCountTheAddress(t *testing.T) {
	e := newEnv(t, api.Limits{AccountsPerAddress: 2})
	jordan := byLabel(devices(t), "jordan/phone")
	body := frames(jordan.cert, jordan.chain, jordan.bundle, bytes.Repeat([]byte{5}, 32))
	register := func(remote string) int {
		return e.do(call{method: "POST", path: "/v1/accounts", body: body, ctype: octets, remote: remote}).Code
	}
	for _, from := range [][]string{
		{"198.51.100.1:1000", "198.51.100.1:1001", "198.51.100.1:1002"},
		{"[2001:db8::1]:1000", "[2001:db8:0:1::1]:1000", "[2001:db8:0:2::1]:1000"}, // three /64s of one /48
	} {
		for i, want := range []int{http.StatusForbidden, http.StatusForbidden, http.StatusTooManyRequests} {
			if got := register(from[i]); got != want {
				t.Fatalf("registration %d from %s: %d, want %d", i+1, from[i], got, want)
			}
		}
	}
	for _, other := range []string{"203.0.113.1:1000", "[2001:db8:1::1]:1000"} {
		if got := register(other); got != http.StatusForbidden {
			t.Errorf("from %s, another address: %d, want 403", other, got)
		}
	}
}
