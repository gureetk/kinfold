// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/store/storetest"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// A call that waits for a link, a share or an invite's result leaves nothing behind, even for
// an ID that never existed and without a session.
func TestWaitingLeavesNothingBehind(t *testing.T) {
	seed := sha256.Sum256([]byte("hub"))
	s := New(Config{URL: "https://kinfold.example.org", Key: ed25519.NewKeyFromSeed(seed[:]),
		Clock: clock.NewFake(1_793_635_200_000), Store: storetest.New(t)})
	for i := range 300 {
		id := wire.EncodeB64u(sha256.New().Sum([]byte(fmt.Sprint(i)))[:16])
		for _, path := range []string{"/v1/links/" + id + "/offer", "/v1/shares/" + id + "/latest", "/v1/invites/" + id + "/result"} {
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("Kinfold-Api", "1")
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound && rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s: %d", path, rec.Code)
			}
		}
	}
	if n := len(s.waits.ch); n != 0 {
		t.Errorf("the hub holds %d entries", n)
	}
	// Two waiters on one key: the entry stays until the second leaves, and a wake reaches both.
	a, releaseA := s.waits.wait("k")
	b, releaseB := s.waits.wait("k")
	releaseA()
	if len(s.waits.ch) != 1 {
		t.Fatal("the entry went with the first waiter")
	}
	s.waits.wake("k")
	<-a
	<-b
	releaseB()
	if len(s.waits.ch) != 0 {
		t.Error("an entry is left after a wake")
	}
	// A release after a wake doesn't remove a newer waiter's entry.
	_, releaseC := s.waits.wait("k")
	_, releaseD := s.waits.wait("k")
	s.waits.wake("k")
	c2, releaseE := s.waits.wait("k")
	releaseC()
	releaseD()
	if len(s.waits.ch) != 1 {
		t.Fatal("an old waiter's release removed a new waiter's entry")
	}
	s.waits.wake("k")
	<-c2
	releaseE()
}

// The push guard refuses special-use addresses in every form, and judges a NAT64 or 6to4
// address by the IPv4 address inside it.
func TestPublicAddr(t *testing.T) {
	for _, a := range []string{
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1", "64:ff9b:1::101:101",
		"2002:7f00:1::1", "2002:a00:1::1", "2001::1", "fec0::1", "::1", "::", "::a00:1", "100::1",
		"0.1.2.3", "192.0.0.8", "198.18.0.1", "240.0.0.1", "255.255.255.255", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "fe80::1%eth0",
		"100.64.0.1", "fd00::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254",
		"224.0.0.1", "ff02::1",
	} {
		if publicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s passed as public", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "8.8.8.8", "2606:4700::1111", "64:ff9b::101:101", "2002:101:101::1", "::ffff:1.1.1.1"} {
		if !publicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s refused", a)
		}
	}
}
