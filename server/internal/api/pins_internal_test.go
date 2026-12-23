// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/storetest"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// Tests that hold fixes in place: each fails when the fix it names is undone.

func pinServer(t *testing.T, name string, relay string) *Server {
	seed := sha256.Sum256([]byte(name))
	return New(Config{URL: "https://kinfold.example.org", Key: ed25519.NewKeyFromSeed(seed[:]),
		Clock: clock.NewFake(1_793_635_200_000), Store: storetest.New(t), Push: PushConfig{Relay: relay}})
}

// The challenge limit counts the address before the device: once an address is past its
// limit, calls that name new device IDs make no new limiter entries. Fails when the two
// checks are swapped.
func TestChallengesMakeNoKeysPastTheAddressLimit(t *testing.T) {
	s := pinServer(t, "pin challenge order", "")
	s.SetLimits(Limits{ChallengesPerAddress: 2, ChallengesPerDevice: 3})
	call := func(i int) int {
		body := fmt.Sprintf(`{"device_id":"%s"}`, wire.EncodeB64u([]byte(fmt.Sprintf("device-%09d", i))))
		req := httptest.NewRequest("POST", "/v1/auth/challenge", strings.NewReader(body))
		req.Header.Set("Kinfold-Api", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 2; i++ {
		if code := call(i); code != http.StatusOK {
			t.Fatalf("call %d: %d", i+1, code)
		}
	}
	keys := func() int { s.limiter.mu.Lock(); defer s.limiter.mu.Unlock(); return len(s.limiter.count) }
	before := keys()
	for i := 2; i < 200; i++ {
		if code := call(i); code != http.StatusTooManyRequests {
			t.Fatalf("call %d: %d", i+1, code)
		}
	}
	if n := keys() - before; n != 0 {
		t.Errorf("198 refused calls naming new device IDs made %d limiter entries", n)
	}
}

// FlushPushes waits for silence alerts too, which have slots of their own. Fails when the wait is removed.
func TestFlushWaitsForSilenceAlerts(t *testing.T) {
	var answered atomic.Int32
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		answered.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer relay.Close()
	s := pinServer(t, "pin flush", relay.URL)
	s.sendAll([]*pushJob{{reg: store.PushReg{Device: []byte{1}, Kind: "relay", Notify: []byte("guardian")},
		account: []byte{1}, ptype: push.Silence, sealed: []byte("sealed"), sentAt: 1, delivery: push.Alert}})
	if !s.FlushPushes(5*time.Second) || answered.Load() != 1 {
		t.Errorf("FlushPushes returned with the silence alert still in flight (%d answered)", answered.Load())
	}
	// And it gives up at its timeout.
	s.sendAll([]*pushJob{{reg: store.PushReg{Device: []byte{1}, Kind: "relay", Notify: []byte("guardian")},
		account: []byte{1}, ptype: push.Silence, sealed: []byte("sealed"), sentAt: 1, delivery: push.Alert}})
	if s.FlushPushes(50 * time.Millisecond) {
		t.Errorf("FlushPushes said every push was out 50 ms into a 400 ms silence alert")
	}
	s.FlushPushes(5 * time.Second)
}

// The sweep's limits carry the account share, a quarter of the circle's 512 MB. Fails when
// the share is left out of Retention, or set to the whole circle.
func TestRetentionCarriesTheShare(t *testing.T) {
	if Retention.CircleBytes != 512<<20 || Retention.AccountShare != 128<<20 {
		t.Errorf("the sweep keeps %d bytes per circle and %d per account in it; API.md §3 says 512 MB and 128 MB", Retention.CircleBytes, Retention.AccountShare)
	}
}

// With seven accounts' slow addresses holding their 56 slots, an eighth account's push
// still finds one: the pool is 64. Fails when the pool is 32 or 16 again.
func TestSevenAccountsLeaveRoom(t *testing.T) {
	var slow, ok atomic.Int32
	release := make(chan struct{})
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		if strings.Contains(string(buf[:n]), wire.EncodeB64u([]byte("slow"))) {
			slow.Add(1)
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		ok.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer relay.Close()
	defer close(release)
	s := pinServer(t, "pin pool", relay.URL)
	job := func(account, device byte, capability string) *pushJob {
		return &pushJob{reg: store.PushReg{Device: []byte{account, device}, Kind: "relay", Notify: []byte(capability)},
			account: []byte{account}, ptype: push.Wake, sealed: []byte("sealed"), sentAt: 1, delivery: push.Background}
	}
	var jobs []*pushJob
	for a := byte(1); a <= 7; a++ {
		for d := byte(0); d < 8; d++ {
			jobs = append(jobs, job(a, d, "slow"))
		}
	}
	s.sendAll(jobs)
	for deadline := time.Now().Add(5 * time.Second); slow.Load() < 56 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	s.sendAll([]*pushJob{job(100, 0, "other")})
	for deadline := time.Now().Add(2 * time.Second); ok.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if slow.Load() != 56 || ok.Load() != 1 {
		t.Errorf("seven accounts' slow addresses hold %d slots (want 56); an eighth account's push went out %d times (want 1)", slow.Load(), ok.Load())
	}
}
