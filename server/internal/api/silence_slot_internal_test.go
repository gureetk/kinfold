// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/storetest"
	"github.com/gureetk/kinfold/server/internal/wire"
)

func (s *Server) sendAll(jobs []*pushJob) {
	for _, j := range jobs {
		s.send(j)
	}
}

// A silence alert goes out at once even when slow push addresses hold every slot and other
// accounts' alerts are waiting for one: it has slots of its own.
func TestASilenceAlertDoesntWaitForASlot(t *testing.T) {
	var slow, ok atomic.Int32
	release := make(chan struct{})
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Capability string `json:"capability"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		if c, _ := wire.DecodeB64u(in.Capability); string(c) == "slow" {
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
	seed := sha256.Sum256([]byte("silence slot"))
	s := New(Config{URL: "https://kinfold.example.org", Key: ed25519.NewKeyFromSeed(seed[:]),
		Clock: clock.NewFake(1_793_635_200_000), Store: storetest.New(t), Push: PushConfig{Relay: relay.URL}})
	job := func(account, device byte, capability string, ptype uint8) *pushJob {
		return &pushJob{reg: store.PushReg{Device: []byte{account, device}, Kind: "relay", Notify: []byte(capability)},
			account: []byte{account}, ptype: ptype, sealed: []byte("sealed"), sentAt: 1, delivery: push.Alert}
	}
	burst := func(firstAccount byte) {
		var jobs []*pushJob
		for a := byte(0); a < maxSending/maxPerAccount; a++ {
			for d := byte(0); d < maxPerAccount; d++ {
				jobs = append(jobs, job(firstAccount+a, d, "slow", push.Wake))
			}
		}
		s.sendAll(jobs)
	}
	burst(1) // every slot
	for deadline := time.Now().Add(5 * time.Second); slow.Load() < maxSending && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if slow.Load() != maxSending {
		t.Fatalf("%d pushes in flight, want %d", slow.Load(), maxSending)
	}
	burst(101) // other accounts' alerts, waiting for a slot
	s.sendAll([]*pushJob{job(200, 0, "guardian", push.Silence)})
	for deadline := time.Now().Add(2 * time.Second); ok.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if ok.Load() != 1 {
		t.Errorf("the silence alert waited behind %d pushes in flight", slow.Load())
	}
}

// One account has at most maxPerAccount pushes in flight or waiting: its own slow
// addresses can't take the slots other families need.
func TestOneAccountHoldsAtMostItsShareOfSlots(t *testing.T) {
	var slow, ok atomic.Int32
	release := make(chan struct{})
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Capability string `json:"capability"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		if c, _ := wire.DecodeB64u(in.Capability); string(c) == "slow" {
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
	seed := sha256.Sum256([]byte("account share"))
	s := New(Config{URL: "https://kinfold.example.org", Key: ed25519.NewKeyFromSeed(seed[:]),
		Clock: clock.NewFake(1_793_635_200_000), Store: storetest.New(t), Push: PushConfig{Relay: relay.URL}})
	job := func(account, device byte, capability string, delivery uint8) *pushJob {
		return &pushJob{reg: store.PushReg{Device: []byte{account, device}, Kind: "relay", Notify: []byte(capability)},
			account: []byte{account}, ptype: push.Wake, sealed: []byte("sealed"), sentAt: 1, delivery: delivery}
	}
	var jobs []*pushJob
	for d := byte(0); d < 3*maxPerAccount; d++ {
		jobs = append(jobs, job(1, d, "slow", []uint8{push.Background, push.Alert}[d%2]))
	}
	s.sendAll(jobs)
	s.sendAll([]*pushJob{job(2, 0, "other", push.Alert)})
	for deadline := time.Now().Add(2 * time.Second); (slow.Load() < maxPerAccount || ok.Load() == 0) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if slow.Load() != maxPerAccount || ok.Load() != 1 {
		t.Errorf("one account's slow addresses got %d slots (want %d); another account's push went out %d times", slow.Load(), maxPerAccount, ok.Load())
	}
}

// With every slot taken, a push that only says "fetch" is dropped, and an alert waits for a
// slot to come free.
func TestAnAlertWaitsForASlot(t *testing.T) {
	var slow, bg, alert atomic.Int32
	release := make(chan struct{})
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Capability string `json:"capability"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		switch c, _ := wire.DecodeB64u(in.Capability); string(c) {
		case "slow":
			slow.Add(1)
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		case "bg":
			bg.Add(1)
		case "alert":
			alert.Add(1)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer relay.Close()
	seed := sha256.Sum256([]byte("alert waits"))
	s := New(Config{URL: "https://kinfold.example.org", Key: ed25519.NewKeyFromSeed(seed[:]),
		Clock: clock.NewFake(1_793_635_200_000), Store: storetest.New(t), Push: PushConfig{Relay: relay.URL}})
	job := func(account, device byte, capability string, delivery uint8) *pushJob {
		return &pushJob{reg: store.PushReg{Device: []byte{account, device}, Kind: "relay", Notify: []byte(capability)},
			account: []byte{account}, ptype: push.Wake, sealed: []byte("sealed"), sentAt: 1, delivery: delivery}
	}
	var jobs []*pushJob
	for a := byte(0); a < maxSending/maxPerAccount; a++ {
		for d := byte(0); d < maxPerAccount; d++ {
			jobs = append(jobs, job(1+a, d, "slow", push.Background))
		}
	}
	s.sendAll(jobs)
	for deadline := time.Now().Add(5 * time.Second); slow.Load() < maxSending && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	s.sendAll([]*pushJob{job(100, 0, "bg", push.Background), job(101, 0, "alert", push.Alert)})
	time.Sleep(300 * time.Millisecond)
	close(release)
	for deadline := time.Now().Add(2 * time.Second); alert.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if bg.Load() != 0 || alert.Load() != 1 {
		t.Errorf("with every slot taken: %d background pushes went out (want 0), %d alerts (want 1)", bg.Load(), alert.Load())
	}
}

// Silence alerts have maxSilencing slots of their own: past that they wait, however many
// the check makes, and each goes out once a slot is free.
func TestSilenceAlertsInFlightAreBounded(t *testing.T) {
	const n = 4 * maxSilencing
	var inFlight, peak, done atomic.Int32
	release := make(chan struct{})
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := inFlight.Add(1)
		for p := peak.Load(); v > p && !peak.CompareAndSwap(p, v); p = peak.Load() {
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
		inFlight.Add(-1)
		done.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer relay.Close()
	seed := sha256.Sum256([]byte("silence bound"))
	s := New(Config{URL: "https://kinfold.example.org", Key: ed25519.NewKeyFromSeed(seed[:]),
		Clock: clock.NewFake(1_793_635_200_000), Store: storetest.New(t), Push: PushConfig{Relay: relay.URL}})
	var jobs []*pushJob
	for i := 0; i < n; i++ {
		jobs = append(jobs, &pushJob{reg: store.PushReg{Device: []byte{byte(i >> 8), byte(i)}, Kind: "relay", Notify: []byte("slow")},
			account: []byte{byte(i % 7)}, ptype: push.Silence, sealed: []byte("sealed"), sentAt: 1, delivery: push.Alert})
	}
	s.sendAll(jobs)
	for deadline := time.Now().Add(5 * time.Second); peak.Load() < maxSilencing && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := peak.Load(); got != maxSilencing {
		t.Errorf("%d silence alerts in flight at once, want %d", got, maxSilencing)
	}
	if s.FlushPushes(100 * time.Millisecond) {
		t.Error("FlushPushes didn't wait for the silence alerts in flight")
	}
	close(release)
	if !s.FlushPushes(5 * time.Second) {
		t.Error("FlushPushes gave up")
	}
	if got := done.Load(); got != n {
		t.Errorf("%d of %d silence alerts went out", got, n)
	}
}

// Shutdown flushes while the minute loop may still be making silence alerts.
func TestFlushingWhileSilenceAlertsAreMade(t *testing.T) {
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	defer relay.Close()
	seed := sha256.Sum256([]byte("flush race"))
	s := New(Config{URL: "https://kinfold.example.org", Key: ed25519.NewKeyFromSeed(seed[:]),
		Clock: clock.NewFake(1_793_635_200_000), Store: storetest.New(t), Push: PushConfig{Relay: relay.URL}})
	stop := time.Now().Add(time.Second)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for time.Now().Before(stop) {
			s.sendAll([]*pushJob{{reg: store.PushReg{Device: []byte{1}, Kind: "relay", Notify: []byte("g")},
				account: []byte{1}, ptype: push.Silence, sealed: []byte("sealed"), sentAt: 1, delivery: push.Alert}})
			time.Sleep(time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for time.Now().Before(stop) {
			s.FlushPushes(100 * time.Millisecond)
		}
	}()
	wg.Wait()
	if !s.FlushPushes(5 * time.Second) {
		t.Error("FlushPushes gave up")
	}
}
