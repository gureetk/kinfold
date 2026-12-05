// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// An upload wakes every offline device of an account, five here, not only the first few:
// the cap on one account's pushes in flight is as many as an account may have devices.
func TestEveryDeviceOfAnAccountGetsItsPush(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Capability string `json:"capability"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &in)
		c, _ := wire.DecodeB64u(in.Capability)
		mu.Lock()
		got[string(c)]++
		mu.Unlock()
		time.Sleep(150 * time.Millisecond) // an ordinary push host
		w.WriteHeader(http.StatusAccepted)
	}))
	defer relay.Close()
	limits := generous
	limits.AppendsPerDevice = 1000
	l := newLive(t, limits, api.StreamTimes{}, func(c *api.Config) { c.Push.Relay = relay.URL })
	jphone, jweb, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "jordan/web"), byLabel(l.devs, "maya/phone")
	now := l.clk.Now()
	tok := l.login(jphone)
	// Room on the server for three more devices of Jordan's.
	for _, label := range []string{"jordan/tablet", "jordan/phone2"} {
		expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(byLabel(l.devs, label).id), token: tok}), http.StatusNoContent, "")
	}
	var st *memberlog.State
	state := func() {
		l.st.View(func(tx store.Tx) error { c, err := tx.Circle(l.cid); st = c.State; return err })
	}
	state()
	jordans := []*device{jphone, jweb}
	for i, label := range []string{"jordan/new-tablet", "jordan/new-phone", "jordan/old-phone"} {
		d := newDeviceOf(t, jphone, []uint8{2, 1, 1}[i], label, now)
		expect(t, l.octets("POST", "/v1/devices", frames(d.cert, d.bundle), tok), http.StatusCreated, "")
		raw := signedEntry(jphone, memberlog.AddDevice, l.cid, uint64(st.Seq+1), st.Head, now, st.Epoch, wire.Concat(d.cert, d.bundle))
		expect(t, l.octets("POST", "/v1/circles/"+b64(l.cid)+"/log", raw, tok), http.StatusCreated, "")
		state()
		l.devs[string(d.id)] = d
		jordans = append(jordans, d)
	}
	for _, d := range jordans {
		l.registerRelay(d, d.label, "")
	}
	recipients := [][]byte{byLabel(l.devs, "alex/phone").id, byLabel(l.devs, "alex/tablet").id}
	for _, d := range jordans {
		recipients = append(recipients, d.id)
	}
	for round := uint64(0); round < 3; round++ {
		mu.Lock()
		got = map[string]int{}
		mu.Unlock()
		env := signedEnvelope(maya, 1, l.cid, 7000+round, now, 3600, st.Head, recipients, 500)
		expect(t, l.do(call{method: "POST", path: "/v1/circles/" + b64(l.cid) + "/envelopes", body: env, ctype: "application/octet-stream",
			token: l.login(maya), header: map[string]string{"Kinfold-Wake": "notify"}}), http.StatusCreated, "")
		deadline := time.Now().Add(5 * time.Second)
		for {
			mu.Lock()
			missing := 0
			for _, d := range jordans {
				if got[d.label] == 0 {
					missing++
				}
			}
			mu.Unlock()
			if missing == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("upload %d: %d of Jordan's 5 devices got no push", round+1, missing)
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond) // every push has been answered
	}
}
