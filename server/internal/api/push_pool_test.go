// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/api"
)

// Pushes held open by Web Push addresses that never answer, which members choose themselves,
// don't keep a silence alert from the watcher's phone: each account has only a few pushes
// in flight, and a silence alert isn't counted against its own.
func TestSlowPushAddressesDontStopASilenceAlert(t *testing.T) {
	run := func(flood bool) (alerts int32, slow int32) {
		var okCalls, slowCalls atomic.Int32
		release := make(chan struct{})
		host := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				slowCalls.Add(1)
				<-release
			} else {
				okCalls.Add(1)
			}
			w.WriteHeader(http.StatusCreated)
		}))
		host.StartTLS()
		defer host.Close()
		defer close(release)
		pool := host.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		vapid, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		resolve := func(_ context.Context, name string) ([]netip.Addr, error) {
			if name == "example.com" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, errors.New("no such host")
		}
		l := newLive(t, generous, api.StreamTimes{}, func(c *api.Config) {
			c.Push.VAPID, c.Push.Resolve, c.Push.RootCAs = vapid, resolve, pool
			c.Push.Hosts = []string{"example.com"}
		})
		_, port, _ := net.SplitHostPort(host.Listener.Addr().String())
		origin := "https://example.com:" + port
		jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
		// The guardian's phone has a working push route.
		l.registerWebPush(jordan, origin+"/ok", newSubscription())
		start := l.clk.Now()
		if flood {
			// Every other receiving device of the circle names an endpoint that never answers.
			for _, label := range []string{"alex/phone", "alex/tablet", "maya/phone", "jordan/web"} {
				l.registerWebPush(byLabel(l.devs, label), origin+"/slow", newSubscription())
			}
			// Five circle envelopes with a wake-up: 16 pushes to /slow, of which each account
			// gets at most four in flight.
			for _, name := range []string{"f1", "f3", "f7", "f14", "f17"} {
				expect(t, l.postWake(envelopeNamed(t, name), "notify"), http.StatusCreated, "")
			}
			deadline := time.Now().Add(5 * time.Second)
			for slowCalls.Load() < 12 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
		}
		// Jordan watches Maya's phone; Maya's phone then falls silent.
		if r := l.putWatch(jordan, maya, grant(maya, l.cid, jordan.account, 15, start, start+1440*minute)); r.code != http.StatusNoContent {
			t.Fatalf("watch: %d %s", r.code, r.body)
		}
		before := okCalls.Load()
		l.clk.Set(start + 16*minute)
		l.srv.CheckSilences() // the wake-up
		l.clk.Set(start + 19*minute)
		l.srv.CheckSilences() // the alert
		time.Sleep(500 * time.Millisecond)
		l.clk.Set(start + 25*minute)
		l.srv.CheckSilences() // nothing is sent again
		time.Sleep(500 * time.Millisecond)
		return okCalls.Load() - before, slowCalls.Load()
	}
	if alerts, _ := run(false); alerts != 1 {
		t.Fatalf("without slow addresses: %d alerts", alerts)
	}
	alerts, slow := run(true)
	if slow > 12 {
		t.Errorf("%d pushes in flight to three accounts", slow)
	}
	if alerts != 1 {
		t.Errorf("with %d pushes held by slow addresses: %d alerts", slow, alerts)
	}
}
