// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// While its clock isn't synchronized a server tells nobody the time (API.md §2): not with its
// 503s, the health check's among them, not with the answer to a call that was waiting, and not
// on a stream that is open. Once the clock is set, it does again.
func TestAnUnsynchronizedServerTellsNoTime(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{Time: 20 * time.Millisecond})
	jordan := byLabel(l.devs, "jordan/phone")
	tok := l.login(jordan)
	c, _, _ := l.open(jordan, "")
	link := b64(bytes.Repeat([]byte{7}, 16))
	expect(t, l.json("POST", "/v1/links", map[string]any{"link_id": link, "direction": 1, "expires_at": l.clk.Now() + minute}, tok),
		http.StatusCreated, "")
	waiting := make(chan *httptest.ResponseRecorder)
	go func() {
		waiting <- l.do(call{method: "GET", path: "/v1/links/" + link + "/request?wait=1", token: tok})
	}()
	time.Sleep(100 * time.Millisecond)

	right := l.clk.Now()
	const tenHours = 600 * minute
	l.clk.SetSynced(false)
	l.clk.Advance(tenHours) // the clock of a machine that has just started, before network time sets it
	for _, path := range []string{"/.well-known/kinfold", "/healthz", "/v1/inbox", "/v1/circles", "/nothing/here"} {
		rec := l.do(call{method: "GET", path: path, token: tok})
		expect(t, rec, http.StatusServiceUnavailable, "unavailable")
		if v := rec.Header().Values("Kinfold-Time"); len(v) != 0 {
			t.Errorf("%s says the time: %v", path, v)
		}
	}
	if v := (<-waiting).Header().Values("Kinfold-Time"); len(v) != 0 {
		t.Errorf("a call that waited says the time: %v", v)
	}

	// The stream: whatever was on its way may be the right time, never the wrong one.
	wrong := make(chan uint64, 1)
	reading, stop := context.WithCancel(context.Background())
	defer stop()
	times := make(chan uint64, 1000)
	go func() {
		defer close(times)
		for {
			_, raw, err := c.Read(reading)
			if err != nil {
				return
			}
			if len(raw) == 9 && raw[0] == 0x06 {
				at := wire.NewReader(raw[1:]).U64()
				if at >= right+tenHours {
					select {
					case wrong <- at:
					default:
					}
				}
				times <- at
			}
		}
	}()
	time.Sleep(300 * time.Millisecond) // fifteen times the interval
	select {
	case at := <-wrong:
		t.Errorf("the stream says a time %d hours ahead", (at-right)/3600_000)
	default:
	}

	l.clk.Set(right + 1)
	l.clk.SetSynced(true)
	if rec := l.do(call{method: "GET", path: "/healthz"}); rec.Header().Get("Kinfold-Time") == "" {
		t.Error("no time once the clock is synchronized")
	}
	late := time.After(5 * time.Second)
	for {
		select {
		case at := <-times:
			if at == right+1 {
				return
			}
		case <-late:
			t.Fatal("the stream says no time once the clock is synchronized")
		}
	}
}

// A clock that isn't synchronized deletes nothing and tells no guardian that a phone went quiet
// (API.md §15), however far ahead it runs.
func TestAnUnsynchronizedServerNeitherSweepsNorAlerts(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	start := l.clk.Now()
	if r := l.putWatch(jordan, maya, grant(maya, l.cid, jordan.account, 15, start, start+7*1440*minute)); r.code != http.StatusNoContent {
		t.Fatalf("watch: %d %s", r.code, r.body)
	}
	l.post(envelopesFrom(t, maya)[0])
	cj, _, _ := l.open(jordan, "")
	waiting := func() int {
		t.Helper()
		rec := l.do(call{method: "GET", path: "/v1/inbox", token: l.login(jordan)})
		expect(t, rec, http.StatusOK, "")
		return rec.Body.Len()
	}
	before := waiting()
	if before == 0 {
		t.Fatal("no message waits for Jordan")
	}

	check := func(at uint64) {
		t.Helper()
		l.clk.Set(at)
		if err := l.srv.CheckSilences(); err != nil {
			t.Fatal(err)
		}
	}
	l.clk.SetSynced(false)
	const days40 = 40 * 1440 * minute // longer than any message, session, watch or grant lives
	check(start + days40)
	check(start + days40 + 2*minute)
	if n, err := l.srv.Sweep(); err != nil || n != (store.Swept{}) {
		t.Errorf("swept %+v, %v", n, err)
	}

	l.clk.Set(start + minute)
	l.clk.SetSynced(true)
	if after := waiting(); after != before {
		t.Errorf("%d bytes wait for Jordan, %d before", after, before)
	}
	if ws := l.watches(jordan); len(ws) != 1 {
		t.Errorf("%d watches", len(ws))
	}
	// The first silence Jordan hears of is the real one: the phone was last heard at start.
	check(start + 15*minute)
	check(start + 17*minute)
	silence(t, cj, l.srv.ServerKey(), jordan.id, l.cid, maya.id, start, start+17*minute)
}
