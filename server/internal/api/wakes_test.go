// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
)

// moodyRelay answers each capability with the status set for it, 202 unless told otherwise, and
// keeps the calls.
type moodyRelay struct {
	*httptest.Server
	mu         sync.Mutex
	status     map[string]int
	retryAfter int // seconds; none if 0
	calls      []relayCall
}

func newMoodyRelay(t *testing.T) *moodyRelay {
	r := &moodyRelay{status: map[string]int{}}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var c relayCall
		json.NewDecoder(req.Body).Decode(&c)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.calls = append(r.calls, c)
		if r.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(r.retryAfter))
		}
		if s, ok := r.status[c.Capability]; ok {
			w.WriteHeader(s)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *moodyRelay) answer(capability string, status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status[b64([]byte(capability))] = status
}

// to returns the calls for a capability so far.
func (r *moodyRelay) to(capability string) []relayCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []relayCall
	for _, c := range r.calls {
		if c.Capability == b64([]byte(capability)) {
			out = append(out, c)
		}
	}
	return out
}

// eventually waits up to 5 seconds until ok holds.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not in 5 seconds: %s", what)
		}
	}
}

// quick makes the tries of a push follow each other fast.
func quick(relay string, tries ...time.Duration) func(*api.Config) {
	return func(c *api.Config) { c.Push.Relay, c.Push.Tries = relay, tries }
}

const ms = time.Millisecond

// An alert that the relay can't take is tried again until it can. Each try is made anew, as a
// wake-up with the time it is sent at: the phone wouldn't use the first one's any more.
func TestAnAlertPushIsTriedAgain(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, quick(relay.URL, 50*ms, 50*ms, 50*ms, 50*ms))
	maya := byLabel(l.devs, "maya/phone")
	l.registerRelay(maya, "maya-notify", "maya-locate")
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusNotFound} { // the relay never answers 404: something else does
		before := len(relay.to("maya-notify"))
		relay.answer("maya-notify", status)
		l.clk.Advance(1000)
		expect(t, l.postWake(envelopeNamed(t, map[int]string{503: "f17", 404: "f14"}[status]), "notify"), http.StatusCreated, "")
		eventually(t, "a second try", func() bool { return len(relay.to("maya-notify")) >= before+2 })
		l.clk.Advance(12 * minute)
		relay.answer("maya-notify", http.StatusAccepted)
		seen := len(relay.to("maya-notify"))
		eventually(t, "a try after the relay was back", func() bool { return len(relay.to("maya-notify")) > seen })
		if !l.srv.FlushPushes(5 * time.Second) {
			t.Fatal("pushes still in flight")
		}
		time.Sleep(200 * ms)
		calls := relay.to("maya-notify")[before:]
		last := calls[len(calls)-1]
		if ptype, body := opened(t, l.srv.ServerKey(), maya, last); ptype != push.Wake || len(body) != 0 || last.SentAt != l.clk.Now() || last.Delivery != "alert" {
			t.Errorf("after %d, the try that was taken: type %d, sent at %d (now %d), %s", status, ptype, last.SentAt, l.clk.Now(), last.Delivery)
		}
		if ptype, _ := opened(t, l.srv.ServerKey(), maya, calls[0]); ptype != push.Records {
			t.Errorf("the first try: type %d", ptype)
		}
		if n := len(relay.to("maya-notify")[before:]); n != len(calls) {
			t.Errorf("%d tries, %d after the relay took one", len(calls), n)
		}
	}
}

// The tries end: after the last one, when the relay asks for more time than an alert has, and
// when it says that the registration is dead.
func TestAnAlertPushIsGivenUp(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, quick(relay.URL, 10*ms, 10*ms))
	maya := byLabel(l.devs, "maya/phone")
	l.registerRelay(maya, "maya-notify", "")
	for _, c := range []struct {
		name               string
		status, retryAfter int
		envelope           string
		want               int
	}{
		{"never taken", http.StatusBadGateway, 0, "f17", 3},
		{"two hours asked for", http.StatusTooManyRequests, 7200, "f14", 1},
		{"refused", http.StatusForbidden, 0, "f1", 1},
	} {
		before := len(relay.to("maya-notify"))
		relay.answer("maya-notify", c.status)
		relay.mu.Lock()
		relay.retryAfter = c.retryAfter
		relay.mu.Unlock()
		expect(t, l.postWake(envelopeNamed(t, c.envelope), "notify"), http.StatusCreated, "")
		eventually(t, "the tries", func() bool { return len(relay.to("maya-notify")) >= before+c.want })
		time.Sleep(200 * ms)
		if n := len(relay.to("maya-notify")) - before; n != c.want {
			t.Errorf("%s: %d tries, want %d", c.name, n, c.want)
		}
	}
}

// The relay's Retry-After is waited for.
func TestAnAlertPushWaitsAsLongAsAsked(t *testing.T) {
	relay := newMoodyRelay(t)
	relay.retryAfter = 1
	l := newLive(t, generous, api.StreamTimes{}, quick(relay.URL, 10*ms, 10*ms))
	l.registerRelay(byLabel(l.devs, "maya/phone"), "maya-notify", "")
	relay.answer("maya-notify", http.StatusTooManyRequests)
	start := time.Now()
	expect(t, l.postWake(envelopeNamed(t, "f17"), "notify"), http.StatusCreated, "")
	eventually(t, "a second try", func() bool { return len(relay.to("maya-notify")) >= 2 })
	if took := time.Since(start); took < 900*ms {
		t.Errorf("tried again after %v, before the second the relay asked for", took)
	}
}

// Nobody is woken for what they have fetched themselves, and nobody is woken who has left.
func TestAWaitingPushIsDroppedOnceNeedless(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, quick(relay.URL, 300*ms))
	maya := byLabel(l.devs, "maya/phone")
	l.registerRelay(maya, "maya-notify", "")
	relay.answer("maya-notify", http.StatusServiceUnavailable)
	for _, c := range []struct {
		name, envelope string
		meanwhile      func()
		want           int
	}{
		{"nothing happens", "f17", func() {}, 2},
		{"she fetches her inbox", "f14", func() {
			expect(t, l.do(call{method: "GET", path: "/v1/inbox", token: l.login(maya)}), http.StatusOK, "")
		}, 1},
		{"her phone opens a stream", "f1", func() {
			c, _, _ := l.open(maya, "")
			c.CloseNow()
		}, 1},
		{"her account removes the phone", "f2", func() {
			if err := l.st.Update(func(tx store.Tx) error {
				d, err := tx.Device(maya.id)
				if err != nil {
					return err
				}
				d.Removed = true
				return tx.PutDevice(d)
			}); err != nil {
				t.Fatal(err)
			}
		}, 1},
	} {
		before := len(relay.to("maya-notify"))
		expect(t, l.postWake(envelopeNamed(t, c.envelope), "notify"), http.StatusCreated, "")
		eventually(t, "the first try", func() bool { return len(relay.to("maya-notify")) > before })
		if !l.srv.FlushPushes(5 * time.Second) {
			t.Fatal("pushes still in flight")
		}
		c.meanwhile()
		time.Sleep(600 * ms)
		if n := len(relay.to("maya-notify")) - before; n != c.want {
			t.Errorf("%s: %d tries, want %d", c.name, n, c.want)
		}
	}
}

// answering reads a stream in the background, as a phone does that is awake: its library answers
// the server's pings. It returns the messages.
func answering(t *testing.T, c *websocket.Conn) <-chan []byte {
	out := make(chan []byte, 256)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		defer close(out)
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			out <- b
		}
	}()
	return out
}

// A phone that is gone while its stream still looks open gets a push: the server asks for an
// answer after an alert. One that answers gets none, and one without a push address keeps its
// stream.
func TestAStreamThatDoesntAnswerGetsAPush(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{Answer: 300 * ms}, quick(relay.URL, 10*ms))
	maya, jordan := byLabel(l.devs, "maya/phone"), byLabel(l.devs, "jordan/phone")
	l.registerRelay(maya, "maya-notify", "maya-locate")

	awake, _, _ := l.open(maya, "")
	got := answering(t, awake)
	expect(t, l.postWake(envelopeNamed(t, "f17"), "notify"), http.StatusCreated, "")
	if m := <-got; m[0] != 0x01 {
		t.Fatalf("message %#x, not the record", m[0])
	}
	time.Sleep(600 * ms)
	if n := len(relay.to("maya-notify")); n != 0 {
		t.Fatalf("%d pushes to a phone that answers", n)
	}

	gone, _, _ := l.open(maya, "") // the connection stays, and nothing reads it: the phone is suspended
	silent, _, _ := l.open(jordan, "")
	expect(t, l.postWake(envelopeNamed(t, "f14"), "notify"), http.StatusCreated, "")
	eventually(t, "a push to the phone that doesn't answer", func() bool { return len(relay.to("maya-notify")) == 1 })
	c := relay.to("maya-notify")[0]
	if ptype, _ := opened(t, l.srv.ServerKey(), maya, c); ptype != push.Wake || c.Delivery != "alert" {
		t.Errorf("type %d, %s", ptype, c.Delivery)
	}
	expect(t, l.postWake(envelopeNamed(t, "f1"), "notify"), http.StatusCreated, "")
	eventually(t, "a push at once, now that the stream has gone", func() bool { return len(relay.to("maya-notify")) == 2 })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		if _, _, err := gone.Read(ctx); err != nil {
			break // closed, so that the phone connects again when it wakes
		}
	}
	if ctx.Err() != nil {
		t.Error("the stream of the phone that didn't answer was left open")
	}
	// Jordan's phone has no push address, so its stream is all there is: it gets the records when
	// it wakes.
	if m := <-answering(t, silent); m[0] != 0x01 {
		t.Errorf("message %#x, not a record", m[0])
	}

	// A live view asks for the position with a location push.
	l.open(maya, "")
	expect(t, l.postWake(envelopeNamed(t, "f2"), "locate"), http.StatusCreated, "")
	eventually(t, "a location push to the phone that doesn't answer", func() bool { return len(relay.to("maya-locate")) == 1 })
}

// A stream that ends before the phone has answered gets a push too.
func TestAStreamThatEndsBeforeItsAnswerGetsAPush(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{Answer: time.Minute}, quick(relay.URL, 10*ms))
	maya := byLabel(l.devs, "maya/phone")
	l.registerRelay(maya, "maya-notify", "")
	c, _, _ := l.open(maya, "")
	expect(t, l.postWake(envelopeNamed(t, "f17"), "notify"), http.StatusCreated, "")
	time.Sleep(100 * ms)
	if n := len(relay.to("maya-notify")); n != 0 {
		t.Fatalf("%d pushes while the stream may still answer", n)
	}
	c.CloseNow()
	eventually(t, "a push once the stream has ended", func() bool { return len(relay.to("maya-notify")) == 1 })
}

// When Apple has dropped a phone's location token only, its notifications go on.
func TestADeadLocationTokenLeavesNotifications(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, quick(relay.URL, 10*ms))
	maya := byLabel(l.devs, "maya/phone")
	l.registerRelay(maya, "maya-notify", "maya-locate")
	relay.answer("maya-locate", http.StatusGone)
	expect(t, l.postWake(envelopeNamed(t, "f2"), "locate"), http.StatusCreated, "")
	eventually(t, "the location push", func() bool { return len(relay.to("maya-locate")) == 1 })
	if !l.srv.FlushPushes(5 * time.Second) {
		t.Fatal("pushes still in flight")
	}
	expect(t, l.postWake(envelopeNamed(t, "f17"), "notify"), http.StatusCreated, "")
	eventually(t, "a notification", func() bool { return len(relay.to("maya-notify")) == 1 })
	// The next live view goes as a notification, which is what a phone without a location token gets.
	expect(t, l.postWake(envelopeNamed(t, "f12"), "locate"), http.StatusCreated, "")
	eventually(t, "a live view as a notification", func() bool { return len(relay.to("maya-notify")) == 2 })
	if n := len(relay.to("maya-locate")); n != 1 {
		t.Errorf("%d location pushes to a token that Apple has dropped", n)
	}
}

// An answer about a location token that the phone has replaced since changes nothing.
func TestALateAnswerAboutAnOldTokenChangesNothing(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, quick(relay.URL, 10*ms))
	maya := byLabel(l.devs, "maya/phone")
	l.registerRelay(maya, "maya-notify", "old-locate")
	relay.answer("old-locate", http.StatusGone)
	relay.mu.Lock() // the relay takes its time to answer
	expect(t, l.postWake(envelopeNamed(t, "f2"), "locate"), http.StatusCreated, "")
	l.registerRelay(maya, "maya-notify", "new-locate")
	relay.mu.Unlock()
	eventually(t, "the push to the old token", func() bool { return len(relay.to("old-locate")) == 1 })
	if !l.srv.FlushPushes(5 * time.Second) {
		t.Fatal("pushes still in flight")
	}
	expect(t, l.postWake(envelopeNamed(t, "f12"), "locate"), http.StatusCreated, "")
	eventually(t, "a push to the new token", func() bool { return len(relay.to("new-locate")) == 1 })
}

// Somebody who asks to join wakes the inviter's phones, within their own allowance of wake-ups.
// Past that the request is taken all the same.
func TestAJoinRequestWakesTheInviter(t *testing.T) {
	relay := newMoodyRelay(t)
	limits := generous
	limits.WakeNotify, limits.WaitingRequests = 2, 10
	l := newLive(t, limits, api.StreamTimes{Answer: 300 * ms}, quick(relay.URL, 300*ms))
	jordan, sam := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "sam/phone")
	l.registerRelay(jordan, "jordan-notify", "")
	id := bytes.Repeat([]byte{7}, 16)
	expect(t, l.json("POST", "/v1/invites", map[string]any{"circle_id": b64(l.cid), "invite_id": b64(id),
		"expires_at": l.clk.Now() + 3_600_000}, l.login(jordan)), http.StatusCreated, "")
	ask := func(n byte) {
		t.Helper()
		expect(t, l.octets("POST", "/v1/invites/"+b64(id)+"/requests", joinMessage(id, n), l.login(sam)), http.StatusCreated, "")
	}
	ask(1)
	eventually(t, "a push to the inviter", func() bool { return len(relay.to("jordan-notify")) == 1 })
	c := relay.to("jordan-notify")[0]
	if ptype, _ := opened(t, l.srv.ServerKey(), jordan, c); ptype != push.Wake || c.Delivery != "alert" {
		t.Errorf("type %d, %s", ptype, c.Delivery)
	}
	ask(1) // the same again asks nobody twice
	time.Sleep(100 * ms)
	if n := len(relay.to("jordan-notify")); n != 1 {
		t.Errorf("%d pushes after the same request twice", n)
	}

	// A push that the relay couldn't take isn't tried again once the phone has read the requests.
	relay.answer("jordan-notify", http.StatusServiceUnavailable)
	ask(2)
	eventually(t, "the second request's push", func() bool { return len(relay.to("jordan-notify")) == 2 })
	if !l.srv.FlushPushes(5 * time.Second) {
		t.Fatal("pushes still in flight")
	}
	expect(t, l.do(call{method: "GET", path: "/v1/invites/" + b64(id) + "/requests", token: l.login(jordan)}), http.StatusOK, "")
	time.Sleep(500 * ms)
	if n := len(relay.to("jordan-notify")); n != 2 {
		t.Errorf("%d pushes, want 2", n)
	}

	// Sam's two wake-ups of the hour are used: the third request is taken without one, and a
	// phone with a stream still hears of it.
	relay.answer("jordan-notify", http.StatusAccepted)
	ask(3)
	time.Sleep(100 * ms)
	if n := len(relay.to("jordan-notify")); n != 2 {
		t.Errorf("%d pushes past the allowance, want 2", n)
	}
	cj, _, _ := l.open(jordan, "")
	ask(4)
	if ev := awaitEvent(t, cj); ev["type"] != "join_request" {
		t.Errorf("event %v", ev)
	}
}

// The silence alert reaches each of the watcher's phones: one whose push failed is tried again by
// a later check, after longer each time; one without a stream or a push address is told when it
// opens a stream, before the first cursor; and each is told once.
func TestASilenceAlertIsSentUntilThePhoneHasIt(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{Answer: 300 * ms}, quick(relay.URL, 10*ms))
	jordan, alex, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "alex/phone"), byLabel(l.devs, "maya/phone")
	l.registerRelay(jordan, "jordan-notify", "")
	start := l.clk.Now()
	for _, by := range []*device{jordan, alex} {
		if r := l.putWatch(by, maya, grant(maya, l.cid, by.account, 15, start, start+1440*minute)); r.code != http.StatusNoContent {
			t.Fatal(r.code)
		}
	}
	relay.answer("jordan-notify", http.StatusServiceUnavailable)
	tries := func(at uint64) int {
		t.Helper()
		l.checksUntil(at)
		if !l.srv.FlushPushes(5 * time.Second) {
			t.Fatal("pushes still in flight")
		}
		return len(relay.to("jordan-notify"))
	}
	for _, c := range []struct{ minute, want int }{{16, 0}, {17, 1}, {18, 2}, {19, 2}, {20, 3}, {23, 3}, {24, 4}} { // after 1, 2 and 4 minutes
		if n := tries(start + uint64(c.minute)*minute); n != c.want {
			t.Fatalf("minute %d: %d tries, want %d", c.minute, n, c.want)
		}
	}
	relay.answer("jordan-notify", http.StatusAccepted)
	if n := tries(start + 40*minute); n != 5 {
		t.Fatalf("%d tries by minute 40, want one more", n)
	}
	last := relay.to("jordan-notify")[4]
	if ptype, body := opened(t, l.srv.ServerKey(), jordan, last); ptype != push.Silence || !bytes.Equal(body, push.SilenceBody(l.cid, maya.id, 0)) {
		t.Errorf("the alert: type %d", ptype)
	}
	if n := tries(start + 200*minute); n != 5 {
		t.Errorf("%d pushes after one was taken, want none more", n)
	}

	// Alex's phone has no push address. It opens a stream, for the first time in hours: the alert
	// comes before the first cursor, which is when a phone on a short visit goes again.
	visit := func(want int) {
		t.Helper()
		c, _, err := l.dial(l.login(alex), "")
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseNow()
		alerts := 0
		for m := range answering(t, c) {
			if m[0] == 0x04 {
				alerts++
			} else if m[0] == 0x02 {
				break
			}
		}
		if alerts != want {
			t.Errorf("%d alerts before the first cursor, want %d", alerts, want)
		}
		time.Sleep(200 * ms) // its answer is noted
	}
	visit(1)
	visit(0)
	c, _, _ := l.open(jordan, "") // told by push already
	c.CloseNow()

	// Heard, and quiet again: a new silence, for both.
	l.post(envelopesFrom(t, maya)[0])
	l.checksUntil(l.clk.Now() + 17*minute)
	eventually(t, "the next silence's push", func() bool { return len(relay.to("jordan-notify")) == 6 })
	visit(1)
}

// A silence alert that a phone's stream didn't answer comes by push.
func TestASilenceAlertThatIsntAnsweredComesByPush(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{Answer: 200 * ms}, quick(relay.URL, 10*ms))
	jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	l.registerRelay(jordan, "jordan-notify", "")
	start := l.clk.Now()
	if r := l.putWatch(jordan, maya, grant(maya, l.cid, jordan.account, 15, start, start+1440*minute)); r.code != http.StatusNoContent {
		t.Fatal(r.code)
	}
	l.open(jordan, "") // nothing reads it from here on
	l.checksUntil(start + 17*minute)
	time.Sleep(500 * ms)
	if n := len(relay.to("jordan-notify")); n != 0 {
		t.Fatalf("%d pushes before the next check", n)
	}
	l.checksUntil(start + 18*minute)
	eventually(t, "the alert by push", func() bool { return len(relay.to("jordan-notify")) == 1 })
}

// A watched phone whose stream looks open is asked to answer before its silence is reported, and
// woken if it doesn't.
func TestAWatchedPhoneThatDoesntAnswerIsWoken(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{Answer: 200 * ms}, quick(relay.URL, 10*ms))
	jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	l.registerRelay(maya, "maya-notify", "maya-locate")
	start := l.clk.Now()
	if r := l.putWatch(jordan, maya, grant(maya, l.cid, jordan.account, 15, start, start+1440*minute)); r.code != http.StatusNoContent {
		t.Fatal(r.code)
	}
	l.open(maya, "")
	l.checksUntil(start + 15*minute)
	eventually(t, "a location push", func() bool { return len(relay.to("maya-locate")) == 1 })
}

// hear has the server store a circle envelope that the device sends now.
func (l *live) hear(d *device, seq uint64) {
	l.t.Helper()
	st := l.state()
	var to [][]byte
	for _, r := range st.ReceivingDevices(func(r *memberlog.Device) bool { return bytes.Equal(r.ID, d.id) }) {
		to = append(to, r.ID)
	}
	l.post(signedEnvelope(d, 1, l.cid, seq, l.clk.Now(), 3600, st.Head, to, 200))
}

// The time the server was away is nobody's silence: after it, a phone has the rest of its time and
// at least ten minutes, and is woken again before anybody is told. A phone that was heard, a watch
// made afterwards and a silence that was already reported are no exceptions.
func TestTheServersOwnAbsenceIsNoSilence(t *testing.T) {
	relay := newMoodyRelay(t)
	l := newLive(t, generous, api.StreamTimes{}, quick(relay.URL, 10*ms))
	jordan, alex, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "alex/phone"), byLabel(l.devs, "maya/phone")
	l.registerRelay(jordan, "jordan-notify", "")
	l.registerRelay(alex, "alex-notify", "")
	l.registerRelay(maya, "maya-notify", "maya-locate")
	start := l.clk.Now()
	watch := func(by *device, after uint16) {
		t.Helper()
		now := l.clk.Now()
		if r := l.putWatch(by, maya, grant(maya, l.cid, by.account, after, now, now+1440*minute)); r.code != http.StatusNoContent {
			t.Fatal(r.code)
		}
	}
	counts := func(at uint64) (woken, jordans, alexs int) {
		t.Helper()
		l.checksUntil(at)
		if !l.srv.FlushPushes(5 * time.Second) {
			t.Fatal("pushes still in flight")
		}
		return len(relay.to("maya-locate")), len(relay.to("jordan-notify")), len(relay.to("alex-notify"))
	}
	watch(jordan, 60)
	l.post(envelopesFrom(t, maya)[0]) // heard at the start
	if w, j, _ := counts(start + 61*minute); w != 1 || j != 0 {
		t.Fatalf("%d wake-ups and %d alerts before the server stops", w, j)
	}
	// It stops for three hours, just before it would have told Jordan.
	back := start + 241*minute
	l.clk.Set(back)
	watch(alex, 30) // the first call the server takes, before its first check
	l.checksUntil(back)
	if w, j, a := counts(back + 9*minute); w != 1 || j != 0 || a != 0 {
		t.Fatalf("9 minutes after the server is back: %d wake-ups, %d and %d alerts", w, j, a)
	}
	if w, j, a := counts(back + 11*minute); w < 2 || j != 0 || a != 0 {
		t.Fatalf("11 minutes after: %d wake-ups, %d and %d alerts", w, j, a)
	}
	if _, j, a := counts(back + 12*minute); j != 1 || a != 1 {
		t.Fatalf("12 minutes after, with nothing heard: %d and %d alerts", j, a)
	}
	// Away again: a silence that was reported isn't reported again.
	l.clk.Advance(60 * minute)
	l.checksUntil(l.clk.Now())
	if _, j, a := counts(l.clk.Now() + 30*minute); j != 1 || a != 1 {
		t.Errorf("after a second absence: %d and %d alerts", j, a)
	}
	// Heard, then away for a part of the time only: what had passed counts on.
	l.hear(maya, 9000)
	heard := l.clk.Now()
	counts(heard + 30*minute)
	l.clk.Advance(100 * minute)
	l.checksUntil(l.clk.Now())
	if _, j, _ := counts(heard + 100*minute + 61*minute); j != 1 {
		t.Errorf("%d alerts to Jordan before the hour that the server was there", j)
	}
	if _, j, _ := counts(heard + 100*minute + 62*minute); j != 2 {
		t.Errorf("%d alerts to Jordan after an hour that the server was there, want 2", j)
	}
}
