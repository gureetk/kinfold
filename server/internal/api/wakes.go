// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
)

// Wake-ups that have to arrive (API.md §7, §12). A push service may be down or busy when an alert
// comes, and a phone may be gone while its stream still looks open. So an alert push that couldn't
// be delivered is tried again a few times over the next minutes, and one that went out on a stream
// is followed by a ping: a phone that doesn't answer it gets a push instead.
//
// Nothing of the message is kept for this. What waits is which device to wake, in memory only, so
// that the database holds no record of who was sent what; a restart forgets it. A later try is a
// plain wake-up, made anew: a phone uses a push for 10 minutes only (PROTOCOL.md §14.2), and what
// the push is about waits in the inbox or with the invite.

// pushTries are how long after each failed try of an alert push the next one comes.
var pushTries = []time.Duration{2 * time.Second, 10 * time.Second, time.Minute, 3 * time.Minute, 5 * time.Minute}

// maxRetryAfter is the longest a push service may ask to be left alone before the server gives
// up on the alert.
const maxRetryAfter = time.Hour

// pushLater is a push that couldn't be delivered now but might be later: the push service is out
// of reach, busy or failing. after is how long it asked to be left alone, 0 if it didn't say.
type pushLater struct {
	err   error
	after time.Duration
}

func (e *pushLater) Error() string { return e.err.Error() }
func (e *pushLater) Unwrap() error { return e.err }

// busy says whether an HTTP status is a push service failing, or asking for time, rather than
// refusing the push.
func busy(status int) bool {
	return status >= 500 || status == http.StatusTooManyRequests || status == http.StatusRequestTimeout
}

// retryAfter reads a Retry-After header, in seconds or as a date (RFC 9110 §10.2.3); 0 if there is
// none to go by.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := h.Get("Retry-After")
	if n, err := strconv.ParseUint(v, 10, 31); err == nil {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

// What a wake-up is for.
const (
	forInbox = "inbox" // an alert in the inbox: needless once the phone has fetched that
	forJoin  = "join"  // a join request: needless once the phone has read the invite's requests
	forNow   = "now"   // a live view, or a position before a silence alert: of no use minutes later
)

// A wakeUp is a device to wake for something that waits for it.
type wakeUp struct {
	device, account []byte // the device, and the account the circle's log gives it
	circle          []byte // it is woken only while it is an active device of this circle
	about           string // forInbox, forJoin or forNow
	// delivery is how the push goes, and fallback how where the registration can't take that.
	delivery, fallback uint8
	// uncounted: a location push isn't held to the device's hourly budget, though it counts.
	uncounted bool

	tries int         // failed tries so far; guarded by wakeUps.mu
	timer *time.Timer // the next one, while it waits; guarded by wakeUps.mu
}

func (u *wakeUp) key() string { return u.about + "/" + string(u.device) }

// wakeUps are the alert pushes on their way: at most one per device and kind of thing. A newer
// one takes the place of the one before, since one wake-up is enough for all that waits.
type wakeUps struct {
	mu sync.Mutex
	by map[string]*wakeUp
}

func newWakeUps() *wakeUps { return &wakeUps{by: map[string]*wakeUp{}} }

// start puts u in place of the wake-up before it.
func (w *wakeUps) start(u *wakeUp) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if old := w.by[u.key()]; old != nil && old != u && old.timer != nil {
		old.timer.Stop()
	}
	w.by[u.key()] = u
}

// wanted says whether u is still to be delivered: no newer one has taken its place, and the
// device hasn't come by itself.
func (w *wakeUps) wanted(u *wakeUp) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.by[u.key()] == u
}

// end forgets u: delivered, or given up.
func (w *wakeUps) end(u *wakeUp) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.by[u.key()] == u {
		delete(w.by, u.key())
	}
}

// came forgets the wake-up of a device that came for what it was about by itself.
func (w *wakeUps) came(device []byte, about ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, a := range about {
		k := a + "/" + string(device)
		if u := w.by[k]; u != nil {
			if u.timer != nil {
				u.timer.Stop()
			}
			delete(w.by, k)
		}
	}
}

// again runs try after the wait that follows u's failed tries, or after longer if the push service
// asked for that. It says false when u isn't to be tried again.
func (w *wakeUps) again(u *wakeUp, tries []time.Duration, longer time.Duration, try func()) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.by[u.key()] != u {
		return true // somebody else's business now
	}
	if u.tries >= len(tries) || longer > maxRetryAfter {
		delete(w.by, u.key())
		return false
	}
	u.timer = time.AfterFunc(max(tries[u.tries], longer), try)
	u.tries++
	return true
}

// wakeAnswered is told how a push for u went.
func (s *Server) wakeAnswered(u *wakeUp, err error) {
	var later *pushLater
	if !errors.As(err, &later) {
		s.wakes.end(u) // delivered, or refused for good
		return
	}
	if !s.wakes.again(u, s.cfg.Push.Tries, later.after, func() { s.background(func() { s.wakeNow(u) }) }) {
		slog.Warn("an alert push was given up: the push service took none of the tries")
	}
}

// wakeNow sends u's device a plain wake-up, if it still needs one: it is in the circle, its
// account hasn't removed it, and it has a registration but no stream.
func (s *Server) wakeNow(u *wakeUp) {
	if !s.wakes.wanted(u) {
		return
	}
	now := s.cfg.Clock.Now()
	var j *pushJob
	err := s.cfg.Store.View(func(tx store.Tx) error {
		c, err := tx.Circle(u.circle)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if d := c.State.Device(u.device); d == nil || !bytes.Equal(d.Account, u.account) {
			return nil
		}
		j, err = s.preparePush(tx, u.device, u.account, push.Wake, nil, u.delivery, u.fallback, now)
		return err
	})
	if err != nil {
		slog.Warn("a push couldn't be made", "err", err)
	}
	if j == nil {
		s.wakes.end(u)
		return
	}
	if j.delivery == push.Location {
		if u.uncounted {
			s.limiter.note(locateKey(u.device), hour, now)
		} else if ok, _ := s.limiter.allow(locateKey(u.device), s.limits().WakeLocateDevice, hour, now); !ok {
			s.wakes.end(u)
			return
		}
	}
	s.sendWake(j, u)
}

// sendWake sends a push for u, which is tried again if it can't be delivered, unless what it is
// for can't wait.
func (s *Server) sendWake(j *pushJob, u *wakeUp) {
	if u.about == forNow {
		s.wakes.end(u)
	} else {
		s.wakes.start(u)
		j.done = func(err error) { s.wakeAnswered(u, err) }
	}
	s.send(j)
}

// unlessAnswered is what to do when something that u is about went out on the device's stream:
// nothing once the device has answered after it, and a push if it doesn't.
func (s *Server) unlessAnswered(u *wakeUp) func(bool) {
	return func(arrived bool) {
		if !arrived {
			s.wakes.start(u)
			s.background(func() { s.wakeNow(u) })
		}
	}
}
