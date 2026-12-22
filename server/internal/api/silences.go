// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// The silence check (API.md §8), and getting its alerts to the watcher's phones. No inbox holds a
// silence alert, so the server keeps at it until each phone has been told: a push service took
// the alert, or the phone's stream answered after it. A watch keeps who has been told, and the
// check tries the others again while the device is still silent. A phone that opens a stream gets
// at once what it hasn't been told.

const (
	// WakeWait is how long the server waits, after waking a silent device, before it alerts
	// the watcher (API.md §8).
	WakeWait = 2 * minute
	// awayAfter is how long after the last check the server takes itself to have been away:
	// stopped, paused with its machine, or without a synchronized clock. No device could reach
	// it meanwhile, so that time is nobody's silence.
	awayAfter = 5 * minute
	// backGrace is how long, once the server is back, every watched device has at the least to
	// be heard: the phones come back over some minutes, not all at once.
	backGrace = 10 * minute
	// maxSilenceWait is the longest wait between two tries of a silence alert.
	maxSilenceWait = 60 * minute
)

// CheckSilences is the silence check of API.md §8, which the server runs every minute. It
// ends watches whose grant has run out, and wakes, then reports, devices that have gone
// quiet: once per silence. A run reports at most one silence to each watching account, so
// that its phones have one alert each in flight at most; a second silence that falls due
// in the same run is reported by the next. It runs only while the clock is synchronized: by one
// that runs ahead, every watched device would have gone quiet.
func (s *Server) CheckSilences() error {
	if !s.cfg.Clock.Synced() {
		return nil
	}
	now := s.cfg.Clock.Now()
	q := &request{now: now}
	return s.update(q, func(tx store.Tx) error {
		last, back, err := s.sinceLastCheck(tx, now)
		if err != nil {
			return err
		}
		ws, err := tx.Watches()
		if err != nil {
			return err
		}
		run := &silenceRun{s: s, q: q, tx: tx, states: map[string]*memberlog.State{}, reported: map[string]bool{}, untold: map[string]bool{}}
		for _, w := range ws {
			if back {
				if moved := afterAway(w, last, now); moved.Since != w.Since || moved.WokeAt != w.WokeAt {
					w = moved
					if err := tx.PutWatch(w); err != nil {
						return err
					}
				}
			}
			if err := run.check(w); err != nil {
				return err
			}
		}
		q.afterCommit(func() { s.silences.keep(run.untold) })
		return nil
	})
}

// sinceLastCheck notes that the check runs now. It returns when it ran last, 0 if never, and
// whether the server has only just come back.
func (s *Server) sinceLastCheck(tx store.Tx, now uint64) (last uint64, back bool, err error) {
	st, err := tx.Settings()
	if err != nil {
		return 0, false, err
	}
	last = st.SilencesAt
	st.SilencesAt = now
	back = last == 0 || (now > last && now-last > awayAfter)
	if back {
		s.silences.back.Store(now)
	}
	return last, back, tx.PutSettings(st)
}

// afterAway is a watch once the server is back, at now, after its last check at last: the time in
// between doesn't count, the device has at least backGrace to be heard, and it is woken again
// before its silence is reported.
func afterAway(w store.Watch, last, now uint64) store.Watch {
	if w.Revoked || w.Alerted {
		return w
	}
	if last != 0 && w.Since < last {
		w.Since += now - last
	}
	w.Since, w.WokeAt = max(w.Since, countFrom(now, w.AfterMin)), 0
	return w
}

// countFrom is the earliest a silence may count from once the server has come back at back.
func countFrom(back uint64, afterMin uint16) uint64 {
	return back + backGrace - uint64(afterMin)*minute // a grant names 15 minutes or more
}

// silenceRun is one run of the check.
type silenceRun struct {
	s  *Server
	q  *request
	tx store.Tx
	// states are the circles' states, read when a watch in one has something to send.
	states map[string]*memberlog.State
	// reported are the accounts that have an alert on its way in this run.
	reported map[string]bool
	// untold are the alerts that some phone still hasn't had, by silenceKey.
	untold map[string]bool
}

func (r *silenceRun) stateOf(circle []byte) (*memberlog.State, error) {
	if st := r.states[string(circle)]; st != nil {
		return st, nil
	}
	st := memberlog.New() // a circle that has gone has nobody to tell
	c, err := r.tx.Circle(circle)
	if err == nil {
		st = c.State
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	r.states[string(circle)] = st
	return st, nil
}

// check moves one watch on.
func (r *silenceRun) check(w store.Watch) error {
	now := r.q.now
	switch {
	case w.Revoked:
		return nil
	case now >= w.NotAfter:
		if err := dropWatch(r.tx, w, now); err != nil {
			return err
		}
		st, err := r.stateOf(w.Circle)
		if err != nil {
			return err
		}
		return r.s.tellWatchEnded(r.q, r.tx, st, w, "expired")
	case w.Alerted:
		return r.report(w)
	case now < w.Since || now-w.Since < uint64(w.AfterMin)*minute:
		return nil
	case w.WokeAt == 0:
		return r.wake(w)
	case now < w.WokeAt || now-w.WokeAt < WakeWait:
		return nil
	}
	return r.report(w)
}

// wake wakes the watched device before its silence is reported: by a location push where it can
// take one, otherwise a background one. A device on its stream is asked to answer instead, and
// woken if it doesn't.
func (r *silenceRun) wake(w store.Watch) error {
	st, err := r.stateOf(w.Circle)
	if err != nil {
		return err
	}
	if d := st.Device(w.Device); d != nil {
		u := &wakeUp{device: w.Device, account: d.Account, circle: w.Circle, about: forNow, delivery: push.Location,
			fallback: push.Background, uncounted: true}
		j, err := r.s.preparePush(r.tx, w.Device, d.Account, push.Wake, nil, u.delivery, u.fallback, r.q.now)
		if err != nil {
			return err
		}
		// It comes out of the device's budget of location pushes, but is never refused: it is
		// what keeps a silence alert from going off by mistake.
		if j != nil && j.delivery == push.Location {
			r.s.limiter.note(locateKey(w.Device), hour, r.q.now)
		}
		r.q.afterCommit(func() {
			if on := r.s.streams.of(w.Device); on != nil {
				on.look(false, r.s.unlessAnswered(u))
			} else if j != nil {
				r.s.sendWake(j, u)
			}
		})
	}
	w.WokeAt = r.q.now
	return r.tx.PutWatch(w)
}

// report tells the watcher's phones of a silence: all of them the first time, and later those
// that haven't been told, each after its own wait.
func (r *silenceRun) report(w store.Watch) error {
	// Only the watcher's phones that are in the watch's circle: a phone the family took out
	// mustn't learn who went quiet, and when.
	st, err := r.stateOf(w.Circle)
	if err != nil {
		return err
	}
	devs, err := watcherPhones(r.tx, st, w)
	if err != nil {
		return err
	}
	devs = slices.DeleteFunc(devs, func(d store.Device) bool { return toldOf(w, d.ID) })
	for _, d := range devs {
		r.untold[silenceKey(w, d.ID)] = true
	}
	if r.reported[string(w.Watcher)] {
		return nil // the next run's
	}
	if !w.Alerted {
		w.Alerted = true
		if err := r.tx.PutWatch(w); err != nil {
			return err
		}
	}
	if len(devs) == 0 {
		return nil
	}
	body, err := silenceBody(r.tx, w)
	if err != nil {
		return err
	}
	for _, d := range devs {
		if !r.s.silences.due(silenceKey(w, d.ID), r.q.now) {
			continue
		}
		j, err := r.s.preparePush(r.tx, d.ID, d.Account, push.Silence, body, push.Alert, push.Alert, r.q.now)
		if err != nil {
			return err
		}
		if j != nil || r.s.streams.of(d.ID) != nil {
			r.reported[string(w.Watcher)] = true
		}
		r.q.afterCommit(func() { r.s.tellSilence(w, d.ID, body, j) })
	}
	return nil
}

// silenceBody is the body of the alert about a watch's silence.
func silenceBody(tx store.Tx, w store.Watch) ([]byte, error) {
	last, _, err := tx.LastHeard(w.Circle, w.Device)
	return push.SilenceBody(w.Circle, w.Device, last), err
}

// tellSilence sends one of the watcher's phones the alert: on its stream, or else as the push j,
// which is nil for a phone that no push can reach now.
func (s *Server) tellSilence(w store.Watch, device, body []byte, j *pushJob) {
	now := s.cfg.Clock.Now()
	if !s.silences.claim(silenceKey(w, device), now) {
		return // on its way already: the phone has just opened a stream
	}
	st := s.streams.of(device)
	switch {
	case st != nil:
		p, err := push.Build(s.cfg.Key, device, push.Silence, now, body)
		if err != nil {
			s.silenceSent(w, device, false)
			return
		}
		st.queue(pushMessage(p), func(arrived bool) { s.silenceSent(w, device, arrived) })
	case j != nil:
		j.done = func(err error) { s.silenceSent(w, device, err == nil) }
		s.send(j)
	default:
		s.silenceSent(w, device, false)
	}
}

// silenceSent notes how telling a phone of a silence went. A phone that was told isn't told of
// that silence again.
func (s *Server) silenceSent(w store.Watch, device []byte, told bool) {
	if told {
		err := s.cfg.Store.Update(func(tx store.Tx) error {
			cur, err := tx.Watch(w.Circle, w.Device, w.Watcher)
			if errors.Is(err, store.ErrNotFound) || (err == nil && (!cur.Alerted || cur.Since != w.Since || toldOf(cur, device))) {
				return nil // it has ended, or the device has been heard since
			} else if err != nil {
				return err
			}
			cur.Told = append(slices.Clone(cur.Told), device)
			return tx.PutWatch(cur)
		})
		if err != nil {
			slog.Warn("a silence alert that was delivered couldn't be noted; it may come again", "err", err)
			told = false
		}
	}
	s.silences.answered(silenceKey(w, device), told)
}

// sendSilences sends a phone whose stream opens the alerts it hasn't had, for every silence that
// is still on, and asks it to answer after them.
func (s *Server) sendSilences(ctx context.Context, st *stream, write func([]byte) error) error {
	if !allowed(st.dev.Kind, phone) {
		return nil
	}
	type alert struct {
		w    store.Watch
		body []byte
	}
	var alerts []alert
	now := s.cfg.Clock.Now()
	if err := s.cfg.Store.View(func(tx store.Tx) error {
		circles, err := activeCircles(tx, st.dev)
		if err != nil {
			return err
		}
		for _, c := range circles {
			ws, err := tx.WatchesIn(c)
			if err != nil {
				return err
			}
			for _, w := range ws {
				if !w.Alerted || w.Revoked || now >= w.NotAfter || !bytes.Equal(w.Watcher, st.dev.Account) || toldOf(w, st.dev.ID) {
					continue
				}
				body, err := silenceBody(tx, w)
				if err != nil {
					return err
				}
				alerts = append(alerts, alert{w, body})
			}
		}
		return nil
	}); err != nil {
		return err
	}
	var arrived []func(bool)
	var failed error
	for _, a := range alerts {
		if !s.silences.claimNow(silenceKey(a.w, st.dev.ID), now) {
			continue // a push of it is on its way
		}
		arrived = append(arrived, func(ok bool) { s.silenceSent(a.w, st.dev.ID, ok) })
		p, err := push.Build(s.cfg.Key, st.dev.ID, push.Silence, now, a.body)
		if err == nil {
			err = write(pushMessage(p))
		}
		if err != nil {
			failed = err
			break
		}
	}
	s.confirm(ctx, st, arrived)
	return failed
}

// toldOf says whether a phone of the watcher has been told of the watch's silence.
func toldOf(w store.Watch, device []byte) bool {
	return slices.ContainsFunc(w.Told, func(id []byte) bool { return bytes.Equal(id, device) })
}

// silenceKey names one alert: a watch, the silence it is about and the phone to tell.
func silenceKey(w store.Watch, device []byte) string {
	return string(wire.Concat(w.Circle, w.Device, w.Watcher, device, wire.U64(w.Since)))
}

// silences are the alerts being told, in memory: which are on their way, and when the others may
// be tried again.
type silences struct {
	back atomic.Uint64 // when the server last came back (sinceLastCheck), 0 if it doesn't know

	mu sync.Mutex
	by map[string]*silenceTry
}

type silenceTry struct {
	onWay bool
	tries int
	at    uint64 // when the last try began
}

func newSilences() *silences { return &silences{by: map[string]*silenceTry{}} }

// wait is how long after a try the next may come: a minute, then twice as long each time.
func (t *silenceTry) wait() uint64 {
	return min(uint64(minute)<<min(t.tries-1, 10), maxSilenceWait)
}

func (t *silenceTry) due(now uint64) bool {
	return !t.onWay && (t.tries == 0 || now < t.at || now-t.at >= t.wait())
}

// due says whether an alert may be tried now.
func (l *silences) due(key string, now uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.by[key]
	return t == nil || t.due(now)
}

// claim takes an alert that is due, to try it. Whoever claims it calls answered.
func (l *silences) claim(key string, now uint64) bool { return l.take(key, now, false) }

// claimNow takes an alert that isn't on its way, due or not.
func (l *silences) claimNow(key string, now uint64) bool { return l.take(key, now, true) }

func (l *silences) take(key string, now uint64, early bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.by[key]
	if t == nil {
		t = &silenceTry{}
		l.by[key] = t
	}
	if t.onWay || (!early && !t.due(now)) {
		return false
	}
	t.onWay, t.at = true, now
	t.tries++
	return true
}

// answered ends a try. One that failed waits for a later run.
func (l *silences) answered(key string, told bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if told {
		delete(l.by, key)
	} else if t := l.by[key]; t != nil {
		t.onWay = false
	}
}

// keep forgets the alerts that nobody is waiting for any more: all but those in untold and those
// on their way.
func (l *silences) keep(untold map[string]bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, t := range l.by {
		if !untold[k] && !t.onWay {
			delete(l.by, k)
		}
	}
}
