// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/gureetk/kinfold/server/internal/envelope"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// heads and seen let the protocol checks read the store. A store error is kept and
// returned once the check is done.
type heads struct {
	tx     store.Tx
	circle []byte
	err    error
}

func (h *heads) SeqOf(hash []byte) (int64, bool) {
	s, ok, err := h.tx.SeqOf(h.circle, hash)
	if err != nil {
		h.err = err
	}
	return s, ok
}

type seen struct {
	tx     store.Tx
	circle []byte
	rec    store.SeenRecord
	err    error
}

func (s *seen) Digest(sender []byte, seq uint64) ([32]byte, bool) {
	r, ok, err := s.tx.Seen(s.circle, sender, seq)
	if err != nil {
		s.err = err
	}
	s.rec = r
	return r.Digest, ok
}

// wakeRecipients prepares what Kinfold-Wake asks for (API.md §7, §12), for the active devices
// of the circle among the recipients: wakes, the wake-up of each, by device; and jobs, a push for
// each that has no stream open: a records push when the delivery record fits in one, otherwise a
// wake push. Each record carries that recipient's copy of the upload, env, which passed
// envelope.Check against st, the state of circle. Wake-ups have their own limits, which refuse
// the upload past them.
func (s *Server) wakeRecipients(q *request, tx store.Tx, circle []byte, st *memberlog.State, wake string, env *envelope.Envelope) (
	wakes map[string]*wakeUp, jobs []*pushJob, err error) {
	recipients := env.RecipientIDs()
	if wake == "" {
		return nil, nil, nil
	}
	l := s.limits()
	if wake == "notify" {
		if ok, wait := s.limiter.allow(notifyKey(q.dev.ID), l.WakeNotify, hour, q.now); !ok {
			return nil, nil, rateLimited(wait)
		}
	} else {
		for _, r := range recipients {
			if ok, wait := s.limiter.allow("wake/locate/"+string(q.dev.ID)+"/"+string(r), l.WakeLocate, hour, q.now); !ok {
				return nil, nil, rateLimited(wait)
			}
		}
	}
	delivery, about := uint8(push.Alert), forInbox
	if wake == "locate" {
		delivery, about = push.Location, forNow
	}
	wakes = map[string]*wakeUp{}
	for i, r := range recipients {
		// A records push when the record, u32 length ‖ u64 received_at ‖ copy, fits in one: worked
		// out from the sizes, so that a copy is cut only when it goes.
		ptype, body := uint8(push.Wake), []byte(nil)
		if 4+8+env.End+len(env.Body(i)) <= push.MaxBody {
			c := wire.Concat(env.Raw[:env.End], env.Body(i))
			ptype, body = push.Records, push.RecordsBody([][]byte{push.Record(q.now, c)})
		}
		d := st.Device(r)
		if d == nil {
			continue
		}
		u := &wakeUp{device: r, account: d.Account, circle: circle, about: about, delivery: delivery, fallback: push.Alert}
		wakes[string(r)] = u
		j, err := s.preparePush(tx, r, d.Account, ptype, body, delivery, push.Alert, q.now)
		if err != nil {
			return nil, nil, err
		}
		// An iPhone takes only so many location pushes a day, so each device has a budget of
		// its own, whoever asks. A recipient on its stream, or without a location route,
		// needs none of it. The recipient's own account may spend at most half of it, so
		// that its other devices can't leave a guardian without any.
		if j != nil && j.delivery == push.Location {
			if bytes.Equal(j.account, q.dev.Account) {
				if ok, wait := s.limiter.allow(locateOwnKey(r), l.WakeLocateDevice/2, hour, q.now); !ok {
					return nil, nil, rateLimited(wait)
				}
			}
			if ok, wait := s.limiter.allow(locateKey(r), l.WakeLocateDevice, hour, q.now); !ok {
				return nil, nil, rateLimited(wait)
			}
		}
		jobs = append(jobs, j)
	}
	return wakes, jobs, nil
}

// notifyKey counts the wake-ups a device asks for that aren't for a position, for wake_notify
// (API.md §3).
func notifyKey(device []byte) string { return "wake/notify/" + string(device) }

// locateKey counts the location pushes sent to a device, for wake_locate_device (API.md §3).
func locateKey(device []byte) string { return "wake/locate-device/" + string(device) }

// locateOwnKey counts the part of that budget spent by the device's own account.
func locateOwnKey(device []byte) string { return "wake/locate-own/" + string(device) }

// postEnvelope is POST /v1/circles/{id}/envelopes, with an optional Kinfold-Wake.
func (s *Server) postEnvelope(q *request) error {
	id, err := q.pathID("id")
	if err != nil {
		return err
	}
	wake := q.r.Header.Get("Kinfold-Wake")
	if wake != "" && wake != "notify" && wake != "locate" {
		return badRequest("Kinfold-Wake is notify or locate")
	}
	if err := s.signedIn(q, receiving); err != nil {
		return err
	}
	raw, err := q.body(envelope.MaxUpload)
	if err != nil {
		return err
	}
	receivedAt, err := s.storeEnvelope(q, id, wake, raw)
	if err != nil {
		return err
	}
	writeJSON(q.w, http.StatusCreated, map[string]any{"received_at": receivedAt})
	return nil
}

// storeEnvelope checks an upload from the session's device and stores it for circle id, with
// the wake-up asked for: the upload call, and the stream's post message (API.md §7). It
// answers when the upload was received, the first time it was posted. The server keeps the
// whole upload and cuts each recipient's copy from it when it delivers (envelope.CopyFor).
func (s *Server) storeEnvelope(q *request, id []byte, wake string, raw []byte) (uint64, error) {
	var receivedAt uint64
	err := s.update(q, func(tx store.Tx) error {
		if err := s.session(q, tx, receiving); err != nil {
			return err
		}
		c, err := s.activeCircle(q, tx, id)
		if err != nil {
			return err
		}
		toPresence := false
		if e, err := envelope.Parse(raw); err == nil {
			if !bytes.Equal(e.Sender, q.dev.ID) {
				return errForbidden
			}
			if e.End > envelope.MaxLen { // the upload is within its limit, but the envelope isn't (§3)
				return tooLarge()
			}
			if wake == "locate" && e.Kind != envelope.Direct {
				return badRequest("locate is for direct envelopes")
			}
			// A `presence` for Home Assistant never wakes anyone, so that its timing tells the
			// server no more than the upload it goes with (spec §7.5).
			if toPresence = envelope.ToPresence(c.State, e); toPresence && wake != "" {
				return badRequest("no Kinfold-Wake on an envelope to a presence device")
			}
		}
		// Every upload counts, refused or not: checking one costs signature verifications.
		// Envelopes to presence devices count apart, so that telling Home Assistant never holds
		// back an SOS (API.md §3).
		l := s.limits()
		if toPresence {
			if ok, wait := s.limiter.allow("presence/hour/"+string(q.dev.ID), l.PresencePerHour, hour, q.now); !ok {
				return rateLimited(wait)
			}
		} else {
			if ok, wait := s.limiter.allow("envelope/minute/"+string(q.dev.ID), l.EnvelopesPerMinute, minute, q.now); !ok {
				return rateLimited(wait)
			}
			// Past the hour's uploads an alert is still taken while the device has wake-ups left, so
			// that a phone that sent too many positions can still send an SOS. The limit of each
			// minute holds for it too.
			if ok, wait := s.limiter.allow("envelope/hour/"+string(q.dev.ID), l.EnvelopesPerHour, hour, q.now); !ok {
				if full, _ := s.limiter.full(notifyKey(q.dev.ID), l.WakeNotify, hour, q.now); wake != "notify" || full {
					return rateLimited(wait)
				}
			}
		}
		h, sn := &heads{tx: tx, circle: id}, &seen{tx: tx, circle: id}
		env, out, err := envelope.Check(c.State, h, sn, raw, q.now)
		if h.err != nil || sn.err != nil {
			return firstErr(h.err, sn.err)
		}
		if err != nil {
			if r, ok := err.(*envelope.Refused); ok {
				return refused(r.Reason, headOf(c.State))
			}
			return err
		}
		if out == envelope.Duplicate {
			receivedAt = sn.rec.ReceivedAt // posting twice is safe
			return nil
		}
		receivedAt = q.now
		recipients := env.RecipientIDs()
		wakes, jobs, err := s.wakeRecipients(q, tx, id, c.State, wake, env)
		if err != nil {
			return err
		}
		if _, err := tx.PutEnvelope(store.Envelope{Circle: id, Sender: env.Sender, Account: q.dev.Account, Recipients: recipients,
			ReceivedAt: q.now, ExpiresAt: q.now + uint64(env.TTL)*second, Raw: raw}); err != nil {
			return err
		}
		q.afterCommit(func() {
			s.tellRecords(recipients, wakes)
			for _, j := range jobs {
				if j != nil {
					s.sendWake(j, wakes[string(j.reg.Device)])
				}
			}
		})
		if env.Kind == envelope.Circle { // a circle envelope, and nothing else, resets its sender's watches
			if err := tx.Heard(id, env.Sender, q.now); err != nil {
				return err
			}
		}
		return tx.PutSeen(id, env.Sender, env.Seq, store.SeenRecord{Digest: sha256.Sum256(raw), ReceivedAt: q.now,
			KeepUntil: env.SentAt + SeenKeep})
	})
	return receivedAt, err
}

// deliveryCopy is the copy of a stored upload that the device gets (spec §7.1). Every stored
// upload passed envelope.Check and the inbox lists only those that name the device, so nil means
// something stored that can't be delivered; it is logged and skipped.
func deliveryCopy(e store.Envelope, device []byte) []byte {
	c := envelope.CopyFor(e.Raw, device)
	if c == nil {
		slog.Warn("a stored envelope has no copy for a device it lists; it was skipped", "seq", e.Seq)
	}
	return c
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// inbox is GET /v1/inbox?since=&limit=: delivery records, u64 received_at ‖ copy, the
// envelope with this device's own wrap body, for the circles in which the device is still an
// active receiving device.
func (s *Server) inbox(q *request) error {
	since, err := cursorParam(q)
	if err != nil {
		return err
	}
	limit := maxInboxPage
	if v := q.r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return badRequest("bad limit")
		}
		limit = min(n, maxInboxPage)
	}
	var envs []store.Envelope
	var more bool
	err = s.cfg.Store.View(func(tx store.Tx) error {
		if err := s.session(q, tx, receivingOrHA); err != nil {
			return err
		}
		circles, err := activeCircles(tx, q.dev)
		if err != nil {
			return err
		}
		envs, more, err = tx.Inbox(q.dev.ID, circles, since, limit, maxPageBytes, q.now)
		return err
	})
	if err != nil {
		return err
	}
	s.wakes.came(q.dev.ID, forInbox)
	var out []byte
	cursor := since
	for _, e := range envs {
		if c := deliveryCopy(e, q.dev.ID); c != nil {
			out = wire.AppendFrame(out, wire.Concat(wire.U64(e.ReceivedAt), c))
		}
		cursor = e.Seq
	}
	q.w.Header().Set("Kinfold-Cursor", cursorText(cursor))
	if more {
		q.w.Header().Set("Kinfold-More", "1")
	}
	writeBytes(q.w, http.StatusOK, out)
	return nil
}
