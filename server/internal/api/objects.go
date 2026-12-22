// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"errors"
	"net/http"
	"strconv"

	"github.com/gureetk/kinfold/server/internal/object"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// Each account's share of a circle's stored objects (API.md §3, §17).
const (
	ShareObjects = 4096
	ShareBytes   = 4 << 20
)

const maxObjectPage = 256

// OrphanLife is how long the server keeps an object whose latest revision a device wrote
// that has stopped being a receiving device (API.md §15).
const OrphanLife = 30 * day

func (s *Server) putObject(q *request) error    { return s.writeObject(q, false) }
func (s *Server) repairObject(q *request) error { return s.writeObject(q, true) }

// writeObject is PUT /v1/circles/{id}/objects/{object_id} and, in repair mode, its repair
// path (API.md §17).
func (s *Server) writeObject(q *request, repairPath bool) error {
	id, err := q.pathID("id")
	if err != nil {
		return err
	}
	oid, err := q.pathID("object_id")
	if err != nil {
		return err
	}
	if err := s.signedIn(q, phone); err != nil {
		return err
	}
	raw, err := q.body(object.MaxLen)
	if err != nil {
		return err
	}
	var rev uint64
	err = s.update(q, func(tx store.Tx) error {
		if err := s.session(q, tx, phone); err != nil {
			return err
		}
		c, err := s.activeCircle(q, tx, id)
		if err != nil {
			return err
		}
		st, err := tx.Settings()
		if err != nil {
			return err
		}
		switch repair := repairing(st, q.now); {
		case repairPath && !repair:
			return errNotFound
		case !repairPath && repair:
			return &apiError{status: http.StatusServiceUnavailable, code: "repair_mode", msg: "the server is in repair mode"}
		}
		if o, err := object.Parse(raw); err == nil {
			if !bytes.Equal(o.ID, oid) {
				return badRequest("the object's ID isn't the path's")
			}
			// On the normal path the author is the session's device. On the repair path any
			// phone or tablet puts back what the server lost, whoever wrote it.
			if !repairPath && !bytes.Equal(o.Author, q.dev.ID) {
				return errForbidden
			}
		}
		// Every upload counts against the device, refused or not: checking one costs a
		// signature verification. The circle's budget counts only what is stored, so that
		// refused junk from one device can't use it up for the whole family.
		l := s.limits()
		if ok, wait := s.limiter.allow("object/device/"+string(q.dev.ID), l.ObjectsPerDevice, hour, q.now); !ok {
			return rateLimited(wait)
		}
		if full, wait := s.limiter.full("object/circle/"+string(id), l.ObjectsPerCircle, day, q.now); full {
			return rateLimited(wait)
		}
		held, err := tx.Object(id, oid)
		exists := err == nil
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		h := &heads{tx: tx, circle: id}
		o, out, err := object.Check(c.State, h, object.Held{Rev: held.Rev, Raw: held.Raw}, raw, repairPath)
		if h.err != nil {
			return h.err
		}
		var r *object.Refused
		switch {
		case errors.As(err, &r) && r.Reason == "stale_rev":
			return &apiError{status: http.StatusConflict, code: "stale_rev", msg: "the server holds another revision",
				extra: map[string]any{"rev": held.Rev}}
		case errors.As(err, &r):
			return refused(r.Reason, headOf(c.State))
		case err != nil:
			return err
		}
		rev = o.Rev
		if out == object.Duplicate { // a retry after a lost reply
			return nil
		}
		// The owner stays while it is a member; otherwise the object passes to the account
		// of the revision's author.
		owner := c.State.Device(o.Author).Account
		ownerStays := exists && c.State.Member(held.Owner) != nil
		if ownerStays {
			owner = held.Owner
		}
		if err := checkShare(tx, len(c.State.Members), id, owner, held, exists, ownerStays, len(raw), repairPath); err != nil {
			return err
		}
		if _, err := tx.PutObject(store.Object{Circle: id, ID: oid, Rev: o.Rev, Raw: raw, Owner: owner, Author: o.Author},
			q.now); err != nil {
			return err
		}
		now := q.now
		q.afterCommit(func() { s.limiter.note("object/circle/"+string(id), day, now) })
		others := c.State.ReceivingDevices(nil)
		q.afterCommit(func() {
			ev := map[string]any{"type": "objects", "circle_id": b64(id)}
			for _, d := range others {
				if bytes.Equal(d.ID, q.dev.ID) {
					continue
				}
				// Only as the device the log names: a stream under another account isn't it.
				if st := s.streams.of(d.ID); st != nil && bytes.Equal(st.dev.Account, d.Account) {
					st.event(ev, nil)
				}
			}
		})
		return nil
	})
	if err != nil {
		return err
	}
	writeJSON(q.w, http.StatusOK, map[string]any{"rev": rev})
	return nil
}

// checkShare refuses a revision that would take its owner past their share of the circle,
// or, on the repair path, the circle past the shares of all its members (API.md §17). Only a
// revision that adds an object, or adds bytes, is refused.
func checkShare(tx store.Tx, members int, circle, owner []byte, held store.Object,
	exists, ownerStays bool, size int, repairPath bool) error {
	whose, maxN, maxB := owner, ShareObjects, ShareBytes
	if repairPath {
		whose, maxN, maxB = nil, ShareObjects*members, ShareBytes*members
	} else if exists && !ownerStays && held.Raw != nil && size <= len(held.Raw) {
		return nil // passing a departed owner's object on, no larger than it was
	}
	n, b, err := tx.ObjectUsage(circle, whose)
	if err != nil {
		return err
	}
	nAfter, bAfter := n+1, b+size
	if exists && held.Raw != nil && (whose == nil || bytes.Equal(held.Owner, owner)) {
		nAfter, bAfter = n, b-len(held.Raw)+size // a revision in place of one already counted
	}
	if (nAfter > maxN && nAfter > n) || (bAfter > maxB && bAfter > b) {
		return &apiError{status: http.StatusConflict, code: "too_many_objects", msg: "past the share of the circle's objects"}
	}
	return nil
}

// listObjects is GET /v1/circles/{id}/objects?since=&limit=: the latest revision of each
// object that changed after the cursor, one per frame (API.md §17).
func (s *Server) listObjects(q *request) error {
	id, err := q.pathID("id")
	if err != nil {
		return err
	}
	since, err := cursorParam(q)
	if err != nil {
		return err
	}
	limit := maxObjectPage
	if v := q.r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return badRequest("bad limit")
		}
		limit = min(n, maxObjectPage)
	}
	var objs []store.Object
	var more bool
	err = s.cfg.Store.View(func(tx store.Tx) error {
		if err := s.session(q, tx, receiving); err != nil {
			return err
		}
		if _, err := s.activeCircle(q, tx, id); err != nil {
			return err
		}
		objs, more, err = tx.Objects(id, since, limit, maxPageBytes)
		return err
	})
	if err != nil {
		return err
	}
	var out []byte
	cursor := since
	for _, o := range objs {
		out = wire.AppendFrame(out, o.Raw)
		cursor = o.Seq
	}
	q.w.Header().Set("Kinfold-Cursor", cursorText(cursor))
	if more {
		q.w.Header().Set("Kinfold-More", "1")
	}
	writeBytes(q.w, http.StatusOK, out)
	return nil
}

// getObject is GET /v1/circles/{id}/objects/{object_id}: its latest revision, unless the
// server has cleared it.
func (s *Server) getObject(q *request) error {
	id, err := q.pathID("id")
	if err != nil {
		return err
	}
	oid, err := q.pathID("object_id")
	if err != nil {
		return err
	}
	var raw []byte
	err = s.cfg.Store.View(func(tx store.Tx) error {
		if err := s.session(q, tx, receiving); err != nil {
			return err
		}
		if _, err := s.activeCircle(q, tx, id); err != nil {
			return err
		}
		o, err := tx.Object(id, oid)
		if errors.Is(err, store.ErrNotFound) || (err == nil && o.Raw == nil) {
			return errNotFound
		}
		raw = o.Raw
		return err
	})
	if err != nil {
		return err
	}
	writeBytes(q.w, http.StatusOK, raw)
	return nil
}
