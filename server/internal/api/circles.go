// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// activeIn returns the log's record of dev if dev is an active device of the circle: the log
// names it, under the account it is registered to. A device ID belongs to one account
// (API.md §5). The log says what a device may do in a circle and the registration says who
// logs in as it, so a device that the two give to different accounts is no device of the
// circle: whoever registered it is not whom the family's log admitted.
func activeIn(st *memberlog.State, dev store.Device) *memberlog.Device {
	if d := st.Device(dev.ID); d != nil && bytes.Equal(d.Account, dev.Account) {
		return d
	}
	return nil
}

// activeCircle returns the circle if the session's device is an active device of it at the
// server's current head (API.md §1). Everyone else gets the 404 of a circle that doesn't exist.
func (s *Server) activeCircle(q *request, tx store.Tx, id []byte) (store.Circle, error) {
	c, err := tx.Circle(id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && activeIn(c.State, q.dev) == nil) {
		return store.Circle{}, errNotFound
	}
	return c, err
}

// namedElsewhere says whether some circle's log names the device under an account other than
// the given one. While it does, the ID is that account's, registered or not: nobody else
// can take the ID of a device the server has cut off and be let in as the log names it, nor
// keep its own account from putting it back (API.md §5). It reads every circle, which a
// registration can afford and nothing more frequent should.
func namedElsewhere(tx store.Tx, device, account []byte) (bool, error) {
	circles, err := tx.Circles()
	if err != nil {
		return false, err
	}
	for _, c := range circles {
		if d := c.State.Device(device); d != nil && !bytes.Equal(d.Account, account) {
			return true, nil
		}
	}
	return false, nil
}

func headOf(st *memberlog.State) map[string]any {
	return map[string]any{"seq": st.Seq, "head": b64(st.Head)}
}

// refusedEntry maps a fatal entry onto the API: 409 when it was built on an old head,
// 422 otherwise. Both carry the circle's current seq and head.
func refusedEntry(err error, st *memberlog.State) error {
	var f *memberlog.Fatal
	if !errors.As(err, &f) {
		return err
	}
	if st == nil {
		return refused(f.Reason, nil)
	}
	if f.Reason == "bad_seq" || f.Reason == "bad_prev_hash" {
		return &apiError{status: http.StatusConflict, code: "conflict", msg: "the log has moved on", extra: headOf(st)}
	}
	return refused(f.Reason, headOf(st))
}

// countAppend counts an append against the device, refused or not, since checking one costs
// a signature verification. The circle's budget counts only entries the log takes (keptAppend),
// so that refused junk from one device can't use it up for the whole family; and it never
// holds back a removal or a rekey, by which the family ends what a device is doing.
func (s *Server) countAppend(q *request, circle []byte, typ uint8) error {
	l := s.limits()
	if ok, wait := s.limiter.allow("append/device/"+string(q.dev.ID), l.AppendsPerDevice, hour, q.now); !ok {
		return rateLimited(wait)
	}
	if circle != nil && typ != memberlog.RemoveMember && typ != memberlog.RemoveDevice && typ != memberlog.Rekey {
		if full, wait := s.limiter.full("append/circle/"+string(circle), l.AppendsPerCircle, day, q.now); full {
			return rateLimited(wait)
		}
	}
	return nil
}

// keptAppend counts an entry the log took against its circle's budget, once it is stored.
func (s *Server) keptAppend(q *request, circle []byte) {
	now := q.now
	q.afterCommit(func() { s.limiter.note("append/circle/"+string(circle), day, now) })
}

// createCircle is POST /v1/circles: a GENESIS entry.
func (s *Server) createCircle(q *request) error {
	if err := s.signedIn(q, phone); err != nil {
		return err
	}
	raw, err := q.body(memberlog.MaxEntry)
	if err != nil {
		return err
	}
	var cid []byte
	err = s.update(q, func(tx store.Tx) error {
		if err := s.session(q, tx, phone); err != nil {
			return err
		}
		st, err := tx.Settings()
		if err != nil {
			return err
		}
		repair := repairing(st, q.now)
		// Posting twice is safe: the same GENESIS again succeeds, however late, without
		// counting against the limits. Its hash is the circle ID.
		if e, err := memberlog.ParseEntry(raw); err == nil && (repair || bytes.Equal(e.Author, q.dev.ID)) {
			id := kcrypto.H("circle-id", raw)[:16]
			if have, err := tx.Entries(id, -1, 1, maxPageBytes); err == nil && len(have) == 1 && bytes.Equal(have[0], raw) {
				cid = id
				return nil
			}
		}
		if err := s.countAppend(q, nil, 0); err != nil {
			return err
		}
		// Each circle holds up to 512 MB of envelopes, so an account that could found any
		// number of them could fill the disk (API.md §3).
		if !repair {
			in, err := tx.CirclesOf(q.dev.Account)
			if err != nil {
				return err
			}
			if len(in) >= MaxCirclesPerAccount {
				return &apiError{status: http.StatusForbidden, code: "forbidden",
					msg: "an account in " + strconv.Itoa(MaxCirclesPerAccount) + " circles can't found another"}
			}
		}
		ns, e, err := memberlog.Append(memberlog.New(), raw, q.now, repair)
		if err != nil {
			return refusedEntry(err, nil)
		}
		// In repair mode the server takes back only circles it lost, made before then: a new
		// one waits for repair mode to end.
		if repair && memberlog.CheckRepaired(e.CreatedAt, st.RepairFrom) != nil {
			return &apiError{status: http.StatusServiceUnavailable, code: "repair_mode", msg: "the server is in repair mode"}
		}
		// The founder is the session's device and account, except when a phone re-posts a
		// circle that a restored server lost (repair mode).
		if !repair && (!bytes.Equal(e.Author, q.dev.ID) || ns.Member(q.dev.Account) == nil) {
			return errForbidden
		}
		cid = ns.CircleID
		q.afterCommit(func() { s.tellLog(cid, nil, ns) })
		return tx.CreateCircle(store.Circle{ID: cid, State: ns, CreatedAt: q.now}, raw)
	})
	if err != nil {
		return err
	}
	writeJSON(q.w, http.StatusCreated, map[string]any{"circle_id": b64(cid)})
	return nil
}

func (s *Server) head(q *request) error {
	id, err := q.pathID("id")
	if err != nil {
		return err
	}
	var c store.Circle
	err = s.cfg.Store.View(func(tx store.Tx) error {
		if err := s.session(q, tx, anyDevice); err != nil {
			return err
		}
		c, err = s.activeCircle(q, tx, id)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(q.w, http.StatusOK, map[string]any{"seq": c.State.Seq, "head": b64(c.State.Head), "epoch": c.State.Epoch,
		"rekey_pending": c.State.RekeyPending})
	return nil
}

// readLog is GET /v1/circles/{id}/log?after=&limit=. A device that has been removed may
// read up to and including the entry that removed it, for 30 days (API.md §6).
func (s *Server) readLog(q *request) error {
	id, err := q.pathID("id")
	if err != nil {
		return err
	}
	after, limit := int64(-1), maxLogPage
	if v := q.r.URL.Query().Get("after"); v != "" {
		if after, err = strconv.ParseInt(v, 10, 64); err != nil || after < -1 {
			return badRequest("bad after")
		}
	}
	if v := q.r.URL.Query().Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 {
			return badRequest("bad limit")
		}
		limit = min(limit, maxLogPage)
	}
	var entries [][]byte
	var seq int64
	var head []byte
	err = s.cfg.Store.View(func(tx store.Tx) error {
		if err := s.sessionOrRemoved(q, tx, anyDevice); err != nil {
			return err
		}
		c, err := tx.Circle(id)
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound
		} else if err != nil {
			return err
		}
		seq, head = c.State.Seq, c.State.Head
		// A device its account has removed reads its removals and no other log. The log of
		// a circle it is still a device of answers 404, as that of a circle it isn't in
		// does: a client then takes the circle for one it has left, which is what the
		// account that removed the device meant.
		if q.out || activeIn(c.State, q.dev) == nil {
			// The removal is for the account the device was removed from, not for whoever
			// has registered its ID since.
			rm, err := tx.Removal(id, q.dev.ID)
			if err != nil || q.now >= rm.At+RemovedReadLife || !bytes.Equal(rm.Account, q.dev.Account) {
				return errNotFound
			}
			// Show the log as it stood after the entry that removed this device.
			removing, err := tx.Entries(id, rm.Seq-1, 1, maxPageBytes)
			if err != nil || len(removing) != 1 {
				return errNotFound
			}
			seq, head = rm.Seq, memberlog.Hash(removing[0])
			limit = int(min(int64(limit), rm.Seq-after))
			if limit < 1 {
				return nil
			}
		}
		entries, err = tx.Entries(id, after, limit, maxPageBytes)
		return err
	})
	if err != nil {
		return err
	}
	var out []byte
	for _, e := range entries {
		out = wire.AppendFrame(out, e)
	}
	q.w.Header().Set("Kinfold-Seq", strconv.FormatInt(seq, 10))
	q.w.Header().Set("Kinfold-Head", wire.EncodeB64u(head))
	writeBytes(q.w, http.StatusOK, out)
	return nil
}

func (s *Server) appendEntry(q *request) error { return s.append(q, false) }
func (s *Server) repairEntry(q *request) error { return s.append(q, true) }

// append is POST /v1/circles/{id}/log and, in repair mode, its repair path.
func (s *Server) append(q *request, repairPath bool) error {
	id, err := q.pathID("id")
	if err != nil {
		return err
	}
	if err := s.signedIn(q, anyDevice); err != nil {
		return err
	}
	raw, err := q.body(memberlog.MaxEntry)
	if err != nil {
		return err
	}
	var result map[string]any
	err = s.update(q, func(tx store.Tx) error {
		if err := s.session(q, tx, anyDevice); err != nil {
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
		var typ uint8
		if e, err := memberlog.ParseEntry(raw); err == nil {
			typ = e.Type
			// On the normal path the author is the session's device. On the repair path any
			// active device re-posts what the server lost, whoever authored it.
			if !repairPath && !bytes.Equal(e.Author, q.dev.ID) {
				return errForbidden
			}
			// Posting twice is safe: an entry that is already in the log succeeds again.
			if int64(e.Seq) <= c.State.Seq {
				have, err := tx.Entries(id, int64(e.Seq)-1, 1, maxPageBytes)
				if err == nil && len(have) == 1 && bytes.Equal(have[0], raw) {
					result = map[string]any{"seq": e.Seq, "head": b64(memberlog.Hash(raw))}
					return nil
				}
			}
		}
		if err := s.countAppend(q, id, typ); err != nil {
			return err
		}
		ns, e, err := memberlog.Append(c.State, raw, q.now, repairPath)
		if err == nil && repairPath {
			err = memberlog.CheckRepaired(e.CreatedAt, st.RepairFrom)
		}
		if err != nil {
			return refusedEntry(err, c.State)
		}
		// The cap on founding (createCircle) bounds nothing if an account can be added to
		// any number of circles: one account would found a circle, add a second, leave,
		// and found the next, while the circles it left stay open and hold its envelopes.
		if !repairPath {
			for acc := range ns.Members {
				if c.State.Members[acc] != nil {
					continue
				}
				in, err := tx.CirclesOf([]byte(acc))
				if err != nil {
					return err
				}
				if len(in) >= MaxCirclesPerAccount {
					return &apiError{status: http.StatusForbidden, code: "forbidden",
						msg: "an account in " + strconv.Itoa(MaxCirclesPerAccount) + " circles can't be added to another"}
				}
			}
		}
		if err := tx.AppendEntry(id, raw, ns, q.now); err != nil {
			return err
		}
		s.keptAppend(q, id)
		old := c.State
		q.afterCommit(func() { s.tellLog(id, old, ns) })
		if err := s.afterAppend(q, tx, id, c.State, ns, e, repairPath); err != nil {
			return err
		}
		result = headOf(ns)
		return nil
	})
	if err != nil {
		return err
	}
	writeJSON(q.w, http.StatusCreated, result)
	return nil
}

// afterAppend applies the public effects an entry has outside the log (API.md §6): removed
// devices keep read access to their removal only, watches on them end, and a spent invite
// takes no more requests. repairPath says that the entry is an old one, posted again to a
// restored server.
func (s *Server) afterAppend(q *request, tx store.Tx, circle []byte, old, ns *memberlog.State, e *memberlog.Entry, repairPath bool) error {
	if err := addedBack(tx, circle, old, ns, e, repairPath); err != nil {
		return err
	}
	author := old.Device(e.Author)
	for _, m := range old.Members {
		for _, d := range m.Devices {
			if ns.Device(d.ID) == nil {
				if err := tx.PutRemoval(store.Removal{Circle: circle, Device: d.ID, Account: d.Account, Seq: ns.Seq, At: q.now}); err != nil {
					return err
				}
				// What it wrote last is cleared in 30 days, unless a phone writes it again.
				if err := tx.OrphanObjects(circle, d.ID, q.now); err != nil {
					return err
				}
				// Another device of its account took it out: the account has given it up.
				if e.Type == memberlog.RemoveDevice && author != nil && bytes.Equal(author.Account, d.Account) && !bytes.Equal(author.ID, d.ID) {
					if err := s.removedByAccount(q, tx, circle, d, repairPath); err != nil {
						return err
					}
				}
			}
		}
	}
	// A member who has left can't answer an invite: nobody else may read its requests.
	for acc := range old.Members {
		if ns.Members[acc] != nil {
			continue
		}
		invs, err := tx.InvitesOf(circle)
		if err != nil {
			return err
		}
		for _, inv := range invs {
			if string(inv.Account) == acc && !inv.Ended {
				inv.Ended, inv.Requests = true, nil
				if err := tx.PutInvite(inv); err != nil {
					return err
				}
				if err := s.revokeInviteTokens(tx, inv.ID); err != nil {
					return err
				}
			}
		}
	}
	if err := s.endWatches(q, tx, circle, ns); err != nil {
		return err
	}
	if e.Type != memberlog.AddMember {
		return nil
	}
	inv, err := tx.Invite(e.InviteID())
	if errors.Is(err, store.ErrNotFound) || (err == nil && !bytes.Equal(inv.Circle, circle)) {
		return nil
	} else if err != nil {
		return err
	}
	// The result slot stays open: the inviter posts the result after this entry (§9).
	inv.Used, inv.Requests = true, nil
	if err := tx.PutInvite(inv); err != nil {
		return err
	}
	return s.revokeInviteTokens(tx, inv.ID)
}

// maxRemovedIn bounds the circles a device is marked as removed in. Its account alone fills
// the list, by removing the device from circle after circle, and can empty it by
// registering the device again, so a longer one would keep nobody out who isn't already.
const maxRemovedIn = 32

// removedByAccount marks a registered device that another device of its account has taken
// out of the circle. From then on it is held to reading its removal and deregistering
// itself (session), so its stream ends once the removed event has gone out, and its push
// registration goes: nothing is left that the server would send it. The mark stays until
// its account adds the device to this circle again (addedBack).
//
// An admin of another account can take the device out of the circle too, and that doesn't
// mark it: a circle's admin would otherwise shut a member's phone out of its own account.
// Nor does a device that takes itself out, which is in its owner's hands.
//
// The mark is kept for each circle, so an add in one circle doesn't undo a removal in
// another, whichever of the two a restored server takes back first: it takes back its
// circles' lost entries in whatever order the phones post them.
//
// On the repair path the entry is an old one, and a later one that the server has also
// lost may add the device again. The mark alone keeps the device out until then (session,
// sessionLive, preparePush), and its push registration stays for when it is back.
func (s *Server) removedByAccount(q *request, tx store.Tx, circle []byte, d *memberlog.Device, repairPath bool) error {
	dev, err := tx.Device(d.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !bytes.Equal(dev.Account, d.Account)) {
		return nil // not registered, or not as the log's device
	} else if err != nil {
		return err
	}
	in := func(c []byte) bool { return bytes.Equal(c, circle) }
	if !slices.ContainsFunc(dev.RemovedIn, in) && len(dev.RemovedIn) < maxRemovedIn {
		dev.RemovedIn = append(slices.Clone(dev.RemovedIn), circle)
		if err := tx.PutDevice(dev); err != nil {
			return err
		}
	}
	if repairPath {
		return nil
	}
	q.afterCommit(func() { s.endStream(dev.ID, nil) })
	return tx.DeletePush(dev.ID)
}

// addedBack takes the circle's mark of removedByAccount off each device that e, which made
// ns of old, adds to the circle, when its author is another device of the same account. An
// ADD_DEVICE or ADD_RECOVERY is that, and only a device that this circle's log gives the
// account can write one. So a removed phone that still has its account's keys doesn't
// bring itself back: not by a GENESIS, which it writes itself, not by an ADD_MEMBER, which
// another account writes with the consent of the identity key, and not by getting added
// to some other circle.
//
// The author counts only as a device the server holds for the account, and one the account
// hasn't removed. On the normal path it is the session's device, which is both. On the
// repair path anyone in the circle posts the entry, and its author could be a device that
// was deregistered or removed and that the log still names: a lost one, like the device it
// would bring back. A phone that was registered after the backup was made isn't held
// either, so what it added again stays removed on the restored server until a phone the
// server holds removes it and adds it once more: the server can't tell the two apart.
//
// On the normal path the add also ends the marks of circles that the account is no longer
// a member of, or that are gone: nothing else could end those, and the account has just
// vouched for the device. Not on the repair path, where another circle's entries may come
// back later than this one though they were written earlier.
func addedBack(tx store.Tx, circle []byte, old, ns *memberlog.State, e *memberlog.Entry, repairPath bool) error {
	author := old.Device(e.Author)
	if author == nil {
		return nil
	}
	m := ns.Member(author.Account)
	if m == nil {
		return nil
	}
	if by, err := tx.Device(author.ID); errors.Is(err, store.ErrNotFound) || (err == nil && (by.Removed() || !bytes.Equal(by.Account, author.Account))) {
		return nil
	} else if err != nil {
		return err
	}
	for _, d := range m.Devices {
		if old.Device(d.ID) != nil {
			continue
		}
		dev, err := tx.Device(d.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if !bytes.Equal(dev.Account, d.Account) || !dev.Removed() {
			continue
		}
		var still [][]byte
		for _, c := range dev.RemovedIn {
			if bytes.Equal(c, circle) {
				continue
			}
			if !repairPath {
				other, err := tx.Circle(c)
				if errors.Is(err, store.ErrNotFound) || (err == nil && other.State.Member(d.Account) == nil) {
					continue
				} else if err != nil {
					return err
				}
			}
			still = append(still, c)
		}
		if len(still) == len(dev.RemovedIn) {
			continue
		}
		dev.RemovedIn = still
		if err := tx.PutDevice(dev); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) revokeInviteTokens(tx store.Tx, invite []byte) error {
	toks, err := tx.Tokens()
	if err != nil {
		return err
	}
	for _, t := range toks {
		if !t.Spent && bytes.Equal(t.Invite, invite) {
			if err := tx.DeleteToken(t.Hash); err != nil {
				return err
			}
		}
	}
	return nil
}

// activeCircles lists the circles in which device is an active receiving or presence device: the
// circles whose envelopes it gets (API.md §7).
func activeCircles(tx store.Tx, dev store.Device) ([][]byte, error) {
	circles, err := tx.CirclesOf(dev.Account)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, c := range circles {
		if d := activeIn(c.State, dev); d != nil && (identity.Receiving(d.Kind) || identity.Presence(d.Kind)) {
			out = append(out, c.ID)
		}
	}
	return out, nil
}
