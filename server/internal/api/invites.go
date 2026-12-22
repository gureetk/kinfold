// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// inviteEnded: deleted, expired without a result, or a result older than a day.
func inviteEnded(inv store.Invite, now uint64) bool {
	return inv.Ended || (inv.Result == nil && now >= inv.ExpiresAt) || (inv.Result != nil && now >= inv.ResultAt+ResultKeep)
}

// pending: an invite that still takes join requests.
func invitePending(inv store.Invite, now uint64) bool { return !inviteEnded(inv, now) && !inv.Used }

// joinMessage checks the clear part of a JoinRequest or JoinResult (PROTOCOL.md §9.2,
// §9.3): version 0, the invite ID of the path, a 12-byte nonce, a vec32 ciphertext and
// nothing after it. The server can read nothing else.
func joinMessage(raw, invite []byte) bool {
	r := wire.NewReader(raw)
	ver, id := r.U8(), r.Take(16)
	r.Take(12)
	ct := r.Vec32()
	return r.Done() && ver == identity.Version && bytes.Equal(id, invite) && len(ct) >= 16
}

// createInvite is POST /v1/invites.
func (s *Server) createInvite(q *request) error {
	var in struct {
		CircleID  b64    `json:"circle_id"`
		InviteID  b64    `json:"invite_id"`
		ExpiresAt uint64 `json:"expires_at"`
		RegToken  bool   `json:"reg_token"`
	}
	if err := s.signedIn(q, phone); err != nil {
		return err
	}
	if err := q.json(&in); err != nil {
		return err
	}
	if len(in.CircleID) != 16 || len(in.InviteID) != 16 {
		return badRequest("circle_id and invite_id are 16 bytes")
	}
	if in.ExpiresAt <= q.now || in.ExpiresAt-q.now > InviteMaxLife {
		return badRequest("expires_at must be in the future and at most 7 days away")
	}
	var token []byte
	err := s.update(q, func(tx store.Tx) error {
		if err := s.session(q, tx, phone); err != nil {
			return err
		}
		c, err := s.activeCircle(q, tx, in.CircleID)
		if err != nil {
			return err
		}
		if m := c.State.Member(q.dev.Account); m == nil || !m.Admin {
			return errForbidden
		}
		inv := store.Invite{ID: in.InviteID, Circle: in.CircleID, Account: q.dev.Account, ExpiresAt: in.ExpiresAt}
		if old, err := tx.Invite(in.InviteID); err == nil {
			if !bytes.Equal(old.Circle, in.CircleID) || !bytes.Equal(old.Account, q.dev.Account) || old.Ended || old.Used {
				return &apiError{status: http.StatusConflict, code: "slot_taken", msg: "that invite ID is in use"}
			}
			inv = old // the same invite again: it keeps its requests and its expiry
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		} else {
			all, err := tx.InvitesOf(in.CircleID)
			if err != nil {
				return err
			}
			pending := 0
			for _, inv := range all {
				if invitePending(inv, q.now) {
					pending++
				}
			}
			if pending >= s.limits().PendingInvites {
				return rateLimited(60)
			}
		}
		if err := tx.PutInvite(inv); err != nil {
			return err
		}
		st, err := tx.Settings()
		if err != nil || !in.RegToken || !st.MemberTokens {
			return err
		}
		// Each account mints only so many a day, retries included: otherwise one account
		// could register any number (API.md §3). Past that the invite is made all the same,
		// without a token, as on a server whose operator issues them: whoever already has
		// an account can still join.
		if full, _ := s.limiter.full(tokenKey(q.dev.Account), s.limits().TokensPerAccount, day, q.now); full {
			return nil
		}
		// A retry gets a new token, and the one before it no longer works.
		if err := s.revokeInviteTokens(tx, in.InviteID); err != nil {
			return err
		}
		account, now := q.dev.Account, q.now
		q.afterCommit(func() { s.limiter.note(tokenKey(account), day, now) })
		token = s.random(32)
		return tx.PutToken(store.Token{Hash: hashToken(token), CreatedAt: q.now, ExpiresAt: inv.ExpiresAt, Invite: in.InviteID})
	})
	if err != nil {
		return err
	}
	out := map[string]any{}
	if token != nil {
		out["reg_token"] = b64(token)
	}
	writeJSON(q.w, http.StatusCreated, out)
	return nil
}

// postJoinRequest is POST /v1/invites/{invite_id}/requests.
func (s *Server) postJoinRequest(q *request) error {
	id, err := q.pathID("invite_id")
	if err != nil {
		return err
	}
	if err := s.signedIn(q, phone); err != nil {
		return err
	}
	raw, err := q.body(maxJoin)
	if err != nil {
		return err
	}
	if !joinMessage(raw, id) {
		return refused("malformed", nil)
	}
	err = s.update(q, func(tx store.Tx) error {
		if err := s.session(q, tx, phone); err != nil {
			return err
		}
		inv, err := tx.Invite(id)
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound
		} else if err != nil {
			return err
		}
		if !invitePending(inv, q.now) {
			return errGone
		}
		if slices.ContainsFunc(inv.Requests, func(r []byte) bool { return bytes.Equal(r, raw) }) {
			return nil // the same request again
		}
		if len(inv.Requests) >= s.limits().WaitingRequests {
			return rateLimited(int((inv.ExpiresAt - q.now + 999) / 1000))
		}
		inv.Requests = append(slices.Clone(inv.Requests), raw)
		if !slices.ContainsFunc(inv.Askers, func(d []byte) bool { return bytes.Equal(d, q.dev.ID) }) {
			inv.Askers = append(slices.Clone(inv.Askers), q.dev.ID)
		}
		if err := s.tellInviter(q, tx, inv); err != nil {
			return err
		}
		return tx.PutInvite(inv)
	})
	if err != nil {
		return err
	}
	q.w.WriteHeader(http.StatusCreated)
	return nil
}

// tellInviter tells the inviter's phones and tablets in the circle that somebody asks to join:
// on their streams, and by push where there is none, since the person who asks is waiting. The
// request is about a device outside the circle, so the wake-ups count against its own allowance
// (API.md §3), and past that it is still taken, without them.
func (s *Server) tellInviter(q *request, tx store.Tx, inv store.Invite) error {
	c, err := tx.Circle(inv.Circle)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	devs, err := phonesOf(tx, inv.Account)
	if err != nil {
		return err
	}
	devs = slices.DeleteFunc(devs, func(d store.Device) bool { return activeIn(c.State, d) == nil })
	mayWake, _ := s.limiter.allow(notifyKey(q.dev.ID), s.limits().WakeNotify, hour, q.now)
	ev := map[string]any{"type": "join_request", "invite_id": b64(inv.ID)}
	for _, d := range devs {
		if !mayWake {
			q.afterCommit(func() { s.tellDevices([]store.Device{d}, ev) })
			continue
		}
		u := &wakeUp{device: d.ID, account: d.Account, circle: inv.Circle, about: forJoin, delivery: push.Alert, fallback: push.Alert}
		j, err := s.preparePush(tx, d.ID, d.Account, push.Wake, nil, push.Alert, push.Alert, q.now)
		if err != nil {
			return err
		}
		q.afterCommit(func() {
			if st := s.streams.of(d.ID); st != nil {
				st.event(ev, s.unlessAnswered(u))
			} else if j != nil {
				s.sendWake(j, u)
			}
		})
	}
	return nil
}

// inviterInvite finds an invite that the session's account made, for one of its devices in
// the circle the invite is to: a phone the circle has taken out answers nobody who asks to
// join it.
func (s *Server) inviterInvite(q *request, tx store.Tx, id []byte) (store.Invite, error) {
	if err := s.session(q, tx, phone); err != nil {
		return store.Invite{}, err
	}
	inv, err := tx.Invite(id)
	if errors.Is(err, store.ErrNotFound) {
		return inv, errNotFound
	} else if err != nil {
		return inv, err
	}
	if !bytes.Equal(inv.Account, q.dev.Account) {
		return inv, errForbidden
	}
	if inviteEnded(inv, q.now) {
		return inv, errGone
	}
	if c, err := tx.Circle(inv.Circle); errors.Is(err, store.ErrNotFound) || (err == nil && activeIn(c.State, q.dev) == nil) {
		return inv, errForbidden
	} else if err != nil {
		return inv, err
	}
	return inv, nil
}

// joinRequests is GET /v1/invites/{invite_id}/requests.
func (s *Server) joinRequests(q *request) error {
	id, err := q.pathID("invite_id")
	if err != nil {
		return err
	}
	var inv store.Invite
	if err := s.cfg.Store.View(func(tx store.Tx) (err error) { inv, err = s.inviterInvite(q, tx, id); return }); err != nil {
		return err
	}
	s.wakes.came(q.dev.ID, forJoin)
	var out []byte
	for _, r := range inv.Requests {
		out = wire.AppendFrame(out, r)
	}
	writeBytes(q.w, http.StatusOK, out)
	return nil
}

// putJoinResult is PUT /v1/invites/{invite_id}/result. It is written once.
func (s *Server) putJoinResult(q *request) error {
	id, err := q.pathID("invite_id")
	if err != nil {
		return err
	}
	if err := s.signedIn(q, phone); err != nil {
		return err
	}
	raw, err := q.body(maxJoin)
	if err != nil {
		return err
	}
	if !joinMessage(raw, id) {
		return refused("malformed", nil)
	}
	err = s.cfg.Store.Update(func(tx store.Tx) error {
		inv, err := s.inviterInvite(q, tx, id)
		if err != nil {
			return err
		}
		if inv.Result != nil {
			if bytes.Equal(inv.Result, raw) {
				return nil
			}
			return &apiError{status: http.StatusConflict, code: "slot_taken", msg: "the result was written already"}
		}
		inv.Result, inv.ResultAt, inv.Requests = raw, q.now, nil
		return tx.PutInvite(inv)
	})
	if err != nil {
		return err
	}
	s.waits.wake("result/" + string(id))
	q.w.WriteHeader(http.StatusNoContent)
	return nil
}

// joinResult is GET /v1/invites/{invite_id}/result?wait=, for a device that posted a request.
func (s *Server) joinResult(q *request) error {
	id, err := q.pathID("invite_id")
	if err != nil {
		return err
	}
	wait := 0
	if v := q.r.URL.Query().Get("wait"); v != "" {
		if wait, err = strconv.Atoi(v); err != nil || wait < 0 {
			return badRequest("bad wait")
		}
	}
	// The session first, so that a call without one waits on nothing.
	if err := s.cfg.Store.View(func(tx store.Tx) error { return s.session(q, tx, phone) }); err != nil {
		return err
	}
	return s.longPoll(q, "result/"+string(id), wait, func() (bool, error) {
		var result []byte
		err := s.cfg.Store.View(func(tx store.Tx) error {
			if err := s.session(q, tx, phone); err != nil {
				return err
			}
			inv, err := tx.Invite(id)
			if errors.Is(err, store.ErrNotFound) {
				return errNotFound
			} else if err != nil {
				return err
			}
			if !slices.ContainsFunc(inv.Askers, func(d []byte) bool { return bytes.Equal(d, q.dev.ID) }) {
				return errForbidden
			}
			if inviteEnded(inv, q.now) {
				return errGone
			}
			result = inv.Result
			return nil
		})
		if err != nil || result == nil {
			return false, err
		}
		s.stampTime(q.w)
		writeBytes(q.w, http.StatusOK, result)
		return true, nil
	})
}

// deleteInvite is DELETE /v1/invites/{invite_id}: the inviter's account, or any admin of
// the circle, from a device the circle has.
func (s *Server) deleteInvite(q *request) error {
	id, err := q.pathID("invite_id")
	if err != nil {
		return err
	}
	if err := s.signedIn(q, phone); err != nil {
		return err
	}
	err = s.cfg.Store.Update(func(tx store.Tx) error {
		if err := s.session(q, tx, phone); err != nil {
			return err
		}
		inv, err := tx.Invite(id)
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound
		} else if err != nil {
			return err
		}
		// From a device the circle has. Ending an invite of the account's own that has
		// ended already changes nothing, wherever the device stands now.
		own := bytes.Equal(inv.Account, q.dev.Account)
		if !own || !inviteEnded(inv, q.now) {
			c, err := tx.Circle(inv.Circle)
			if errors.Is(err, store.ErrNotFound) {
				return errForbidden
			} else if err != nil {
				return err
			}
			if m := c.State.Member(q.dev.Account); m == nil || activeIn(c.State, q.dev) == nil || !(own || m.Admin) {
				return errForbidden
			}
		}
		inv.Ended, inv.Requests = true, nil
		if err := tx.PutInvite(inv); err != nil {
			return err
		}
		return s.revokeInviteTokens(tx, id)
	})
	if err != nil {
		return err
	}
	s.waits.wake("result/" + string(id))
	q.w.WriteHeader(http.StatusNoContent)
	return nil
}

// tokenKey counts the registration tokens an account mints with its invites.
func tokenKey(account []byte) string { return "token/account/" + string(account) }
