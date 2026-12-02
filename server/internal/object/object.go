// SPDX-License-Identifier: AGPL-3.0-or-later

// Package object makes the checks a server runs before it stores a revision of a stored
// object (PROTOCOL.md §8.7): receive steps 1 to 6 with its own log, then the server's own
// rules on epoch, pending rekeys and rev.
package object

import (
	"bytes"

	"github.com/gureetk/kinfold/server/internal/envelope"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/wire"
)

const (
	// HeaderLen is the part of an object the AEAD authenticates: version to log_head.
	HeaderLen = 93
	// MaxLen follows from the other limits (§16.6); a server refuses a larger upload by size.
	MaxLen = 65_725
	// RepairMaxJump is how far one revision may raise rev on the repair path.
	RepairMaxJump = 1 << 32
)

// Refused is a revision the server refuses, with its reason code (§16.5).
type Refused struct{ Reason string }

func (r *Refused) Error() string { return "object refused: " + r.Reason }

func refuse(reason string) error { return &Refused{Reason: reason} }

// Object is a stored object whose framing parsed.
type Object struct {
	Raw      []byte
	Version  uint8
	CircleID []byte
	ID       []byte
	Rev      uint64
	Author   []byte
	Epoch    uint32
	LogHead  []byte
	Sig      []byte
}

// Parse is step 1: the framing, with nothing left over.
func Parse(raw []byte) (*Object, error) {
	r := wire.NewReader(raw)
	o := &Object{Raw: raw, Version: r.U8(), CircleID: r.Take(16), ID: r.Take(16), Rev: r.U64(), Author: r.Take(16),
		Epoch: r.U32(), LogHead: r.Take(32)}
	r.Take(12) // nonce
	r.Vec32()  // ciphertext: opaque to a server
	o.Sig = r.Take(64)
	if !r.Done() {
		return nil, refuse("malformed")
	}
	return o, nil
}

// Held is the revision of an object the server holds: its rev, and its bytes unless the
// server has cleared them. A zero Held is an object the server has never stored.
type Held struct {
	Rev uint64
	Raw []byte
}

// Outcome of a check that passed.
type Outcome int

const (
	// Store: a new revision. The caller stores it in place of the one it holds.
	Store Outcome = iota + 1
	// Duplicate: exactly the bytes the server holds. A retry after a lost reply, so a
	// success, and nothing changes.
	Duplicate
)

// Check runs the server's checks of §8.7 on raw for the circle whose public state is s,
// given the revision the server holds of that object. repair is the repair path, open only
// in repair mode. It returns the parsed object with Store or Duplicate, or a *Refused.
func Check(s *memberlog.State, heads envelope.Heads, held Held, raw []byte, repair bool) (*Object, Outcome, error) {
	if held.Raw != nil && bytes.Equal(held.Raw, raw) {
		o, err := Parse(raw)
		if err != nil {
			return nil, 0, err
		}
		return o, Duplicate, nil
	}
	o, err := Parse(raw) // step 1
	if err != nil {
		return nil, 0, err
	}
	switch {
	case o.Version != identity.Version: // step 2
		return nil, 0, refuse("bad_version")
	case s.CircleID == nil || !bytes.Equal(o.CircleID, s.CircleID): // step 3
		return nil, 0, refuse("wrong_circle")
	}
	d := s.Device(o.Author) // step 4: only phones and tablets write stored objects
	if d == nil || !identity.PhoneOrTablet(d.Kind) {
		return nil, 0, refuse("sender_not_active")
	}
	if !kcrypto.Verify(d.DSK, "object", raw[:len(raw)-64], o.Sig) { // step 5
		return nil, 0, refuse("bad_signature")
	}
	if _, known := heads.SeqOf(o.LogHead); !known { // step 6
		return nil, 0, refuse("unknown_log_head")
	}
	if repair {
		if o.Epoch > s.Epoch {
			return nil, 0, refuse("bad_epoch")
		}
		if o.Rev <= held.Rev || o.Rev-held.Rev > RepairMaxJump {
			return nil, 0, refuse("stale_rev")
		}
		return o, Store, nil
	}
	if o.Epoch != s.Epoch {
		return nil, 0, refuse("bad_epoch")
	}
	if s.RekeyPending {
		return nil, 0, refuse("rekey_pending")
	}
	if o.Rev == 0 || o.Rev-1 != held.Rev { // exactly one more, so that no member can freeze an object
		return nil, 0, refuse("stale_rev")
	}
	return o, Store, nil
}
