// SPDX-License-Identifier: AGPL-3.0-or-later

// Package envelope makes the checks a server runs before it stores an upload
// (PROTOCOL.md §7.5): receive steps 1 to 10 of §7.6 on its envelope with its own clock,
// then the server's own checks on wrap bodies, recipients, time-to-live and circle
// coverage. It also cuts, from a stored upload, the copy each recipient gets (§7.1).
package envelope

import (
	"bytes"
	"crypto/sha256"

	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/wire"
)

const (
	Circle = 1
	Direct = 2

	HeaderLen     = 88
	RecipientLen  = 58   // device_id, key_id, suite, body_hash (§4.6)
	MaxBody       = 1168 // the longest wrap body: suite 0x0002's
	MaxRecipients = 255
	// MaxLen, MaxUpload and MaxCopy follow from the other limits (§16.6): an envelope, the
	// envelope with every recipient's body, and the envelope with one. A server refuses a
	// larger upload by size.
	MaxLen    = 80_502
	MaxUpload = MaxLen + MaxRecipients*MaxBody
	MaxCopy   = MaxLen + MaxBody

	MaxAgeMS   = 31 * identity.DayMS // sent_at at most 31 days before the clock
	MaxAheadMS = identity.DayMS      // and at most a day after it
	MinTTL     = 60
	MaxTTL     = 2_592_000

	// PresenceTTL is the one lifetime an envelope to a presence device may have (§7.5).
	PresenceTTL = 86_400
)

// Refused is an envelope the server refuses, with its reason code (§16.5).
type Refused struct{ Reason string }

func (r *Refused) Error() string { return "envelope refused: " + r.Reason }

func refuse(reason string) error { return &Refused{Reason: reason} }

// Recipient is one entry of an envelope's list of recipients (§4.6).
type Recipient struct {
	ID       []byte // device ID
	KeyID    []byte
	Suite    uint16
	BodyHash []byte // H("wrap-body", body)
}

// Envelope is an upload whose envelope parsed (§7.1). Its list of recipients stays as the bytes
// of the upload: Recipient reads one entry where it lies, so that nothing is built from a list
// before its signature has verified and its count is known to be at most 255 (§7.6 steps 6 and
// 10).
type Envelope struct {
	Raw      []byte // the whole upload
	End      int    // the length of the signed envelope at its start; the bodies follow
	Version  uint8
	Suite    uint16
	Kind     uint8
	CircleID []byte
	Sender   []byte
	Seq      uint64
	SentAt   uint64
	TTL      uint32
	LogHead  []byte
	Sig      []byte
	list     []byte   // the recipients, 58 bytes each, as signed
	bodies   [][]byte // set by Check: each recipient's body, cut from the upload
}

// Count is how many recipients the envelope names, from the length of the list.
func (e *Envelope) Count() int { return len(e.list) / RecipientLen }

// Recipient returns the i-th recipient, its fields aliasing the upload.
func (e *Envelope) Recipient(i int) Recipient {
	x := e.list[i*RecipientLen : (i+1)*RecipientLen]
	return Recipient{ID: x[:16], KeyID: x[16:24], Suite: uint16(x[24])<<8 | uint16(x[25]), BodyHash: x[26:]}
}

// Parse is step 1 of §7.6 on the envelope at the start of an upload: the framing and a list of
// recipients a multiple of 58 bytes. What follows the envelope is left for Check.
func Parse(raw []byte) (*Envelope, error) {
	r := wire.NewReader(raw)
	e := &Envelope{Raw: raw, Version: r.U8(), Suite: r.U16(), Kind: r.U8(), CircleID: r.Take(16), Sender: r.Take(16),
		Seq: r.U64(), SentAt: r.U64(), TTL: r.U32(), LogHead: r.Take(32)}
	list := r.Vec32()
	r.Vec32() // ciphertext: opaque to a server
	e.Sig = r.Take(64)
	if r.Failed() || len(list)%RecipientLen != 0 {
		return nil, refuse("malformed")
	}
	e.End, e.list = r.Pos(), list
	return e, nil
}

// splitBodies cuts the bodies after the envelope, each as long as its recipient's suite says
// (§7.5). False unless they are exactly that: every suite known, nothing missing, nothing after.
// It builds a list as long as the envelope's, so Check calls it only once the signature has
// verified and the count is known to be at most 255.
func (e *Envelope) splitBodies() ([][]byte, bool) {
	bodies := make([][]byte, 0, e.Count())
	at := e.End
	for i := range e.Count() {
		n, known := identity.BodyLen(e.Recipient(i).Suite)
		if !known || len(e.Raw)-at < n {
			return nil, false
		}
		bodies = append(bodies, e.Raw[at:at+n])
		at += n
	}
	return bodies, at == len(e.Raw)
}

// Body returns the i-th recipient's body in an upload that passed Check.
func (e *Envelope) Body(i int) []byte { return e.bodies[i] }

// CopyFor cuts from a stored upload what the server delivers to one of its recipients: the
// envelope with that device's body alone (§7.1, §7.5). It returns nil for a device the upload
// doesn't name, or bytes that aren't an upload whose bodies are as its recipients say.
func CopyFor(upload, device []byte) []byte {
	e, err := Parse(upload)
	if err != nil {
		return nil
	}
	// The bodies are walked where they lie, each as long as its recipient's suite says, and no
	// list is built: these bytes come with no signature checked.
	var mine []byte
	at := e.End
	for i := range e.Count() {
		x := e.Recipient(i)
		n, known := identity.BodyLen(x.Suite)
		if !known || len(upload)-at < n {
			return nil
		}
		if mine == nil && bytes.Equal(x.ID, device) {
			mine = upload[at : at+n]
		}
		at += n
	}
	if mine == nil || at != len(upload) {
		return nil
	}
	return wire.Concat(upload[:e.End], mine)
}

// Heads tells where an entry hash sits in the circle's log.
type Heads interface {
	// SeqOf returns the seq of the entry with this hash, or false if the log has none.
	SeqOf(hash []byte) (int64, bool)
}

// Seen is the server's replay record: the SHA-256 of the envelope stored under each
// (sender device, seq) pair.
type Seen interface {
	Digest(sender []byte, seq uint64) ([32]byte, bool)
}

// Outcome of a check that passed.
type Outcome int

const (
	// Store: the envelope is new. The caller stores it and records its digest under
	// (sender, seq).
	Store Outcome = iota + 1
	// Duplicate: exactly these bytes are already stored. Posting is idempotent, so this
	// is a success, and nothing is stored again.
	Duplicate
)

// Check runs the server's checks of §7.5 on raw for the circle whose public state is s, at
// the server's clock now (ms). It returns the parsed envelope with Store or Duplicate, or a
// *Refused.
func Check(s *memberlog.State, heads Heads, seen Seen, raw []byte, now uint64) (*Envelope, Outcome, error) {
	e, err := Parse(raw) // step 1
	if err != nil {
		return nil, 0, err
	}
	switch {
	case e.Version != identity.Version || e.Suite != identity.Suite: // step 2
		return nil, 0, refuse("bad_version")
	case e.Kind != Circle && e.Kind != Direct: // step 3
		return nil, 0, refuse("bad_kind")
	case s.CircleID == nil || !bytes.Equal(e.CircleID, s.CircleID): // step 4
		return nil, 0, refuse("wrong_circle")
	}
	d := s.Device(e.Sender) // step 5
	if d == nil || !identity.Receiving(d.Kind) {
		return nil, 0, refuse("sender_not_active")
	}
	if !kcrypto.Verify(d.DSK, "envelope", raw[:e.End-64], e.Sig) { // step 6
		return nil, 0, refuse("bad_signature")
	}
	headSeq, known := heads.SeqOf(e.LogHead) // step 7
	if !known {
		return nil, 0, refuse("unknown_log_head")
	}
	// Step 8, written so that no sum can overflow: sent_at is the sender's to choose.
	if now > e.SentAt && now-e.SentAt > MaxAgeMS {
		return nil, 0, refuse("expired")
	}
	if e.SentAt > now && e.SentAt-now > MaxAheadMS {
		return nil, 0, refuse("bad_time")
	}
	if prev, ok := seen.Digest(e.Sender, e.Seq); ok { // step 9
		if prev == sha256.Sum256(raw) {
			return e, Duplicate, nil
		}
		return nil, 0, refuse("replay")
	}
	n := e.Count()
	if n < 1 || n > MaxRecipients { // step 10
		return nil, 0, refuse("bad_wraps")
	}
	named := make(map[string]bool, n)
	for i := range n {
		x := e.Recipient(i)
		if i > 0 && bytes.Compare(e.Recipient(i-1).ID, x.ID) >= 0 {
			return nil, 0, refuse("bad_wraps")
		}
		named[string(x.ID)] = true
	}

	// What only a server checks (§7.5). First the bodies: a suite it knows for each recipient, so
	// that it can cut the copies; exactly one body for each; and each matching the hash the sender
	// signed, so that every copy it hands out opens as it was signed.
	for i := range n {
		if _, known := identity.BodyLen(e.Recipient(i).Suite); !known {
			return nil, 0, refuse("bad_wraps")
		}
	}
	bodies, ok := e.splitBodies()
	if !ok {
		return nil, 0, refuse("malformed")
	}
	for i := range n {
		if !bytes.Equal(kcrypto.H("wrap-body", bodies[i]), e.Recipient(i).BodyHash) {
			return nil, 0, refuse("bad_wrap_body")
		}
	}
	if ToPresence(s, e) {
		// A presence device gets one thing: a direct envelope, to it alone, from a phone or tablet,
		// with a lifetime that says nothing about what it carries.
		if e.Kind != Direct || len(named) != 1 || !identity.PhoneOrTablet(d.Kind) {
			return nil, 0, refuse("bad_wraps")
		}
		if e.TTL != PresenceTTL {
			return nil, 0, refuse("bad_ttl")
		}
	} else {
		for id := range named {
			if rd := s.Device([]byte(id)); rd == nil || !identity.Receiving(rd.Kind) {
				return nil, 0, refuse("bad_wraps")
			}
		}
	}
	if e.TTL < MinTTL || e.TTL > MaxTTL {
		return nil, 0, refuse("bad_ttl")
	}
	if e.Kind == Circle {
		if headSeq < s.RecvChanged {
			return nil, 0, refuse("stale_head")
		}
		others := s.ReceivingDevices(func(x *memberlog.Device) bool { return bytes.Equal(x.ID, e.Sender) })
		if len(others) != len(named) {
			return nil, 0, refuse("bad_wraps") // a circle envelope names every receiving device but the sender
		}
		for _, o := range others {
			if !named[string(o.ID)] {
				return nil, 0, refuse("bad_wraps")
			}
		}
	}
	// Last, the suite §4.6 requires of each body, by the current bundles: a server never stores a
	// suite 0x0001 body for a device that should have had suite 0x0002, nor the reverse.
	for i := range n {
		x := e.Recipient(i)
		if x.Suite != identity.WrapSuite(d.PQ(), s.Device(x.ID).PQ()) {
			return nil, 0, refuse("bad_wraps")
		}
	}
	e.bodies = bodies
	return e, Store, nil
}

// ToPresence reports whether any of the envelope's recipients is a presence device of the circle:
// a Home Assistant install, which receives only `presence` (§7.5). It reads the list where it lies
// and builds nothing, since the upload handler asks before the signature is checked, to choose
// the upload's rate limit; the list is then bounded only by the upload's size.
func ToPresence(s *memberlog.State, e *Envelope) bool {
	for i := range e.Count() {
		if rd := s.Device(e.Recipient(i).ID); rd != nil && identity.Presence(rd.Kind) {
			return true
		}
	}
	return false
}

// RecipientIDs lists the device IDs of the envelope's recipients, in order.
func (e *Envelope) RecipientIDs() [][]byte {
	out := make([][]byte, e.Count())
	for i := range out {
		out[i] = e.Recipient(i).ID
	}
	return out
}
