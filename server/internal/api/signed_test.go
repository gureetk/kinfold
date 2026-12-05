// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"sort"
	"testing"

	"github.com/gureetk/kinfold/server/internal/envelope"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// Signed log entries, envelopes and devices made with the keys of the vectors, for tests
// that need more than the vectors hold.

// signedEntry signs a log entry (PROTOCOL.md §5.2) as device d.
func signedEntry(d *device, typ uint8, cid []byte, seq uint64, prev []byte, at uint64, epoch uint32, body []byte) []byte {
	tbs := wire.Concat([]byte{0}, wire.U16(1), []byte{typ}, cid, wire.U64(seq), prev, wire.U64(at), d.id, wire.U32(epoch), wire.Vec32(body))
	return append(tbs, kcrypto.Sign(d.dsk, "log-entry", tbs)...)
}

// redated gives an entry another created_at and signs it again as d.
func redated(d *device, raw []byte, at uint64) []byte {
	out := append([]byte(nil), raw[:len(raw)-64]...)
	copy(out[60:68], wire.U64(at))
	return append(out, kcrypto.Sign(d.dsk, "log-entry", out)...)
}

// signedEnvelope signs an envelope (§7.1) from d to the recipients, with a ciphertext of
// ctLen bytes, and returns its upload: the envelope and a body for each recipient.
func signedEnvelope(d *device, kind uint8, cid []byte, seq, sentAt uint64, ttl uint32, head []byte, recipients [][]byte, ctLen int) []byte {
	rs := append([][]byte(nil), recipients...)
	sort.Slice(rs, func(i, j int) bool { return bytes.Compare(rs[i], rs[j]) < 0 })
	var list, bodies []byte
	for _, r := range rs {
		body := wire.Concat(r, make([]byte, envelope.BodyLen-16)) // a body of its own for each recipient
		list = append(list, wire.Concat(r, make([]byte, 8), wire.U16(1), kcrypto.H("wrap-body", body))...)
		bodies = append(bodies, body...)
	}
	tbs := wire.Concat([]byte{0}, wire.U16(1), []byte{kind}, cid, d.id, wire.U64(seq), wire.U64(sentAt), wire.U32(ttl), head,
		wire.Vec32(list), wire.Vec32(make([]byte, ctLen)))
	return wire.Concat(tbs, kcrypto.Sign(d.dsk, "envelope", tbs), bodies)
}

// newDeviceOf makes a new device of the person who owns like, certified by that person's
// current identity key from the vectors.
func newDeviceOf(t *testing.T, like *device, kind uint8, label string, now uint64) *device {
	p := tv.Obj(tv.Obj(tv.Load(t)["identities"])[like.person])
	ik := ed25519.NewKeyFromSeed(tv.Hex(p["ik_seed"]))
	seed := sha256.Sum256([]byte("test device " + label))
	dsk := ed25519.NewKeyFromSeed(seed[:])
	pub := []byte(dsk.Public().(ed25519.PublicKey))
	tbs := wire.Concat([]byte{0}, wire.U16(1), like.account, pub, []byte{kind}, wire.U64(now), []byte(ik.Public().(ed25519.PublicKey)))
	cert := append(tbs, kcrypto.Sign(ik, "device-cert", tbs[:60])...)
	dek := tv.Hex(tv.Arr(tv.Obj(tv.Obj(p["devices"])["phone"])["bundles"])[0])[35:67] // a valid X25519 key
	btbs := wire.Concat([]byte{0}, wire.U16(1), like.account, identity.DeviceID(pub), dek, wire.U64(now-1000), wire.U64(now+30*86_400_000),
		[]byte{0}, wire.U32(0))
	bundle := append(btbs, kcrypto.Sign(dsk, "key-bundle", btbs)...)
	return &device{label: label, id: identity.DeviceID(pub), kind: kind, dsk: dsk, cert: cert, bundle: bundle, person: like.person,
		chain: like.chain, account: like.account}
}

// held lists what the store holds for a device in the circles.
func held(t *testing.T, st store.Store, dev []byte, circles [][]byte, now uint64) []store.Envelope {
	t.Helper()
	var out []store.Envelope
	err := st.View(func(tx store.Tx) (err error) {
		out, _, err = tx.Inbox(dev, circles, 0, 1<<20, 1<<40, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// addMemberEntry is an ADD_MEMBER entry (PROTOCOL.md §6.4) by which admin adds joiner's
// account as an admin, with joiner's consent signed by its identity key from the vectors.
// n tells invites apart.
func addMemberEntry(t *testing.T, admin, joiner *device, cid []byte, seq uint64, prev []byte, at uint64, n int) []byte {
	p := tv.Obj(tv.Obj(tv.Load(t)["identities"])[joiner.person])
	ik := ed25519.NewKeyFromSeed(tv.Hex(p["ik_seed"]))
	inv := sha256.Sum256([]byte(fmt.Sprint("invite ", n)))
	invite, terms := inv[:16], make([]byte, 32)
	consent := kcrypto.Sign(ik, "join-consent", cid, invite, joiner.cert, joiner.bundle, terms)
	body := wire.Concat(joiner.cert, wire.Vec16(joiner.chain), joiner.bundle, invite, terms, consent, []byte{1}, make([]byte, memberlog.DetailsLen))
	return signedEntry(admin, memberlog.AddMember, cid, seq, prev, at, 0, body)
}
