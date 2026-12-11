// SPDX-License-Identifier: AGPL-3.0-or-later

package envelope_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/gureetk/kinfold/server/internal/envelope"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
)

// seen is an in-memory replay record.
type seen map[string][32]byte

func (s seen) Digest(sender []byte, seq uint64) ([32]byte, bool) {
	d, ok := s[fmt.Sprintf("%x/%d", sender, seq)]
	return d, ok
}

func (s seen) record(e *envelope.Envelope) {
	s[fmt.Sprintf("%x/%d", e.Sender, e.Seq)] = sha256.Sum256(e.Raw)
}

func reasonOf(err error) string {
	var r *envelope.Refused
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// check returns "stored", "duplicate" or the reason code, and records what it stores.
func check(lg *tv.Log, logSeq int64, rec seen, raw []byte, now uint64) string {
	e, out, err := envelope.Check(lg.States[logSeq], lg.Upto(logSeq), rec, raw, now)
	switch {
	case err != nil:
		return reasonOf(err)
	case out == envelope.Duplicate:
		return "duplicate"
	}
	rec.record(e)
	return "stored"
}

func TestEnvelopeVectors(t *testing.T) {
	lg := tv.MainLog(t)
	env := tv.Obj(tv.Load(t)["envelopes"])
	now := tv.Num(env["receiver_now"])
	for _, c := range tv.Arr(env["valid"]) {
		cc := tv.Obj(c)
		upload := tv.Upload(cc)
		if got := check(lg, tv.Int(cc["log_seq"]), seen{}, upload, now); got != "stored" {
			t.Errorf("valid %s: %s", tv.Str(cc["name"]), got)
		}
		// Each recipient gets the envelope with its own body (§7.1).
		for _, r := range tv.Arr(cc["recipients"]) {
			rr := tv.Obj(r)
			want := append(tv.Hex(cc["envelope"]), tv.Hex(rr["body"])...)
			if got := envelope.CopyFor(upload, tv.Hex(rr["device_id"])); !bytes.Equal(got, want) {
				t.Errorf("valid %s: the copy for %s", tv.Str(cc["name"]), tv.Str(rr["device"]))
			}
		}
		if envelope.CopyFor(upload, make([]byte, 16)) != nil {
			t.Errorf("valid %s: a copy for a device it doesn't name", tv.Str(cc["name"]))
		}
	}
	for _, group := range []string{"invalid", "server_rejects"} {
		for _, c := range tv.Arr(env[group]) {
			cc := tv.Obj(c)
			want := "stored" // null: only a recipient can find the fault, so a server stores it
			if s, ok := cc["server_error"].(string); ok {
				want = s
			}
			if got := check(lg, tv.Int(cc["log_seq"]), seen{}, tv.Upload(cc), now); got != want {
				t.Errorf("%s %s: got %s, want %s", group, tv.Str(cc["name"]), got, want)
			}
		}
	}
	rp := tv.Obj(env["server_repost"])
	rec := seen{}
	for i, raw := range tv.Arr(rp["sequence"]) {
		want := tv.Str(tv.Arr(rp["results"])[i])
		if got := check(lg, tv.Int(rp["log_seq"]), rec, tv.Hex(raw), now); got != want {
			t.Errorf("repost %d: got %s, want %s", i, got, want)
		}
	}
}

// The time limits of step 8 hold to the millisecond, and no sum overflows for a sent_at
// near the end of the u64 range.
func TestTimeLimits(t *testing.T) {
	lg := tv.MainLog(t)
	env := tv.Obj(tv.Load(t)["envelopes"])
	c := tv.Obj(tv.Arr(env["valid"])[0])
	raw, sentAt := tv.Upload(c), tv.Num(c["sent_at"])
	for _, tc := range []struct {
		now  uint64
		want string
	}{
		{sentAt + envelope.MaxAgeMS, "stored"},
		{sentAt + envelope.MaxAgeMS + 1, "expired"},
		{sentAt - envelope.MaxAheadMS, "stored"},
		{sentAt - envelope.MaxAheadMS - 1, "bad_time"},
	} {
		if got := check(lg, tv.Int(c["log_seq"]), seen{}, raw, tc.now); got != tc.want {
			t.Errorf("clock %d: got %s, want %s", tc.now, got, tc.want)
		}
	}
}

func FuzzCheck(f *testing.F) {
	env := tv.Obj(tv.Load(f)["envelopes"])
	for _, g := range []string{"valid", "invalid", "server_rejects"} {
		for _, c := range tv.Arr(env[g]) {
			f.Add(tv.Upload(tv.Obj(c)))
		}
	}
	lg := tv.MainLog(f)
	now := tv.Num(env["receiver_now"])
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, seq := range []int64{13, 20} {
			rec := seen{}
			e, out, err := envelope.Check(lg.States[seq], lg.Upto(seq), rec, raw, now)
			if err != nil {
				if reasonOf(err) == "" {
					t.Fatalf("a refusal without a reason code: %v", err)
				}
				continue
			}
			whole := e.End // the envelope and exactly its recipients' bodies, each of its suite's length
			for i := range e.Count() {
				whole += len(e.Body(i))
			}
			if out != envelope.Store || e.Count() == 0 || e.Count() > envelope.MaxRecipients ||
				len(raw) != whole || len(raw) > envelope.MaxUpload {
				t.Fatal("an impossible upload was accepted")
			}
			for i := range e.Count() { // every copy the server would hand out is whole
				if c := envelope.CopyFor(raw, e.Recipient(i).ID); !bytes.Equal(c, append(raw[:e.End:e.End], e.Body(i)...)) {
					t.Fatal("a copy that isn't the envelope and its recipient's body")
				}
			}
			rec.record(e)
			if _, out, err := envelope.Check(lg.States[seq], lg.Upto(seq), rec, raw, now); err != nil || out != envelope.Duplicate {
				t.Fatalf("posting the same bytes again: %v", err)
			}
		}
	})
}

// A list of recipients as long as the upload allows costs nothing before the signature: Parse
// and ToPresence build no list, and Check refuses it as bad_signature.
func TestLongListBeforeSignature(t *testing.T) {
	lg := tv.MainLog(t)
	env := tv.Obj(tv.Load(t)["envelopes"])
	c := tv.Obj(tv.Arr(env["valid"])[0])
	real := tv.Hex(c["envelope"])
	e, err := envelope.Parse(real)
	if err != nil {
		t.Fatal(err)
	}
	listEnd := envelope.HeaderLen + 4 + e.Count()*envelope.RecipientLen
	n := (envelope.MaxUpload - len(real)) / envelope.RecipientLen
	list := append(append([]byte{}, real[envelope.HeaderLen+4:listEnd]...), bytes.Repeat([]byte{1}, n*envelope.RecipientLen)...)
	forged := append(append([]byte{}, real[:envelope.HeaderLen]...), byte(len(list)>>24), byte(len(list)>>16), byte(len(list)>>8), byte(len(list)))
	forged = append(append(forged, list...), real[listEnd:]...)
	if len(forged) > envelope.MaxUpload {
		t.Fatalf("the forged upload is %d bytes", len(forged))
	}
	state := lg.States[tv.Int(c["log_seq"])]
	if allocs := testing.AllocsPerRun(20, func() {
		f, err := envelope.Parse(forged)
		if err != nil || f.Count() != e.Count()+n {
			t.Fatal("the forged envelope doesn't parse")
		}
		envelope.ToPresence(state, f)
	}); allocs > 1 {
		t.Errorf("parsing a %d-recipient list made %v allocations", e.Count()+n, allocs)
	}
	if got := check(lg, tv.Int(c["log_seq"]), seen{}, forged, tv.Num(env["receiver_now"])); got != "bad_signature" {
		t.Errorf("got %s, want bad_signature", got)
	}
}
