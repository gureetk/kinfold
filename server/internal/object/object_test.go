// SPDX-License-Identifier: AGPL-3.0-or-later

package object_test

import (
	"errors"
	"testing"

	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/object"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
)

func reasonOf(err error) string {
	var r *object.Refused
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// server is what a server holds of a circle's objects: the latest revision of each.
type server map[string][]byte

func (sv server) held(raw []byte) object.Held {
	if len(raw) < 33 {
		return object.Held{}
	}
	h := sv[string(raw[17:33])]
	if h == nil {
		return object.Held{}
	}
	o, err := object.Parse(h)
	if err != nil {
		panic(err)
	}
	return object.Held{Rev: o.Rev, Raw: h}
}

// check returns "stored", "duplicate" or the reason code, and keeps what it stores.
func (sv server) check(lg *tv.Log, seq int64, raw []byte, repair bool) string {
	o, out, err := object.Check(lg.States[seq], lg, sv.held(raw), raw, repair)
	switch {
	case err != nil:
		return reasonOf(err)
	case out == object.Duplicate:
		return "duplicate"
	}
	sv[string(o.ID)] = raw
	return "stored"
}

func want(c tv.V) string {
	if s, ok := c["server_error"].(string); ok {
		return s
	}
	return "stored" // null: only a device can find the fault, so a server stores it
}

func holding(c tv.V) server {
	sv := server{}
	if h, ok := c["server_holds"].(string); ok {
		raw := tv.Hex(h)
		sv[string(raw[17:33])] = raw
	}
	return sv
}

func TestObjectVectors(t *testing.T) {
	so := tv.Obj(tv.Load(t)["stored_objects"])
	seq := tv.Int(so["log_seq"])
	lg := tv.MainLog(t).Upto(seq)
	for _, group := range []string{"valid", "invalid"} {
		for _, c := range tv.Arr(so[group]) {
			cc := tv.Obj(c)
			if got := holding(cc).check(lg, seq, tv.Hex(cc["raw"]), false); got != want(cc) {
				t.Errorf("%s %s: got %s, want %s", group, tv.Str(cc["name"]), got, want(cc))
			}
		}
	}
	for _, c := range tv.Arr(so["server_sequences"]) {
		cc := tv.Obj(c)
		sv := server{}
		for _, h := range tv.Arr(cc["holds"]) {
			raw := tv.Hex(h)
			sv[string(raw[17:33])] = raw
		}
		for i, raw := range tv.Arr(cc["sequence"]) {
			w := tv.Str(tv.Arr(cc["results"])[i])
			if got := sv.check(lg, seq, tv.Hex(raw), tv.Bool(cc["repair"])); got != w {
				t.Errorf("server sequence %s, %d: got %s, want %s", tv.Str(cc["name"]), i, got, w)
			}
		}
	}
	for _, c := range tv.Arr(so["server_rejects"]) {
		cc := tv.Obj(c)
		l := tv.MainLog(t).Upto(seq)
		s := l.States[seq]
		for _, e := range tv.Arr(cc["extra_entries"]) {
			raw := tv.Hex(e)
			ns, _, err := memberlog.Apply(s, raw)
			if err != nil {
				t.Fatalf("%s: extra entry: %v", tv.Str(cc["name"]), err)
			}
			s = ns
			l.States = append(l.States, s)
			l.Index[string(memberlog.Hash(raw))] = s.Seq
		}
		if got := (server{}).check(l, s.Seq, tv.Hex(cc["raw"]), false); got != want(cc) {
			t.Errorf("reject %s: got %s, want %s", tv.Str(cc["name"]), got, want(cc))
		}
	}
}

// A revision the server holds whose bytes it has cleared still sets the rev to follow.
func TestClearedHeld(t *testing.T) {
	so := tv.Obj(tv.Load(t)["stored_objects"])
	seq := tv.Int(so["log_seq"])
	lg := tv.MainLog(t).Upto(seq)
	for _, c := range tv.Arr(so["valid"]) {
		cc := tv.Obj(c)
		if want(cc) != "stored" {
			continue
		}
		raw := tv.Hex(cc["raw"])
		rev := tv.Num(cc["rev"])
		for _, tc := range []struct {
			held object.Held
			want string
		}{
			{object.Held{Rev: rev - 1}, "stored"},
			{object.Held{Rev: rev}, "stale_rev"}, // not a duplicate: the server no longer has the bytes
		} {
			_, out, err := object.Check(lg.States[seq], lg, tc.held, raw, false)
			got := reasonOf(err)
			if err == nil && out == object.Store {
				got = "stored"
			}
			if got != tc.want {
				t.Errorf("%s with rev %d cleared: got %s, want %s", tv.Str(cc["name"]), tc.held.Rev, got, tc.want)
			}
		}
	}
}

func FuzzCheck(f *testing.F) {
	so := tv.Obj(tv.Load(f)["stored_objects"])
	for _, g := range []string{"valid", "invalid", "server_rejects"} {
		for _, c := range tv.Arr(so[g]) {
			f.Add(tv.Hex(tv.Obj(c)["raw"]))
		}
	}
	seq := tv.Int(so["log_seq"])
	lg := tv.MainLog(f).Upto(seq)
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, repair := range []bool{false, true} {
			sv := server{}
			r := sv.check(lg, seq, raw, repair)
			if r == "" {
				t.Fatal("a refusal without a reason code")
			}
			if r != "stored" {
				continue
			}
			if got := sv.check(lg, seq, raw, repair); got != "duplicate" {
				t.Fatalf("posting the same bytes again: %s", got)
			}
		}
	})
}
