// SPDX-License-Identifier: AGPL-3.0-or-later

// Package storetest holds the tests of what a store.Store promises, and gives other tests one.
package storetest

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/sqlstore"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
)

// New returns an empty store as the server uses it, SQLite, in a folder of the test's own.
func New(t *testing.T) store.Store {
	t.Helper()
	s, err := sqlstore.Open(filepath.Join(t.TempDir(), "kinfold.db"))
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

// Run runs every test, each on a new, empty store.
func Run(t *testing.T) {
	for _, c := range []struct {
		name string
		fn   func(*testing.T, store.Store)
	}{
		{"Records", records},
		{"Circles", circles},
		{"ClosedCircle", closedCircle},
		{"Envelopes", envelopes},
		{"Invites", invites},
		{"Watches", watches},
		{"Shares", shares},
		{"Objects", objects},
		{"Pushes", pushes},
		{"FailedUpdateLeavesNothing", failedUpdate},
		{"PanicLeavesNothing", panicking},
		{"Sweep", sweeping},
		{"CircleBytes", circleBytes},
		{"AccountShare", accountShare},
	} {
		t.Run(c.name, func(t *testing.T) { c.fn(t, New(t)) })
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func update(t *testing.T, s store.Store, fn func(store.Tx) error) {
	t.Helper()
	must(t, s.Update(fn))
}

func view(t *testing.T, s store.Store, fn func(store.Tx) error) {
	t.Helper()
	must(t, s.View(fn))
}

func id(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }

// entries returns the raw entries of the vectors' main log and, after base, of a case.
func entries(t *testing.T, caseName string) [][]byte {
	log := tv.Obj(tv.Load(t)["log"])
	var out [][]byte
	for _, e := range tv.Arr(log["entries"]) {
		out = append(out, tv.Hex(tv.Obj(e)["raw"]))
	}
	if caseName == "" {
		return out
	}
	for _, c := range tv.Arr(log["cases"]) {
		if cc := tv.Obj(c); tv.Str(cc["name"]) == caseName {
			out = out[:tv.Int(cc["base_seq"])+1]
			for _, e := range tv.Arr(cc["entries"]) {
				out = append(out, tv.Hex(tv.Obj(e)["raw"]))
			}
			return out
		}
	}
	t.Fatalf("no log case %s", caseName)
	return nil
}

// states replays entries in public mode.
func states(t *testing.T, raws [][]byte) []*memberlog.State {
	var out []*memberlog.State
	s := memberlog.New()
	for i, raw := range raws {
		ns, _, err := memberlog.Apply(s, raw)
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		s = ns
		out = append(out, s)
	}
	return out
}

// load stores a circle from raws, entry i appended at time at+i.
func load(t *testing.T, s store.Store, raws [][]byte, at uint64) *memberlog.State {
	sts := states(t, raws)
	update(t, s, func(tx store.Tx) error {
		if err := tx.CreateCircle(store.Circle{ID: sts[0].CircleID, State: sts[0], CreatedAt: at}, raws[0]); err != nil {
			return err
		}
		for i := 1; i < len(raws); i++ {
			if err := tx.AppendEntry(sts[0].CircleID, raws[i], sts[i], at+uint64(i)); err != nil {
				return err
			}
		}
		return nil
	})
	return sts[len(sts)-1]
}

func sameState(t *testing.T, got, want *memberlog.State) {
	t.Helper()
	if got == nil || !reflect.DeepEqual(got.PublicJSON(), want.PublicJSON()) || got.RecvChanged != want.RecvChanged {
		t.Fatalf("state at seq %d differs from the one stored", want.Seq)
	}
}

// ---- tests ----

func records(t *testing.T, s store.Store) {
	view(t, s, func(tx store.Tx) error {
		if st, err := tx.Settings(); err != nil || st != (store.Settings{}) {
			t.Errorf("a new store's settings: %+v %v", st, err)
		}
		return nil
	})
	acc := store.Account{ID: id(1), IK: id(2), Chain: []byte("chain"), CreatedAt: 5, Nickname: "the Singhs"}
	rec := store.Device{ID: id(3), Account: id(1), Kind: 4, DSK: id(5), Cert: []byte("cert"), CreatedAt: 6, LastSeenAt: 7,
		Nickname: "kitchen display"}
	phone := store.Device{ID: id(4), Account: id(1), Kind: 1, DSK: id(6), Cert: []byte("cert"), Bundle: []byte("bundle"), Removed: true}
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutSettings(store.Settings{MemberTokens: true, RepairUntil: 1 << 50, RepairFrom: 1 << 49, LastBackupAt: 77, SilencesAt: 78, WebTileRanges: true,
			Limits: `{"search_per_minute":5}`}))
		must(t, tx.PutToken(store.Token{Hash: id(8), CreatedAt: 2, ExpiresAt: 9}))
		must(t, tx.PutToken(store.Token{Hash: id(7), CreatedAt: 1, ExpiresAt: 9, Spent: true, Invite: id(9)}))
		must(t, tx.PutAccount(acc))
		must(t, tx.PutAccount(store.Account{ID: id(2), IK: id(2), Operator: true}))
		must(t, tx.PutDevice(phone))
		must(t, tx.PutDevice(rec))
		must(t, tx.PutDevice(store.Device{ID: id(9), Account: id(2), Kind: 1, DSK: id(1), Cert: []byte("c"), Bundle: []byte("b")}))
		must(t, tx.PutChallenge(store.Challenge{Challenge: id(10), Device: id(4), ExpiresAt: 60}))
		must(t, tx.PutSession(store.Session{Hash: id(11), Device: id(4), ExpiresAt: 100}))
		must(t, tx.PutSession(store.Session{Hash: id(12), Device: id(4), ExpiresAt: 100}))
		must(t, tx.PutSession(store.Session{Hash: id(13), Device: id(9), ExpiresAt: 100}))
		return nil
	})
	update(t, s, func(tx store.Tx) error {
		if st, _ := tx.Settings(); st != (store.Settings{MemberTokens: true, RepairUntil: 1 << 50, RepairFrom: 1 << 49, LastBackupAt: 77, SilencesAt: 78, WebTileRanges: true,
			Limits: `{"search_per_minute":5}`}) {
			t.Errorf("settings: %+v", st)
		}
		toks, _ := tx.Tokens()
		if len(toks) != 2 || !bytes.Equal(toks[0].Hash, id(7)) || !toks[0].Spent || !bytes.Equal(toks[0].Invite, id(9)) ||
			toks[1].Invite != nil || toks[1].Spent {
			t.Errorf("tokens, oldest first: %+v", toks)
		}
		must(t, tx.DeleteToken(id(8)))
		if err := tx.DeleteToken(id(8)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("deleting a missing token: %v", err)
		}
		if _, err := tx.Token(id(8)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a deleted token: %v", err)
		}
		if a, err := tx.Account(id(1)); err != nil || !reflect.DeepEqual(a, acc) {
			t.Errorf("account: %+v %v", a, err)
		}
		if a, _ := tx.Account(id(2)); !a.Operator || len(a.Chain) != 0 || a.Nickname != "" {
			t.Errorf("operator: %+v", a)
		}
		if accs, err := tx.Accounts(); err != nil || len(accs) != 2 || !reflect.DeepEqual(accs[0], acc) || !bytes.Equal(accs[1].ID, id(2)) {
			t.Errorf("accounts, by ID: %+v %v", accs, err)
		}
		devs, _ := tx.DevicesOf(id(1))
		if len(devs) != 2 || !reflect.DeepEqual(devs[0], rec) || !reflect.DeepEqual(devs[1], phone) || devs[0].Bundle != nil {
			t.Errorf("devices, by ID: %+v", devs)
		}
		must(t, tx.DeleteDevice(id(3)))
		if _, err := tx.Device(id(3)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a deleted device: %v", err)
		}
		must(t, tx.DeleteAccount(id(2)))
		if _, err := tx.Account(id(2)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a deleted account: %v", err)
		}
		// A challenge can be read without spending it, and works once.
		if c, err := tx.Challenge(id(10)); err != nil || !bytes.Equal(c.Device, id(4)) || c.ExpiresAt != 60 {
			t.Errorf("challenge read: %+v %v", c, err)
		}
		if _, err := tx.Challenge(id(12)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("an unknown challenge: %v", err)
		}
		if c, err := tx.TakeChallenge(id(10)); err != nil || !bytes.Equal(c.Device, id(4)) || c.ExpiresAt != 60 {
			t.Errorf("challenge: %+v %v", c, err)
		}
		if _, err := tx.TakeChallenge(id(10)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a challenge taken twice: %v", err)
		}
		must(t, tx.DeleteSession(id(11)))
		must(t, tx.DeleteSessionsOf(id(4)))
		for n, want := range map[byte]bool{11: false, 12: false, 13: true} {
			if _, err := tx.Session(id(n)); (err == nil) != want {
				t.Errorf("session %d: %v", n, err)
			}
		}
		return nil
	})
	// Ending the logins takes every session and every challenge, and nothing else.
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutChallenge(store.Challenge{Challenge: id(14), Device: id(4), ExpiresAt: 60}))
		must(t, tx.PutSession(store.Session{Hash: id(15), Device: id(4), ExpiresAt: 100}))
		must(t, tx.EndLogins())
		return nil
	})
	view(t, s, func(tx store.Tx) error {
		for _, n := range []byte{13, 15} {
			if _, err := tx.Session(id(n)); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("session %d after the logins ended: %v", n, err)
			}
		}
		if _, err := tx.Challenge(id(14)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a challenge after the logins ended: %v", err)
		}
		if d, err := tx.Device(id(4)); err != nil || !reflect.DeepEqual(d, phone) {
			t.Errorf("the device after the logins ended: %+v %v", d, err)
		}
		return nil
	})
}

func circles(t *testing.T, s store.Store) {
	raws := entries(t, "")
	sts := states(t, raws)
	cid := sts[0].CircleID
	view(t, s, func(tx store.Tx) error {
		if _, err := tx.Circle(cid); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a missing circle: %v", err)
		}
		if cs, err := tx.Circles(); err != nil || len(cs) != 0 {
			t.Errorf("circles in a new store: %d %v", len(cs), err)
		}
		if _, err := tx.Entries(cid, -1, 10, 1<<20); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("entries of a missing circle: %v", err)
		}
		if _, _, err := tx.SeqOf(cid, id(1)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("SeqOf in a missing circle: %v", err)
		}
		return nil
	})
	load(t, s, raws[:8], 1000)
	update(t, s, func(tx store.Tx) error {
		// Each append is visible in the transaction that makes it.
		for i := 8; i < len(raws); i++ {
			must(t, tx.AppendEntry(cid, raws[i], sts[i], 1000+uint64(i)))
			c, err := tx.Circle(cid)
			must(t, err)
			sameState(t, c.State, sts[i])
		}
		return nil
	})
	view(t, s, func(tx store.Tx) error {
		c, err := tx.Circle(cid)
		must(t, err)
		sameState(t, c.State, sts[len(sts)-1])
		if !bytes.Equal(c.ID, cid) || c.CreatedAt != 1000 {
			t.Errorf("circle: %x %d", c.ID, c.CreatedAt)
		}
		all, _ := tx.Entries(cid, -1, 1024, 1<<20)
		if len(all) != len(raws) {
			t.Fatalf("%d entries", len(all))
		}
		for i, raw := range raws {
			if !bytes.Equal(all[i], raw) {
				t.Fatalf("entry %d", i)
			}
			if seq, ok, err := tx.SeqOf(cid, memberlog.Hash(raw)); err != nil || !ok || seq != int64(i) {
				t.Errorf("SeqOf entry %d: %d %v %v", i, seq, ok, err)
			}
		}
		if _, ok, err := tx.SeqOf(cid, id(1)); ok || err != nil {
			t.Errorf("SeqOf an unknown hash: %v %v", ok, err)
		}
		page, _ := tx.Entries(cid, 3, 2, 1<<20)
		if len(page) != 2 || !bytes.Equal(page[0], raws[4]) || !bytes.Equal(page[1], raws[5]) {
			t.Error("entries after 3, two of them")
		}
		page, _ = tx.Entries(cid, 3, 10, len(raws[4])+len(raws[5]))
		if len(page) != 2 {
			t.Errorf("a byte limit that fits two entries gave %d", len(page))
		}
		if page, _ = tx.Entries(cid, 3, 10, 1); len(page) != 1 {
			t.Errorf("a byte limit gives at least one entry, not %d", len(page))
		}
		if page, _ = tx.Entries(cid, int64(len(raws)-1), 10, 1<<20); len(page) != 0 {
			t.Error("entries after the head")
		}
		// Every member finds the circle; nobody else does.
		for acc := range sts[len(sts)-1].Members {
			cs, err := tx.CirclesOf([]byte(acc))
			if err != nil || len(cs) != 1 || !bytes.Equal(cs[0].ID, cid) {
				t.Errorf("CirclesOf a member: %d %v", len(cs), err)
			} else {
				sameState(t, cs[0].State, sts[len(sts)-1])
			}
		}
		if cs, _ := tx.CirclesOf(id(1)); len(cs) != 0 {
			t.Error("CirclesOf someone else")
		}
		if cs, err := tx.Circles(); err != nil || len(cs) != 1 || !bytes.Equal(cs[0].ID, cid) {
			t.Errorf("every circle: %d %v", len(cs), err)
		} else {
			sameState(t, cs[0].State, sts[len(sts)-1])
		}
		return nil
	})
	rm := store.Removal{Circle: cid, Device: id(5), Account: id(1), Seq: 7, At: 1007}
	unowned := store.Removal{Circle: cid, Device: id(7), Seq: 8, At: 1008} // the store doesn't know whose it was
	update(t, s, func(tx store.Tx) error { return errors.Join(tx.PutRemoval(rm), tx.PutRemoval(unowned)) })
	view(t, s, func(tx store.Tx) error {
		if r, err := tx.Removal(cid, id(5)); err != nil || !reflect.DeepEqual(r, rm) {
			t.Errorf("removal: %+v %v", r, err)
		}
		if r, err := tx.Removal(cid, id(7)); err != nil || !reflect.DeepEqual(r, unowned) || r.Account != nil {
			t.Errorf("a removal without an account: %+v %v", r, err)
		}
		if _, err := tx.Removal(cid, id(6)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a missing removal: %v", err)
		}
		return nil
	})
}

// The last member leaves: the circle stays, with no one in it, until a sweep (below).
func closedCircle(t *testing.T, s store.Store) {
	raws := entries(t, "accepted_last_member_leaves")
	sts := states(t, raws)
	before := sts[13]
	last := len(raws) - 1
	load(t, s, raws[:last], 1000)
	// What the circle holds goes when its last member leaves; another circle's stays.
	cid, other := sts[0].CircleID, id(9)
	update(t, s, func(tx store.Tx) error {
		for _, c := range [][]byte{cid, other} {
			if _, err := tx.PutEnvelope(store.Envelope{Circle: c, Sender: id(4), Recipients: [][]byte{id(4)}, ExpiresAt: 1 << 40, Raw: []byte{1}}); err != nil {
				return err
			}
			if _, err := tx.PutObject(store.Object{Circle: c, ID: id(5), Rev: 1, Raw: []byte{2}, Owner: id(6), Author: id(4)}, 1000); err != nil {
				return err
			}
		}
		return tx.AppendEntry(cid, raws[last], sts[last], 1000+uint64(last))
	})
	view(t, s, func(tx store.Tx) error {
		if es, _, _ := tx.Inbox(id(4), [][]byte{cid, other}, 0, 10, 1<<20, 2000); len(es) != 1 || !bytes.Equal(es[0].Circle, other) {
			t.Errorf("after the last member left, %d envelopes are held", len(es))
		}
		if _, err := tx.Object(cid, id(5)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the closed circle's object: %v", err)
		}
		if _, err := tx.Object(other, id(5)); err != nil {
			t.Errorf("another circle's object: %v", err)
		}
		return nil
	})
	view(t, s, func(tx store.Tx) error {
		c, err := tx.Circle(sts[0].CircleID)
		must(t, err)
		sameState(t, c.State, sts[len(sts)-1])
		if len(c.State.Members) != 0 {
			t.Fatal("the circle isn't closed")
		}
		for acc := range before.Members {
			if cs, _ := tx.CirclesOf([]byte(acc)); len(cs) != 0 {
				t.Error("a member who left still finds the circle")
			}
		}
		if cs, err := tx.Circles(); err != nil || len(cs) != 1 || len(cs[0].State.Members) != 0 || cs[0].CreatedAt != c.CreatedAt {
			t.Errorf("every circle, closed ones too: %+v %v", cs, err)
		}
		return nil
	})
}

func envelopes(t *testing.T, s store.Store) {
	cid, other := id(1), id(2)
	me, you := id(3), id(4)
	update(t, s, func(tx store.Tx) error {
		var last uint64
		put := func(e store.Envelope) {
			seq, err := tx.PutEnvelope(e)
			must(t, err)
			if seq <= last {
				t.Fatalf("envelope seq %d after %d", seq, last)
			}
			last = seq
		}
		for i := 0; i < 5; i++ {
			put(store.Envelope{Circle: cid, Sender: you, Recipients: [][]byte{me, you}, ReceivedAt: 7, ExpiresAt: 1000, Raw: make([]byte, 100)})
			put(store.Envelope{Circle: other, Sender: you, Recipients: [][]byte{me}, ExpiresAt: 1000, Raw: make([]byte, 100)})
			put(store.Envelope{Circle: cid, Sender: me, Recipients: [][]byte{you}, ExpiresAt: 1000, Raw: []byte{1}})
		}
		put(store.Envelope{Circle: cid, Sender: you, Recipients: [][]byte{me}, ExpiresAt: 10, Raw: []byte{2}})
		return nil
	})
	view(t, s, func(tx store.Tx) error {
		page, more, _ := tx.Inbox(me, [][]byte{cid}, 0, 2, 1<<20, 50)
		if len(page) != 2 || !more || page[0].ReceivedAt != 7 || len(page[0].Raw) != 100 || !bytes.Equal(page[0].Circle, cid) {
			t.Fatalf("first page: %d, more %v", len(page), more)
		}
		rest, more, _ := tx.Inbox(me, [][]byte{cid}, page[1].Seq, 10, 1<<20, 50)
		if len(rest) != 3 || more || rest[0].Seq <= page[1].Seq {
			t.Fatalf("rest: %d, more %v (the expired one left out)", len(rest), more)
		}
		both, _, _ := tx.Inbox(me, [][]byte{other, cid}, 0, 100, 1<<20, 50)
		if len(both) != 10 || !slices.IsSortedFunc(both, func(a, b store.Envelope) int { return int(a.Seq) - int(b.Seq) }) {
			t.Fatalf("two circles: %d, in order of arrival", len(both))
		}
		small, more, _ := tx.Inbox(me, [][]byte{cid}, 0, 10, 150, 50)
		if len(small) != 1 || !more {
			t.Fatalf("a byte limit: %d, more %v", len(small), more)
		}
		if early, _, _ := tx.Inbox(me, [][]byte{cid}, 0, 10, 1<<20, 9); len(early) != 6 {
			t.Fatalf("before the short one expires: %d", len(early))
		}
		if none, more, _ := tx.Inbox(me, nil, 0, 10, 1<<20, 50); len(none) != 0 || more {
			t.Fatal("no circles, no records")
		}
		return nil
	})
	// The replay record takes any u64 seq.
	big := uint64(1)<<63 + 5
	r := store.SeenRecord{Digest: [32]byte{9}, ReceivedAt: 11, KeepUntil: 12}
	update(t, s, func(tx store.Tx) error { return tx.PutSeen(cid, you, big, r) })
	view(t, s, func(tx store.Tx) error {
		if got, ok, err := tx.Seen(cid, you, big); err != nil || !ok || got != r {
			t.Errorf("seen: %+v %v %v", got, ok, err)
		}
		for _, k := range []struct {
			c, s []byte
			n    uint64
		}{{other, you, big}, {cid, me, big}, {cid, you, 5}} {
			if _, ok, _ := tx.Seen(k.c, k.s, k.n); ok {
				t.Error("a record under another key")
			}
		}
		return nil
	})
}

func invites(t *testing.T, s store.Store) {
	a := store.Invite{ID: id(2), Circle: id(1), Account: id(3), ExpiresAt: 100}
	b := store.Invite{ID: id(1), Circle: id(1), Account: id(3), ExpiresAt: 200, Requests: [][]byte{[]byte("r1"), []byte("r2")},
		Askers: [][]byte{id(4)}, Used: true, Result: []byte("result"), ResultAt: 150, Ended: true}
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutInvite(a))
		must(t, tx.PutInvite(b))
		return tx.PutInvite(store.Invite{ID: id(3), Circle: id(9), Account: id(3), ExpiresAt: 100})
	})
	view(t, s, func(tx store.Tx) error {
		if got, err := tx.Invite(id(1)); err != nil || !reflect.DeepEqual(got, b) {
			t.Errorf("invite: %+v %v", got, err)
		}
		got, _ := tx.Invite(id(2))
		if len(got.Requests) != 0 || len(got.Askers) != 0 || got.Result != nil || got.Used || got.Ended {
			t.Errorf("an empty invite: %+v", got)
		}
		if _, err := tx.Invite(id(4)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a missing invite: %v", err)
		}
		of, _ := tx.InvitesOf(id(1))
		if len(of) != 2 || !bytes.Equal(of[0].ID, id(1)) || !bytes.Equal(of[1].ID, id(2)) {
			t.Errorf("InvitesOf, by ID: %d", len(of))
		}
		return nil
	})
	// Writing an invite again replaces it.
	b.Requests, b.Result = nil, nil
	update(t, s, func(tx store.Tx) error { return tx.PutInvite(b) })
	view(t, s, func(tx store.Tx) error {
		if got, _ := tx.Invite(id(1)); len(got.Requests) != 0 || got.Result != nil {
			t.Errorf("a replaced invite: %+v", got)
		}
		return nil
	})
}

func watches(t *testing.T, s store.Store) {
	w := func(c, d, by byte) store.Watch {
		return store.Watch{Circle: id(c), Device: id(d), Watcher: id(by), Grant: []byte{c, d, by}, AfterMin: 15, IssuedAt: 4,
			NotAfter: 1 << 40, Since: 5}
	}
	update(t, s, func(tx store.Tx) error {
		for _, v := range []store.Watch{w(1, 3, 9), w(1, 2, 9), w(1, 2, 8), w(2, 2, 9)} {
			must(t, tx.PutWatch(v))
		}
		v := w(1, 3, 7)
		v.WokeAt, v.Alerted, v.Revoked, v.RevokedAt, v.Told = 6, true, true, 7, [][]byte{id(21), id(22)}
		return tx.PutWatch(v)
	})
	view(t, s, func(tx store.Tx) error {
		in, _ := tx.WatchesIn(id(1))
		var order []byte
		for _, v := range in {
			order = append(order, v.Device[0], v.Watcher[0])
		}
		if !bytes.Equal(order, []byte{2, 8, 2, 9, 3, 7, 3, 9}) {
			t.Errorf("watches in a circle, by device then watcher: %v", order)
		}
		if all, _ := tx.Watches(); len(all) != 5 {
			t.Errorf("%d watches in all", len(all))
		}
		got, err := tx.Watch(id(1), id(3), id(7))
		want := w(1, 3, 7)
		want.WokeAt, want.Alerted, want.Revoked, want.RevokedAt, want.Told = 6, true, true, 7, [][]byte{id(21), id(22)}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("watch: %+v %v", got, err)
		}
		if _, err := tx.Watch(id(1), id(3), id(6)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a missing watch: %v", err)
		}
		if _, ok, err := tx.LastHeard(id(1), id(2)); ok || err != nil {
			t.Error("heard before anything was")
		}
		return nil
	})
	// Hearing from a device starts the silence of every watch on it over, in that circle.
	update(t, s, func(tx store.Tx) error {
		v := w(1, 2, 9)
		v.WokeAt, v.Alerted, v.Told = 7, true, [][]byte{id(21)}
		must(t, tx.PutWatch(v))
		return tx.Heard(id(1), id(2), 50)
	})
	view(t, s, func(tx store.Tx) error {
		for _, k := range [][3]byte{{1, 2, 9}, {1, 2, 8}} {
			if v, _ := tx.Watch(id(k[0]), id(k[1]), id(k[2])); v.Since != 50 || v.WokeAt != 0 || v.Alerted || v.Told != nil {
				t.Errorf("watch %v after the device was heard: %+v", k, v)
			}
		}
		if v, _ := tx.Watch(id(2), id(2), id(9)); v.Since != 5 {
			t.Error("hearing in one circle reset a watch in another")
		}
		if at, ok, _ := tx.LastHeard(id(1), id(2)); !ok || at != 50 {
			t.Errorf("last heard: %d %v", at, ok)
		}
		return nil
	})
	update(t, s, func(tx store.Tx) error { return tx.DeleteWatch(id(1), id(2), id(8)) })
	view(t, s, func(tx store.Tx) error {
		if _, err := tx.Watch(id(1), id(2), id(8)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a deleted watch: %v", err)
		}
		return nil
	})
}

func shares(t *testing.T, s store.Store) {
	a := store.Share{ID: id(2), Account: id(1), Device: id(3), ExpiresAt: 100}
	b := store.Share{ID: id(1), Account: id(1), Device: id(3), ExpiresAt: 200, Update: []byte("update"), Seq: 1 << 63,
		Views: 7, LastView: 150, Ended: true}
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutShare(a))
		must(t, tx.PutShare(b))
		return tx.PutShare(store.Share{ID: id(3), Account: id(1), Device: id(4), ExpiresAt: 100})
	})
	view(t, s, func(tx store.Tx) error {
		if got, err := tx.Share(id(1)); err != nil || !reflect.DeepEqual(got, b) {
			t.Errorf("share: %+v %v", got, err)
		}
		if got, _ := tx.Share(id(2)); got.Update != nil || got.Ended || got.Views != 0 {
			t.Errorf("a new share: %+v", got)
		}
		if _, err := tx.Share(id(4)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a missing share: %v", err)
		}
		of, _ := tx.SharesOf(id(3))
		if len(of) != 2 || !bytes.Equal(of[0].ID, id(1)) || !bytes.Equal(of[1].ID, id(2)) {
			t.Errorf("SharesOf, by ID: %d", len(of))
		}
		return nil
	})
}

func objects(t *testing.T, s store.Store) {
	c1, c2 := id(1), id(2)
	acc, bcc := id(3), id(4)
	a := store.Object{Circle: c1, ID: id(1), Rev: 1, Raw: []byte("aaa"), Owner: acc, Author: id(5)}
	b := store.Object{Circle: c1, ID: id(2), Rev: 1 << 63, Raw: []byte("bbbbb"), Owner: bcc, Author: id(6)}
	c := store.Object{Circle: c2, ID: id(1), Rev: 7, Raw: []byte("c"), Owner: acc, Author: id(5)}
	put := func(tx store.Tx, o *store.Object, now uint64) {
		seq, err := tx.PutObject(*o, now)
		must(t, err)
		o.Seq = seq
	}
	update(t, s, func(tx store.Tx) error {
		put(tx, &a, 5)
		put(tx, &b, 5)
		put(tx, &c, 5)
		return nil
	})
	if a.Seq < 5000 || b.Seq != a.Seq+1 || c.Seq != b.Seq+1 {
		t.Errorf("seqs %d %d %d: at least now·1000, then one more each", a.Seq, b.Seq, c.Seq)
	}
	view(t, s, func(tx store.Tx) error {
		if got, err := tx.Object(c1, id(2)); err != nil || !reflect.DeepEqual(got, b) {
			t.Errorf("object: %+v %v", got, err)
		}
		if _, err := tx.Object(c2, id(2)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a missing object: %v", err)
		}
		for _, tc := range []struct {
			after      uint64
			limit, max int
			want       []store.Object
			more       bool
		}{
			{0, 10, 1 << 20, []store.Object{a, b}, false},
			{0, 1, 1 << 20, []store.Object{a}, true},
			{a.Seq, 10, 1 << 20, []store.Object{b}, false},
			{0, 10, 4, []store.Object{a}, true},
			{0, 10, 1, []store.Object{a}, true}, // at least one
			{b.Seq, 10, 1 << 20, nil, false},
		} {
			got, more, err := tx.Objects(c1, tc.after, tc.limit, tc.max)
			if err != nil || more != tc.more || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("objects after %d, %d, %d bytes: %+v %v %v", tc.after, tc.limit, tc.max, got, more, err)
			}
		}
		for _, tc := range []struct {
			circle, owner []byte
			n, size       int
		}{{c1, acc, 1, 3}, {c1, bcc, 1, 5}, {c1, nil, 2, 8}, {c2, acc, 1, 1}, {c2, bcc, 0, 0}} {
			if n, size, err := tx.ObjectUsage(tc.circle, tc.owner); err != nil || n != tc.n || size != tc.size {
				t.Errorf("usage of %x in %x: %d, %d bytes %v", tc.owner, tc.circle, n, size, err)
			}
		}
		return nil
	})
	// A later revision replaces the one held, and comes after it even if the clock went back.
	a2 := a
	a2.Rev, a2.Raw, a2.Author = 2, []byte("aaaa"), id(6)
	update(t, s, func(tx store.Tx) error { put(tx, &a2, 1); return nil })
	if a2.Seq != c.Seq+1 {
		t.Errorf("seq %d after the clock went back, want %d", a2.Seq, c.Seq+1)
	}
	// Orphans are marked once, only where the device wrote the latest revision.
	update(t, s, func(tx store.Tx) error {
		must(t, tx.OrphanObjects(c1, id(5), 100)) // wrote revision 1 of a only
		must(t, tx.OrphanObjects(c1, id(6), 100))
		return tx.OrphanObjects(c1, id(6), 200)
	})
	view(t, s, func(tx store.Tx) error {
		ga, _ := tx.Object(c1, id(1))
		gb, _ := tx.Object(c1, id(2))
		gc, _ := tx.Object(c2, id(1))
		if ga.Orphaned != 100 || gb.Orphaned != 100 || gc.Orphaned != 0 {
			t.Errorf("orphaned at %d %d %d", ga.Orphaned, gb.Orphaned, gc.Orphaned)
		}
		return nil
	})
	// A failed update leaves nothing.
	if err := s.Update(func(tx store.Tx) error {
		if _, err := tx.PutObject(store.Object{Circle: c2, ID: id(9), Rev: 1, Raw: []byte("x"), Owner: acc, Author: id(5)}, 1<<40); err != nil {
			return err
		}
		return errors.New("no")
	}); err == nil {
		t.Fatal("the update didn't fail")
	}
	view(t, s, func(tx store.Tx) error {
		if _, err := tx.Object(c2, id(9)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("an object from a failed update: %v", err)
		}
		return nil
	})
	update(t, s, func(tx store.Tx) error {
		o := store.Object{Circle: c2, ID: id(8), Rev: 1, Raw: []byte("y"), Owner: acc, Author: id(5)}
		put(tx, &o, 0)
		if o.Seq != a2.Seq+1 {
			t.Errorf("seq %d after a failed update, want %d", o.Seq, a2.Seq+1)
		}
		return nil
	})
	// Clearing keeps the ID and rev, and the object is no longer served or counted.
	var n store.Swept
	r := store.Retention{Orphans: 50}
	update(t, s, func(tx store.Tx) (err error) { n, err = tx.Sweep(149, r); return })
	if n.Cleared != 0 {
		t.Errorf("cleared %d too early", n.Cleared)
	}
	update(t, s, func(tx store.Tx) (err error) { n, err = tx.Sweep(150, r); return })
	if n.Cleared != 2 {
		t.Errorf("cleared %d, want 2", n.Cleared)
	}
	view(t, s, func(tx store.Tx) error {
		got, err := tx.Object(c1, id(2))
		if err != nil || got.Raw != nil || got.Rev != 1<<63 || got.Orphaned != 0 || got.Seq != b.Seq {
			t.Errorf("a cleared object: %+v %v", got, err)
		}
		if objs, _, _ := tx.Objects(c1, 0, 10, 1<<20); len(objs) != 0 {
			t.Errorf("%d cleared objects listed", len(objs))
		}
		if k, size, _ := tx.ObjectUsage(c1, nil); k != 0 || size != 0 {
			t.Errorf("cleared objects counted: %d, %d bytes", k, size)
		}
		return nil
	})
}

func pushes(t *testing.T, s store.Store) {
	relay := store.PushReg{Device: id(1), Kind: "relay", Notify: []byte("notify"), Locate: []byte("locate")}
	web := store.PushReg{Device: id(2), Kind: "webpush", Endpoint: "https://push.example/x", P256dh: id(3), Auth: id(4)}
	apple := store.PushReg{Device: id(5), Kind: "apns", Notify: []byte("token"), Environment: "sandbox"}
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutPush(relay))
		must(t, tx.PutPush(apple))
		return tx.PutPush(web)
	})
	view(t, s, func(tx store.Tx) error {
		if got, err := tx.Push(id(1)); err != nil || !reflect.DeepEqual(got, relay) {
			t.Errorf("relay registration: %+v %v", got, err)
		}
		if got, err := tx.Push(id(2)); err != nil || !reflect.DeepEqual(got, web) {
			t.Errorf("webpush registration: %+v %v", got, err)
		}
		if got, err := tx.Push(id(5)); err != nil || !reflect.DeepEqual(got, apple) {
			t.Errorf("apns registration: %+v %v", got, err)
		}
		return nil
	})
	// A new registration replaces the old one whole.
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutPush(store.PushReg{Device: id(1), Kind: "relay", Notify: []byte("other")}))
		return tx.DeletePush(id(2))
	})
	view(t, s, func(tx store.Tx) error {
		if got, _ := tx.Push(id(1)); got.Locate != nil || string(got.Notify) != "other" {
			t.Errorf("replaced: %+v", got)
		}
		if _, err := tx.Push(id(2)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("deleted: %v", err)
		}
		return nil
	})
}

// A transaction that fails leaves nothing behind, whatever it wrote.
func failedUpdate(t *testing.T, s store.Store) {
	raws := entries(t, "")
	sts := states(t, raws[:2])
	cid := sts[0].CircleID
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutToken(store.Token{Hash: id(1), ExpiresAt: 10}))
		must(t, tx.PutAccount(store.Account{ID: id(1), IK: id(1)}))
		return tx.CreateCircle(store.Circle{ID: cid, State: sts[0]}, raws[0])
	})
	boom := errors.New("boom")
	err := s.Update(func(tx store.Tx) error {
		tok, _ := tx.Token(id(1))
		tok.Spent = true
		must(t, tx.PutToken(tok))
		must(t, tx.DeleteAccount(id(1)))
		must(t, tx.PutAccount(store.Account{ID: id(2), IK: id(2)}))
		must(t, tx.PutSettings(store.Settings{MemberTokens: true}))
		must(t, tx.AppendEntry(cid, raws[1], sts[1], 5))
		if _, err := tx.PutEnvelope(store.Envelope{Circle: cid, Sender: id(4), Recipients: [][]byte{id(4)}, ExpiresAt: 100, Raw: []byte{1}}); err != nil {
			t.Fatal(err)
		}
		must(t, tx.PutSeen(cid, id(4), 1, store.SeenRecord{}))
		must(t, tx.PutInvite(store.Invite{ID: id(5), Circle: cid, Account: id(1)}))
		if _, err := tx.TakeChallenge(id(6)); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("a missing challenge")
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Update returned %v", err)
	}
	unchanged(t, s, cid, raws[0])

	// The next envelope still gets a number above any it has given out.
	var seq uint64
	update(t, s, func(tx store.Tx) (err error) {
		seq, err = tx.PutEnvelope(store.Envelope{Circle: cid, Sender: id(4), Recipients: [][]byte{id(4)}, ExpiresAt: 100, Raw: []byte{1}})
		return err
	})
	if seq == 0 {
		t.Error("envelope seq 0")
	}
}

func unchanged(t *testing.T, s store.Store, cid, genesis []byte) {
	t.Helper()
	view(t, s, func(tx store.Tx) error {
		if tok, _ := tx.Token(id(1)); tok.Spent {
			t.Error("the token stayed spent")
		}
		if _, err := tx.Account(id(1)); err != nil {
			t.Error("the deleted account stayed deleted")
		}
		if _, err := tx.Account(id(2)); err == nil {
			t.Error("the new account stayed")
		}
		if st, _ := tx.Settings(); st.MemberTokens {
			t.Error("the settings stayed")
		}
		c, err := tx.Circle(cid)
		must(t, err)
		es, _ := tx.Entries(cid, -1, 10, 1<<20)
		if c.State.Seq != 0 || len(es) != 1 || !bytes.Equal(es[0], genesis) {
			t.Error("the appended entry stayed")
		}
		if cs, _ := tx.CirclesOf([]byte(firstMember(c.State))); len(cs) != 1 || cs[0].State.Seq != 0 {
			t.Error("CirclesOf shows the appended entry")
		}
		if envs, _, _ := tx.Inbox(id(4), [][]byte{cid}, 0, 10, 1<<20, 0); len(envs) != 0 {
			t.Error("the envelope stayed")
		}
		if _, ok, _ := tx.Seen(cid, id(4), 1); ok {
			t.Error("the replay record stayed")
		}
		if _, err := tx.Invite(id(5)); err == nil {
			t.Error("the invite stayed")
		}
		return nil
	})
}

func firstMember(s *memberlog.State) string {
	for acc := range s.Members {
		return acc
	}
	return ""
}

// A transaction that panics leaves nothing behind either, and the store keeps working.
func panicking(t *testing.T, s store.Store) {
	raws := entries(t, "")
	sts := states(t, raws[:2])
	cid := sts[0].CircleID
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutToken(store.Token{Hash: id(1), ExpiresAt: 10}))
		must(t, tx.PutAccount(store.Account{ID: id(1), IK: id(1)}))
		return tx.CreateCircle(store.Circle{ID: cid, State: sts[0]}, raws[0])
	})
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		s.Update(func(tx store.Tx) error {
			must(t, tx.DeleteAccount(id(1)))
			must(t, tx.PutAccount(store.Account{ID: id(2), IK: id(2)}))
			must(t, tx.AppendEntry(cid, raws[1], sts[1], 5))
			panic("boom")
		})
	}()
	unchanged(t, s, cid, raws[0])
	update(t, s, func(tx store.Tx) error { return tx.AppendEntry(cid, raws[1], sts[1], 5) })
}

func sweeping(t *testing.T, s store.Store) {
	const now = 1_000_000
	r := store.Retention{Removals: 1000, Results: 100, ClosedCircles: 5000, Orphans: 2000}
	raws := entries(t, "accepted_last_member_leaves")
	closed := load(t, s, raws, now-6000)
	closedAt := uint64(now-6000) + uint64(len(raws)-1) // when the last entry was appended
	open := load(t, s, entries(t, "accepted_genesis_bad_details"), now-9000)
	cid, oid := closed.CircleID, open.CircleID
	if bytes.Equal(cid, oid) {
		t.Fatal("one circle")
	}
	update(t, s, func(tx store.Tx) error {
		for i, exp := range []uint64{now, now + 1} { // the first runs out now, the second not yet
			n := byte(10 * (i + 1))
			must(t, tx.PutChallenge(store.Challenge{Challenge: id(n), Device: id(1), ExpiresAt: exp}))
			must(t, tx.PutSession(store.Session{Hash: id(n), Device: id(1), ExpiresAt: exp}))
			must(t, tx.PutToken(store.Token{Hash: id(n), ExpiresAt: exp}))
			if _, err := tx.PutEnvelope(store.Envelope{Circle: oid, Sender: id(2), Recipients: [][]byte{id(1)}, ExpiresAt: exp, Raw: []byte{n}}); err != nil {
				return err
			}
			must(t, tx.PutSeen(oid, id(1), uint64(n), store.SeenRecord{KeepUntil: exp}))
			must(t, tx.PutRemoval(store.Removal{Circle: oid, Device: id(n), At: exp - r.Removals}))
			// Invites: expired, with and without a result kept long enough or not.
			must(t, tx.PutInvite(store.Invite{ID: id(n), Circle: oid, Account: id(3), ExpiresAt: exp}))
			must(t, tx.PutInvite(store.Invite{ID: id(n + 1), Circle: oid, Account: id(3), ExpiresAt: now - 1, Result: []byte{1}, ResultAt: exp - r.Results}))
		}
		// Everything that names the closed circle goes with it, however fresh.
		if _, err := tx.PutEnvelope(store.Envelope{Circle: cid, Sender: id(2), Recipients: [][]byte{id(1)}, ExpiresAt: now + 9, Raw: []byte{1}}); err != nil {
			return err
		}
		must(t, tx.PutSeen(cid, id(1), 1, store.SeenRecord{KeepUntil: now + 9}))
		must(t, tx.PutRemoval(store.Removal{Circle: cid, Device: id(1), At: now}))
		must(t, tx.PutWatch(store.Watch{Circle: cid, Device: id(1), Watcher: id(2), Grant: []byte{1}, NotAfter: now + 9}))
		must(t, tx.Heard(cid, id(1), now))
		// Objects: the closed circle's go with it; an orphan is cleared when its time is up.
		for i, o := range []store.Object{
			{Circle: cid, ID: id(1), Rev: 1, Raw: []byte{1}, Owner: id(3), Author: id(1)},
			{Circle: oid, ID: id(1), Rev: 1, Raw: []byte{1}, Owner: id(3), Author: id(1), Orphaned: now - r.Orphans},
			{Circle: oid, ID: id(2), Rev: 1, Raw: []byte{1}, Owner: id(3), Author: id(1), Orphaned: now - r.Orphans + 1},
			{Circle: oid, ID: id(3), Rev: 1, Raw: []byte{1}, Owner: id(3), Author: id(2)},
		} {
			if _, err := tx.PutObject(o, uint64(i)); err != nil {
				return err
			}
		}
		// A revoked watch goes when its grant would have run out; an active one is left to the
		// silence check, which tells the watcher.
		must(t, tx.PutWatch(store.Watch{Circle: oid, Device: id(1), Watcher: id(2), Grant: []byte{1}, NotAfter: now, Revoked: true}))
		must(t, tx.PutWatch(store.Watch{Circle: oid, Device: id(1), Watcher: id(3), Grant: []byte{1}, NotAfter: now + 1, Revoked: true}))
		must(t, tx.PutWatch(store.Watch{Circle: oid, Device: id(1), Watcher: id(4), Grant: []byte{1}, NotAfter: now}))
		must(t, tx.PutShare(store.Share{ID: id(1), Account: id(1), Device: id(1), ExpiresAt: now}))
		must(t, tx.PutShare(store.Share{ID: id(2), Account: id(1), Device: id(1), ExpiresAt: now + 1}))
		return tx.PutInvite(store.Invite{ID: id(99), Circle: cid, Account: id(3), ExpiresAt: now + 9})
	})
	// Before the closed circle's time is up, nothing has run out.
	var n store.Swept
	update(t, s, func(tx store.Tx) (err error) { n, err = tx.Sweep(closedAt+r.ClosedCircles-1, r); return })
	if n != (store.Swept{}) {
		t.Errorf("swept %+v before anything ran out", n)
	}
	update(t, s, func(tx store.Tx) (err error) { n, err = tx.Sweep(now, r); return })
	want := store.Swept{Challenges: 1, Sessions: 1, Tokens: 1, Envelopes: 2, Seen: 2, Removals: 2, Invites: 3, Watches: 2, Shares: 1,
		Circles: 1, Objects: 1, Cleared: 1}
	if n != want {
		t.Errorf("swept %+v, want %+v", n, want)
	}
	update(t, s, func(tx store.Tx) error {
		if _, err := tx.TakeChallenge(id(10)); !errors.Is(err, store.ErrNotFound) {
			t.Error("a challenge that ran out")
		}
		if _, err := tx.TakeChallenge(id(20)); err != nil {
			t.Error("a challenge that hasn't run out")
		}
		for _, k := range []byte{10, 20} {
			_, errS := tx.Session(id(k))
			_, errT := tx.Token(id(k))
			_, okSeen, _ := tx.Seen(oid, id(1), uint64(k))
			_, errR := tx.Removal(oid, id(k))
			_, errI := tx.Invite(id(k))
			_, errI2 := tx.Invite(id(k + 1))
			if alive := k == 20; (errS == nil) != alive || (errT == nil) != alive || okSeen != alive || (errR == nil) != alive ||
				(errI == nil) != alive || (errI2 == nil) != alive {
				t.Errorf("records %d: %v %v %v %v %v %v", k, errS, errT, okSeen, errR, errI, errI2)
			}
		}
		if envs, _, _ := tx.Inbox(id(1), [][]byte{oid, cid}, 0, 10, 1<<20, 0); len(envs) != 1 || envs[0].Raw[0] != 20 {
			t.Errorf("%d envelopes left", len(envs))
		}
		if _, err := tx.Circle(cid); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the closed circle: %v", err)
		}
		if _, err := tx.Entries(cid, -1, 10, 1<<20); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the closed circle's entries: %v", err)
		}
		if _, err := tx.Circle(oid); err != nil {
			t.Errorf("the open circle: %v", err)
		}
		if ws, _ := tx.Watches(); len(ws) != 2 {
			t.Errorf("%d watches left, want the revoked one not yet run out and the active one", len(ws))
		}
		if _, ok, _ := tx.LastHeard(cid, id(1)); ok {
			t.Error("the closed circle's heard times stayed")
		}
		if _, err := tx.Object(cid, id(1)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the closed circle's object: %v", err)
		}
		if objs, _, _ := tx.Objects(oid, 0, 10, 1<<20); len(objs) != 2 {
			t.Errorf("%d objects served, want the orphan not yet due and the other", len(objs))
		}
		return nil
	})
	// A circle with members is never swept.
	update(t, s, func(tx store.Tx) (err error) { n, err = tx.Sweep(now+1_000_000_000, r); return })
	if n.Circles != 0 {
		t.Error("swept a circle with members")
	}
}

// A circle whose stored envelopes outgrow CircleBytes loses its oldest until they fit;
// other circles keep theirs.
func circleBytes(t *testing.T, s store.Store) {
	big, small, me := id(1), id(2), id(3)
	var bigSeqs []uint64
	update(t, s, func(tx store.Tx) error {
		for i := range 4 {
			seq, err := tx.PutEnvelope(store.Envelope{Circle: big, Sender: me, Recipients: [][]byte{me}, ExpiresAt: 1000,
				Raw: bytes.Repeat([]byte{byte(i)}, 100)})
			must(t, err)
			bigSeqs = append(bigSeqs, seq)
			if i < 2 {
				_, err = tx.PutEnvelope(store.Envelope{Circle: small, Sender: me, Recipients: [][]byte{me}, ExpiresAt: 1000,
					Raw: make([]byte, 100)})
				must(t, err)
			}
		}
		return nil
	})
	sweepWith := func(limit uint64) store.Swept {
		var n store.Swept
		update(t, s, func(tx store.Tx) (err error) { n, err = tx.Sweep(50, store.Retention{CircleBytes: limit}); return })
		return n
	}
	if n := sweepWith(0); n.Dropped != 0 {
		t.Fatalf("no limit dropped %d", n.Dropped)
	}
	if n := sweepWith(250); n.Dropped != 2 || n.Envelopes != 0 {
		t.Fatalf("dropped %d, swept %d; want the 2 oldest of the big circle", n.Dropped, n.Envelopes)
	}
	view(t, s, func(tx store.Tx) error {
		kept, _, _ := tx.Inbox(me, [][]byte{big}, 0, 10, 1<<20, 50)
		if len(kept) != 2 || kept[0].Seq != bigSeqs[2] || kept[1].Seq != bigSeqs[3] {
			t.Errorf("the big circle keeps its newest two: %d", len(kept))
		}
		if others, _, _ := tx.Inbox(me, [][]byte{small}, 0, 10, 1<<20, 50); len(others) != 2 {
			t.Errorf("the small circle lost envelopes: %d", len(others))
		}
		return nil
	})
	if n := sweepWith(200); n.Dropped != 0 {
		t.Fatalf("a circle at its limit lost %d", n.Dropped)
	}
	if n := sweepWith(150); n.Dropped != 2 { // one from each circle, both at 200 bytes
		t.Fatalf("dropped %d, want 2", n.Dropped)
	}
}

// An account whose envelopes outgrow its share of a circle loses its own oldest first; the
// other accounts in the circle keep theirs. An envelope counts as the account its device
// had when it was stored, after the device has gone too; one from a device the server
// didn't hold then counts as that device's own.
func accountShare(t *testing.T, s store.Store) {
	circle, other := id(1), id(2)
	loud1, loud2, quiet, gone := id(3), id(4), id(5), id(6)
	var loudSeqs []uint64
	update(t, s, func(tx store.Tx) error {
		must(t, tx.PutAccount(store.Account{ID: id(7), IK: id(7)}))
		must(t, tx.PutAccount(store.Account{ID: id(8), IK: id(8)}))
		for _, d := range []struct{ dev, acc []byte }{{loud1, id(7)}, {loud2, id(7)}, {quiet, id(8)}} {
			must(t, tx.PutDevice(store.Device{ID: d.dev, Account: d.acc, Kind: 1, DSK: d.dev, Cert: []byte("c"), Bundle: []byte("b")}))
		}
		put := func(c, sender []byte, n int) uint64 {
			seq, err := tx.PutEnvelope(store.Envelope{Circle: c, Sender: sender, Recipients: [][]byte{quiet}, ExpiresAt: 1000,
				Raw: make([]byte, n)})
			must(t, err)
			return seq
		}
		put(circle, quiet, 100)
		for i := range 4 {
			// One account, two devices: 400 bytes in all.
			loudSeqs = append(loudSeqs, put(circle, [][]byte{loud1, loud2}[i%2], 100))
		}
		put(circle, gone, 100)
		put(circle, gone, 100)
		put(other, loud1, 100) // another circle: its own share
		put(other, loud1, 100)
		// One of the loud account's devices deregisters: what it sent still counts as its
		// account's.
		return tx.DeleteDevice(loud2)
	})
	var n store.Swept
	update(t, s, func(tx store.Tx) (err error) { n, err = tx.Sweep(50, store.Retention{AccountShare: 200}); return })
	if n.Dropped != 2 || n.Envelopes != 0 {
		t.Fatalf("dropped %d, swept %d; want the 2 oldest of the loud account", n.Dropped, n.Envelopes)
	}
	view(t, s, func(tx store.Tx) error {
		kept, _, _ := tx.Inbox(quiet, [][]byte{circle}, 0, 10, 1<<20, 50)
		var loud []uint64
		senders := map[string]int{}
		for _, e := range kept {
			senders[string(e.Sender)]++
			if bytes.Equal(e.Sender, loud1) || bytes.Equal(e.Sender, loud2) {
				loud = append(loud, e.Seq)
			}
		}
		if len(loud) != 2 || loud[0] != loudSeqs[2] || loud[1] != loudSeqs[3] {
			t.Errorf("the loud account keeps %v, want its newest two %v", loud, loudSeqs[2:])
		}
		if senders[string(quiet)] != 1 || senders[string(gone)] != 2 {
			t.Errorf("others lost envelopes: %v", senders)
		}
		if o, _, _ := tx.Inbox(quiet, [][]byte{other}, 0, 10, 1<<20, 50); len(o) != 2 {
			t.Errorf("the other circle lost envelopes: %d", len(o))
		}
		return nil
	})
}
