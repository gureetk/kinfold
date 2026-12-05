// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"net/http"
	"sort"
	"testing"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// A circle's append budget counts the entries its log keeps: junk that is refused neither
// counts nor gets round it, the budget refuses once it is spent, and a full circle still
// takes a removal and a rekey, by which the family ends what a device is doing.
func TestAFullCircleStillTakesARemovalAndARekey(t *testing.T) {
	limits := generous
	limits.AppendsPerDevice = 1000
	l := newLive(t, limits, api.StreamTimes{})
	limits.AppendsPerCircle = 2 // from here on: the log so far was appended on earlier days
	l.srv.SetLimits(limits)
	jphone, jha, alex := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "jordan/ha"), byLabel(l.devs, "alex/phone")
	now := l.clk.Now()
	path := "/v1/circles/" + b64(l.cid) + "/log"
	state := func() *memberlog.State {
		var st *memberlog.State
		l.st.View(func(tx store.Tx) error { c, err := tx.Circle(l.cid); st = c.State; return err })
		return st
	}
	post := func(d *device, typ uint8, body []byte) int {
		st := state()
		return l.octets("POST", path, signedEntry(d, typ, l.cid, uint64(st.Seq+1), st.Head, now, st.Epoch, body), l.login(d)).Code
	}
	// A removal from a member who isn't an admin: refused, and not counted.
	for i := 0; i < 5; i++ {
		if code := post(alex, memberlog.RemoveMember, wire.Concat(jphone.account, make([]byte, 32), wire.Vec32(nil))); code != http.StatusUnprocessableEntity {
			t.Fatalf("a refused removal: %d", code)
		}
	}
	for i := 0; i < 2; i++ {
		if code := post(jphone, memberlog.SetOptions, wire.U32(state().Options)); code != http.StatusCreated {
			t.Fatalf("entry %d: %d", i+1, code)
		}
	}
	if code := post(jphone, memberlog.SetOptions, wire.U32(state().Options)); code != http.StatusTooManyRequests {
		t.Errorf("a third kept entry in a circle whose budget is 2: %d, want 429", code)
	}
	if code := post(jphone, memberlog.RemoveDevice, wire.Concat(jha.id, make([]byte, 32), wire.Vec32(nil))); code != http.StatusCreated {
		t.Errorf("a removal in a full circle: %d, want 201", code)
	}
	var wraps []byte
	devs := state().ReceivingDevices(nil)
	sort.Slice(devs, func(i, j int) bool { return bytes.Compare(devs[i].ID, devs[j].ID) < 0 })
	for _, d := range devs {
		wraps = append(wraps, memberlog.Wrap{DeviceID: d.ID, KeyID: d.Bundle.KeyID(), Suite: identity.Suite, Body: make([]byte, 80)}.Bytes()...)
	}
	if code := post(jphone, memberlog.Rekey, wire.Concat(bytes.Repeat([]byte{7}, 32), wire.Vec32(wraps))); code != http.StatusCreated {
		t.Errorf("a rekey in a full circle: %d, want 201", code)
	}
	if code := post(jphone, memberlog.SetOptions, wire.U32(state().Options)); code != http.StatusTooManyRequests {
		t.Errorf("another kept entry afterwards: %d, want 429", code)
	}
}

// A circle's object budget counts what is stored: uploads that are refused don't spend it,
// and once it is spent the next write waits.
func TestTheCircleObjectBudgetCountsWhatIsStored(t *testing.T) {
	limits := objectLimits()
	limits.ObjectsPerCircle = 2
	e := newEnv(t, limits)
	devs := devices(t)
	e.register(devs)
	cid := e.replayMainLog(devs, 20)
	var st *memberlog.State
	e.st.View(func(tx store.Tx) error { c, err := tx.Circle(cid); st = c.State; return err })
	jordan := byLabel(devs, "jordan/phone")
	tok := e.login(jordan)
	for i := 0; i < 3; i++ {
		raw := mkObject(jordan, cid, objectID(1), 1, st, 10)
		raw[len(raw)-1] ^= 1 // a bad signature
		if code := e.octets("PUT", objPath(cid, objectID(1)), raw, tok).Code; code != http.StatusUnprocessableEntity {
			t.Fatalf("a refused object: %d", code)
		}
	}
	for i := 1; i <= 2; i++ {
		if code := e.octets("PUT", objPath(cid, objectID(i)), mkObject(jordan, cid, objectID(i), 1, st, 10), tok).Code; code != http.StatusOK {
			t.Fatalf("object %d: %d", i, code)
		}
	}
	if code := e.octets("PUT", objPath(cid, objectID(3)), mkObject(jordan, cid, objectID(3), 1, st, 10), tok).Code; code != http.StatusTooManyRequests {
		t.Errorf("a third object in a circle whose budget is 2: %d, want 429", code)
	}
}
