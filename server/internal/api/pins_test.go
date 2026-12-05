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

// Tests that hold fixes in place: each fails when the fix it names is undone.

// Ending a watch again never moves the ending earlier: an ending with nothing held counts
// from 10 minutes ahead, and a second one a minute later must not pull it back to now.
// Fails when the second ending takes the clock alone.
func TestEndingAgainNeverMovesTheEndingEarlier(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	jordan, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
	start := l.clk.Now()
	path := "/v1/circles/" + b64(l.cid) + "/watches/" + b64(maya.id) + "?watcher=" + b64(jordan.account)
	expect(t, l.do(call{method: "DELETE", path: path, token: l.login(maya)}), http.StatusNoContent, "")
	l.clk.Set(start + 1*minute)
	expect(t, l.do(call{method: "DELETE", path: path, token: l.login(maya)}), http.StatusNoContent, "")
	g := grant(maya, l.cid, jordan.account, 60, start+5*minute, start+35*1440*minute)
	l.clk.Set(start + 20*minute)
	if r := l.putWatch(jordan, maya, g); r.code != http.StatusConflict {
		t.Errorf("a grant dated inside the first ending's 10 minutes, after a second ending: %d %s", r.code, r.body)
	}
}

// A circle whose append budget is spent still takes a REMOVE_MEMBER (the suite shows a
// REMOVE_DEVICE and a REKEY). Fails when REMOVE_MEMBER is held to the budget.
func TestAFullCircleStillTakesARemoveMember(t *testing.T) {
	limits := generous
	limits.AppendsPerDevice = 1000
	l := newLive(t, limits, api.StreamTimes{})
	limits.AppendsPerCircle = 1
	l.srv.SetLimits(limits)
	jphone, maya := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "maya/phone")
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
	if code := post(jphone, memberlog.SetOptions, wire.U32(state().Options)); code != http.StatusCreated {
		t.Fatalf("the entry that spends the budget: %d", code)
	}
	if code := post(jphone, memberlog.SetOptions, wire.U32(state().Options)); code != http.StatusTooManyRequests {
		t.Fatalf("an entry past the budget: %d, want 429", code)
	}
	// Jordan, an admin, removes Maya: a new epoch for the receiving devices that stay.
	var wraps []byte
	devs := state().ReceivingDevices(func(d *memberlog.Device) bool { return bytes.Equal(d.Account, maya.account) })
	sort.Slice(devs, func(i, j int) bool { return bytes.Compare(devs[i].ID, devs[j].ID) < 0 })
	for _, d := range devs {
		wraps = append(wraps, memberlog.Wrap{DeviceID: d.ID, KeyID: d.Bundle.KeyID(), Suite: identity.Suite, Body: make([]byte, 80)}.Bytes()...)
	}
	if code := post(jphone, memberlog.RemoveMember, wire.Concat(maya.account, bytes.Repeat([]byte{7}, 32), wire.Vec32(wraps))); code != http.StatusCreated {
		t.Errorf("a REMOVE_MEMBER in a full circle: %d, want 201", code)
	}
}
