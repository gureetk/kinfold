// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
	"github.com/gureetk/kinfold/server/internal/wire"
)

func objectLimits() api.Limits {
	l := generous
	l.ObjectsPerDevice, l.ObjectsPerCircle = 1<<20, 1<<20
	return l
}

// mkObject builds a stored object that a server can check. A server never opens one, so
// ctLen filler bytes stand in for the ciphertext.
func mkObject(d *device, cid, oid []byte, rev uint64, st *memberlog.State, ctLen int) []byte {
	body := wire.Concat([]byte{0}, cid, oid, wire.U64(rev), d.id, wire.U32(st.Epoch), st.Head, make([]byte, 12),
		wire.U32(uint32(ctLen)), bytes.Repeat([]byte{0xa5}, ctLen))
	return append(body, kcrypto.Sign(d.dsk, "object", body)...)
}

func objectID(n int) []byte { return wire.Concat([]byte("object-"), wire.U64(uint64(n)), []byte{0}) }

// answer is expect, returning the body of a success too.
func answer(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) map[string]any {
	t.Helper()
	if out := expect(t, rec, status, code); out != nil {
		return out
	}
	return decode(t, rec)
}

func objPath(cid, oid []byte) string { return "/v1/circles/" + b64(cid) + "/objects/" + b64(oid) }

func listObjects(t *testing.T, e *env, cid []byte, query string, tok []byte) ([][]byte, string, bool) {
	t.Helper()
	rec := e.octets("GET", "/v1/circles/"+b64(cid)+"/objects"+query, nil, tok)
	expect(t, rec, http.StatusOK, "")
	r := wire.NewReader(rec.Body.Bytes())
	var out [][]byte
	for !r.Done() {
		out = append(out, r.Vec32())
	}
	return out, rec.Header().Get("Kinfold-Cursor"), rec.Header().Get("Kinfold-More") == "1"
}

func TestObjectsThroughTheAPI(t *testing.T) {
	e := newEnv(t, objectLimits())
	devs := devices(t)
	e.register(devs)
	cid := e.replayMainLog(devs, 20)
	so := tv.Obj(tv.Load(t)["stored_objects"])
	byName := map[string]tv.V{}
	for _, c := range tv.Arr(so["valid"]) {
		byName[tv.Str(tv.Obj(c)["name"])] = tv.Obj(c)
	}
	put := func(name string, status int, code string) map[string]any {
		t.Helper()
		c := byName[name]
		raw := tv.Hex(c["raw"])
		return answer(t, e.octets("PUT", objPath(cid, raw[17:33]), raw, e.login(byLabel(devs, tv.Str(c["author"])))), status, code)
	}
	jordan, maya, web := byLabel(devs, "jordan/phone"), byLabel(devs, "maya/phone"), byLabel(devs, "jordan/web")
	jt, mt := e.login(jordan), e.login(maya)

	for _, name := range []string{"o1", "o2", "o3", "o4"} {
		if got := put(name, http.StatusOK, ""); got["rev"] != float64(tv.Num(byName[name]["rev"])) {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := put("o1", http.StatusOK, ""); got["rev"] != float64(1) { // a retry after a lost reply
		t.Errorf("o1 again: %v", got)
	}
	if got := put("o5", http.StatusUnprocessableEntity, "bad_epoch"); got["seq"] != float64(20) {
		t.Errorf("o5: %v", got)
	}
	// o3 is revision 2 of Maya's place, and the server holds revision 3.
	if got := put("o3", http.StatusConflict, "stale_rev"); got["rev"] != float64(3) {
		t.Errorf("o3 again: %v", got)
	}
	o1, o2 := tv.Hex(byName["o1"]["raw"]), tv.Hex(byName["o2"]["raw"])
	expect(t, e.octets("PUT", objPath(cid, o2[17:33]), o1, jt), http.StatusBadRequest, "bad_request")
	expect(t, e.octets("PUT", objPath(cid, o2[17:33]), o2, jt), http.StatusForbidden, "forbidden") // Maya's
	expect(t, e.octets("PUT", objPath(cid, o1[17:33]), o1, e.login(web)), http.StatusForbidden, "forbidden")
	bad := append([]byte(nil), o1...)
	bad[len(bad)-1] ^= 1
	expect(t, e.octets("PUT", objPath(cid, o1[17:33]), bad, jt), http.StatusUnprocessableEntity, "bad_signature")
	expect(t, e.octets("PUT", objPath(cid, o1[17:33]), make([]byte, 65_726), jt), http.StatusRequestEntityTooLarge, "too_large")

	// Listing: the latest revision of each, in the order they last changed; a web device reads too.
	o4 := tv.Hex(byName["o4"]["raw"])
	got, cursor, more := listObjects(t, e, cid, "", e.login(web))
	if len(got) != 2 || !bytes.Equal(got[0], o1) || !bytes.Equal(got[1], o4) || more {
		t.Fatalf("listing: %d objects, more %v", len(got), more)
	}
	if got, _, more := listObjects(t, e, cid, "?limit=1", jt); len(got) != 1 || !bytes.Equal(got[0], o1) || !more {
		t.Errorf("a page of one: %d, more %v", len(got), more)
	}
	if got, again, _ := listObjects(t, e, cid, "?since="+cursor, jt); len(got) != 0 || again != cursor {
		t.Errorf("after the cursor: %d, cursor %s, was %s", len(got), again, cursor)
	}
	st := tv.MainLog(t).States[20]
	fresh := mkObject(maya, cid, objectID(1), 1, st, 300)
	expect(t, e.octets("PUT", objPath(cid, objectID(1)), fresh, mt), http.StatusOK, "")
	if got, _, _ := listObjects(t, e, cid, "?since="+cursor, jt); len(got) != 1 || !bytes.Equal(got[0], fresh) {
		t.Errorf("after the cursor, once something changed: %d", len(got))
	}
	expect(t, e.octets("GET", "/v1/circles/"+b64(cid)+"/objects?since=xyz", nil, jt), http.StatusBadRequest, "bad_request")

	// Fetching one.
	if rec := e.octets("GET", objPath(cid, o4[17:33]), nil, jt); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), o4) {
		t.Errorf("fetch: %d", rec.Code)
	}
	expect(t, e.octets("GET", objPath(cid, objectID(2)), nil, jt), http.StatusNotFound, "not_found")

	// Repair mode: the normal path is closed, and the repair path takes another author's
	// revision with a jump in rev.
	alexTablet := byLabel(devs, "alex/tablet")
	later := mkObject(alexTablet, cid, objectID(1), 6, st, 300)
	expect(t, e.octets("PUT", objPath(cid, objectID(1))+"/repair", later, mt), http.StatusNotFound, "not_found")
	e.admin("POST", "/repair", `{"hours": 1}`)
	mt = e.login(maya) // repair mode begins with every login ended
	expect(t, e.octets("PUT", objPath(cid, objectID(1)), mkObject(maya, cid, objectID(1), 2, st, 300), mt),
		http.StatusServiceUnavailable, "repair_mode")
	if got := answer(t, e.octets("PUT", objPath(cid, objectID(1))+"/repair", later, mt), http.StatusOK, ""); got["rev"] != float64(6) {
		t.Errorf("repair: %v", got)
	}
	expect(t, e.octets("PUT", objPath(cid, objectID(1))+"/repair", mkObject(maya, cid, objectID(1), 6, st, 30), mt),
		http.StatusConflict, "stale_rev")
	e.admin("DELETE", "/repair", ``)
	expect(t, e.octets("PUT", objPath(cid, objectID(1)), mkObject(maya, cid, objectID(1), 7, st, 300), mt), http.StatusOK, "")
}

// An account's share of a circle: 4 MB here, which a few large objects reach.
func TestObjectShares(t *testing.T) {
	e := newEnv(t, objectLimits())
	devs := devices(t)
	e.register(devs)
	cid := e.replayMainLog(devs, 20)
	st := tv.MainLog(t).States[20]
	jordan, alex := byLabel(devs, "jordan/phone"), byLabel(devs, "alex/phone")
	jt, at := e.login(jordan), e.login(alex)
	const big = 60_000 // ciphertext bytes: objects of 60,173 bytes
	size := func(ct int) int { return 93 + 12 + 4 + ct + 64 }
	n := api.ShareBytes / size(big) // that fit
	for i := range n {
		expect(t, e.octets("PUT", objPath(cid, objectID(i)), mkObject(jordan, cid, objectID(i), 1, st, big), jt), http.StatusOK, "")
	}
	rest := api.ShareBytes - n*size(big) // fill the share to the byte
	expect(t, e.octets("PUT", objPath(cid, objectID(n)), mkObject(jordan, cid, objectID(n), 1, st, rest-size(0)), jt), http.StatusOK, "")
	expect(t, e.octets("PUT", objPath(cid, objectID(n+1)), mkObject(jordan, cid, objectID(n+1), 1, st, 0), jt),
		http.StatusConflict, "too_many_objects")
	// A revision no larger passes; a larger one doesn't, whoever writes it.
	expect(t, e.octets("PUT", objPath(cid, objectID(0)), mkObject(jordan, cid, objectID(0), 2, st, big), jt), http.StatusOK, "")
	expect(t, e.octets("PUT", objPath(cid, objectID(0)), mkObject(jordan, cid, objectID(0), 3, st, big+1), jt),
		http.StatusConflict, "too_many_objects")
	expect(t, e.octets("PUT", objPath(cid, objectID(0)), mkObject(alex, cid, objectID(0), 3, st, big+1), at),
		http.StatusConflict, "too_many_objects")
	expect(t, e.octets("PUT", objPath(cid, objectID(0)), mkObject(alex, cid, objectID(0), 3, st, 10), at), http.StatusOK, "")
	// Alex's own share is untouched.
	expect(t, e.octets("PUT", objPath(cid, objectID(1000)), mkObject(alex, cid, objectID(1000), 1, st, big), at), http.StatusOK, "")
}

// Objects whose latest revision a removed device wrote are cleared 30 days after its
// removal; a phone can write them again later, from the rev the server kept.
func TestObjectsOfARemovedDevice(t *testing.T) {
	e := newEnv(t, objectLimits())
	devs := devices(t)
	e.register(devs)
	cid := e.replayMainLog(devs, 6)
	lg := tv.MainLog(t)
	tablet, jordan := byLabel(devs, "jordan/tablet"), byLabel(devs, "jordan/phone")
	expect(t, e.octets("PUT", objPath(cid, objectID(1)), mkObject(tablet, cid, objectID(1), 1, lg.States[6], 100),
		e.login(tablet)), http.StatusOK, "")
	expect(t, e.octets("PUT", objPath(cid, objectID(2)), mkObject(jordan, cid, objectID(2), 1, lg.States[6], 100),
		e.login(jordan)), http.StatusOK, "")
	var removedAt uint64
	for i, ev := range tv.Arr(tv.Obj(tv.Load(t)["log"])["entries"])[7:21] {
		raw := tv.Hex(tv.Obj(ev)["raw"])
		e.clk.Set(createdAt(raw))
		expect(t, e.octets("POST", "/v1/circles/"+b64(cid)+"/log", raw, e.login(devs[string(raw[68:84])])), http.StatusCreated, "")
		if i == 0 {
			removedAt = createdAt(raw) // entry 7 removes the tablet
		}
	}
	served := func() int {
		got, _, _ := listObjects(t, e, cid, "", e.login(jordan))
		return len(got)
	}
	e.clk.Set(removedAt + api.OrphanLife - 1)
	if _, err := e.srv.Sweep(); err != nil || served() != 2 {
		t.Fatalf("before 30 days: %d served, %v", served(), err)
	}
	e.clk.Set(removedAt + api.OrphanLife)
	n, err := e.srv.Sweep()
	if err != nil || n.Cleared != 1 || served() != 1 {
		t.Fatalf("after 30 days: cleared %d, %d served, %v", n.Cleared, served(), err)
	}
	jt := e.login(jordan)
	expect(t, e.octets("GET", objPath(cid, objectID(1)), nil, jt), http.StatusNotFound, "not_found")
	expect(t, e.octets("PUT", objPath(cid, objectID(1)), mkObject(jordan, cid, objectID(1), 1, lg.States[20], 100), jt),
		http.StatusConflict, "stale_rev")
	expect(t, e.octets("PUT", objPath(cid, objectID(1)), mkObject(jordan, cid, objectID(1), 2, lg.States[20], 100), jt),
		http.StatusOK, "")
	if served() != 2 {
		t.Error("the object written again isn't served")
	}
}

// Every receiving device of the circle but the writer hears that objects changed.
func TestStreamObjects(t *testing.T) {
	l := newLive(t, objectLimits(), api.StreamTimes{})
	maya, web, jordan := byLabel(l.devs, "maya/phone"), byLabel(l.devs, "jordan/web"), byLabel(l.devs, "jordan/phone")
	cw, _, _ := l.open(web, "")
	cj, _, _ := l.open(jordan, "")
	st := tv.MainLog(t).States[20]
	expect(t, l.octets("PUT", objPath(l.cid, objectID(1)), mkObject(maya, l.cid, objectID(1), 1, st, 10), l.login(maya)), http.StatusOK, "")
	if ev := event(t, cw); ev["type"] != "objects" || ev["circle_id"] != b64(l.cid) {
		t.Errorf("web: %v", ev)
	}
	if ev := event(t, cj); ev["type"] != "objects" || ev["circle_id"] != b64(l.cid) {
		t.Errorf("jordan: %v", ev)
	}
}
