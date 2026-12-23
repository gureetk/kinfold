// SPDX-License-Identifier: AGPL-3.0-or-later

package admin_test

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/kinfold/server/internal/admin"
	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/memstore"
	"github.com/gureetk/kinfold/server/internal/store/sqlstore"
	"github.com/gureetk/kinfold/server/internal/tiles"
	"github.com/gureetk/kinfold/server/internal/tiles/tilestest"
	"github.com/gureetk/kinfold/server/internal/wire"
)

const url = "https://kinfold.example.org"

func TestAdmin(t *testing.T) {
	seed := sha256.Sum256([]byte("kinfold admin test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	clk := clock.NewFake(1_793_635_200_000)
	st := memstore.New()
	h := (&admin.Admin{Store: st, Clock: clk, Key: key, URL: url}).Handler()
	call := func(method, path, body string, want int) any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, rec.Code, rec.Body, want)
		}
		var out any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	obj := func(v any) map[string]any { m, _ := v.(map[string]any); return m }

	// A setup code carries the server's address and key, and a token that expires with it.
	out := obj(call("POST", "/setup", ``, http.StatusCreated))
	raw, ok := identity.ParseCode("KFS0", out["code"].(string))
	s, ok2 := identity.ParseSetup(raw)
	if !ok || !ok2 || s.URL != url || !bytes.Equal(s.Key, key.Public().(ed25519.PublicKey)) ||
		s.ExpiresAt != clk.Now()+admin.DefaultSetup || out["server_key"] != wire.EncodeB64u(s.Key) ||
		out["fingerprint"] != identity.Fingerprint(s.Key) {
		t.Fatalf("setup code: %v", out)
	}
	// Only the token's hash is kept.
	h1 := sha256.Sum256(s.RegToken)
	st.View(func(tx store.Tx) error {
		if _, err := tx.Token(h1[:]); err != nil {
			t.Errorf("the setup token isn't stored by its hash: %v", err)
		}
		return nil
	})

	// Tokens are listed by ID, never shown again, and revoked by ID.
	tok := obj(call("POST", "/tokens", `{"expires_in_ms": 3600000}`, http.StatusCreated))
	if tok["expires_at"] != float64(clk.Now()+3_600_000) || len(tok["token_id"].(string)) != 16 {
		t.Errorf("token: %v", tok)
	}
	list, _ := call("GET", "/tokens", ``, http.StatusOK).([]any)
	if len(list) != 2 || obj(list[1])["token"] != nil || obj(list[0])["token"] != nil {
		t.Errorf("token list: %v", list)
	}
	call("DELETE", "/tokens/"+tok["token_id"].(string), ``, http.StatusNoContent)
	call("DELETE", "/tokens/"+tok["token_id"].(string), ``, http.StatusNotFound)
	if list, _ := call("GET", "/tokens", ``, http.StatusOK).([]any); len(list) != 1 {
		t.Errorf("%d tokens after revoking one", len(list))
	}
	call("POST", "/tokens", `{"expires_in_ms": 2592000001}`, http.StatusBadRequest) // over 30 days
	call("POST", "/tokens", `{"expires_in_ms": -1}`, http.StatusBadRequest)
	call("POST", "/tokens", `not JSON`, http.StatusBadRequest)

	// Settings change one at a time.
	set := obj(call("PATCH", "/settings", `{"web_devices": true}`, http.StatusOK))
	if set["web_devices"] != true || set["member_tokens"] != false {
		t.Errorf("settings: %v", set)
	}
	set = obj(call("PATCH", "/settings", `{"member_tokens": true}`, http.StatusOK))
	if set["web_devices"] != true || set["member_tokens"] != true {
		t.Errorf("settings: %v", set)
	}

	// Repair mode lasts at most 72 hours. When it begins every login ends, since the database
	// is taken to be a backup; making it last longer ends none.
	session := func(hash string) store.Session {
		return store.Session{Hash: []byte(hash), Device: []byte("device"), ExpiresAt: clk.Now() + 3_600_000}
	}
	has := func(hash string) (ok bool) {
		st.View(func(tx store.Tx) error { _, err := tx.Session([]byte(hash)); ok = err == nil; return nil })
		return ok
	}
	st.Update(func(tx store.Tx) error { return tx.PutSession(session("before")) })
	call("POST", "/repair", `{"hours": 73}`, http.StatusBadRequest)
	if !has("before") {
		t.Error("a refused repair ended a login")
	}
	set = obj(call("POST", "/repair", `{}`, http.StatusOK))
	if set["repair_until"] != float64(clk.Now()+admin.MaxRepairHours*3_600_000) {
		t.Errorf("repair: %v", set)
	}
	if has("before") {
		t.Error("a session from before repair mode began is still good")
	}
	st.Update(func(tx store.Tx) error { return tx.PutSession(session("during")) })
	call("POST", "/repair", `{"hours": 2}`, http.StatusOK)
	if !has("during") {
		t.Error("making repair mode last longer ended a login")
	}
	set = obj(call("DELETE", "/repair", ``, http.StatusOK))
	if set["repair_until"] != float64(0) {
		t.Errorf("repair after its end: %v", set)
	}

	// Operators are accounts the server has.
	call("PUT", "/operators/"+wire.EncodeB64u(make([]byte, 16)), ``, http.StatusNotFound)
	call("PUT", "/operators/not-an-id", ``, http.StatusBadRequest)
	acc := store.Account{ID: bytes.Repeat([]byte{7}, 16), IK: make([]byte, 32), CreatedAt: clk.Now()}
	st.Update(func(tx store.Tx) error { return tx.PutAccount(acc) })
	call("PUT", "/operators/"+wire.EncodeB64u(acc.ID), ``, http.StatusNoContent)
	st.View(func(tx store.Tx) error {
		if a, err := tx.Account(acc.ID); err != nil || !a.Operator {
			t.Error("the account isn't an operator")
		}
		return nil
	})
	call("DELETE", "/operators/"+wire.EncodeB64u(acc.ID), ``, http.StatusNoContent)
	st.View(func(tx store.Tx) error {
		if a, _ := tx.Account(acc.ID); a.Operator {
			t.Error("the account is still an operator")
		}
		return nil
	})
}

// The operator adds, replaces and removes regions and the coarse archive (API.md §13, §16).
func TestMaps(t *testing.T) {
	clk := clock.NewFake(1_793_635_200_000)
	lib, err := tiles.Open(filepath.Join(t.TempDir(), "tiles"))
	if err != nil {
		t.Fatal(err)
	}
	h := (&admin.Admin{Store: memstore.New(), Clock: clk, Tiles: lib}).Handler()
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, rec.Code, rec.Body, want)
		}
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	file := func(b []byte) string {
		p := filepath.Join(t.TempDir(), "map.pmtiles")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		js, _ := json.Marshal(p)
		return string(js)
	}
	bc := [4]float64{-139.1, 48.2, -114.0, 60.0}
	a := tilestest.Archive(0, 15, bc, 4096)
	sum := sha256.Sum256(a)

	if out := call("GET", "/regions", ``, http.StatusOK); len(out["regions"].([]any)) != 0 || out["coarse"] != nil {
		t.Fatalf("an empty library: %v", out)
	}
	r := call("PUT", "/regions/bc", `{"file": `+file(a)+`, "name": "British Columbia"}`, http.StatusOK)
	if r["id"] != "bc" || r["name"] != "British Columbia" || r["sha256"] != hex.EncodeToString(sum[:]) ||
		r["size"] != float64(len(a)) || r["updated_at"] != float64(clk.Now()) {
		t.Fatalf("added: %v", r)
	}
	if got, ok := lib.Region("bc"); !ok || got.Name != "British Columbia" {
		t.Fatal("the library hasn't got it")
	}
	call("PUT", "/regions/bc", `{"file": "relative.pmtiles"}`, http.StatusBadRequest)
	call("PUT", "/regions/bc", `{"file": "/nowhere/bc.pmtiles"}`, http.StatusBadRequest)
	call("PUT", "/regions/bc", `{"file": `+file([]byte("not a map"))+`}`, http.StatusBadRequest)
	call("PUT", "/regions/coarse", `{"file": `+file(a)+`}`, http.StatusBadRequest)
	call("PUT", "/coarse", `{"file": `+file(a)+`}`, http.StatusBadRequest) // zoom 15
	c := call("PUT", "/coarse", `{"file": `+file(tilestest.Archive(0, 13, bc, 1024))+`}`, http.StatusOK)
	if c["maxzoom"] != 13.0 {
		t.Fatalf("coarse: %v", c)
	}
	if out := call("GET", "/regions", ``, http.StatusOK); len(out["regions"].([]any)) != 1 || out["coarse"] == nil {
		t.Fatalf("the list: %v", out)
	}
	call("DELETE", "/regions/bc", ``, http.StatusNoContent)
	call("DELETE", "/regions/bc", ``, http.StatusNotFound)
	call("DELETE", "/coarse", ``, http.StatusNoContent)
	call("DELETE", "/coarse", ``, http.StatusNotFound)

	// A server without a library says so.
	none := (&admin.Admin{Store: memstore.New(), Clock: clk}).Handler()
	rec := httptest.NewRecorder()
	none.ServeHTTP(rec, httptest.NewRequest("GET", "/regions", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no library: %d", rec.Code)
	}
}

// An account in no circle is removed with its devices and their sessions; without the API
// server to remove through, the admin socket says it can't.
func TestRemoveAccount(t *testing.T) {
	seed := sha256.Sum256([]byte("kinfold admin test key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	clk := clock.NewFake(1_793_635_200_000)
	st := memstore.New()
	id := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }
	st.Update(func(tx store.Tx) error {
		tx.PutAccount(store.Account{ID: id(1), IK: id(2), CreatedAt: 1_793_000_000_000})
		tx.PutDevice(store.Device{ID: id(3), Account: id(1), Kind: 1, DSK: id(4), Cert: []byte("c"), Bundle: []byte("b"),
			CreatedAt: 1_793_000_000_000, LastSeenAt: 1_793_600_000_000})
		return tx.PutSession(store.Session{Hash: id(5), Device: id(3), ExpiresAt: clk.Now() + 1000})
	})
	srv := api.New(api.Config{URL: url, Key: key, Clock: clk, Store: st})
	h := (&admin.Admin{Store: st, Clock: clk, API: srv}).Handler()
	call := func(method, path string, want int) string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, rec.Code, rec.Body, want)
		}
		return rec.Body.String()
	}
	want := `[{"account_id":"AQEBAQEBAQEBAQEBAQEBAQ","circles":0,"created_day":"2026-10-26","devices":[{"created_day":"2026-10-26",` +
		`"device_id":"AwMDAwMDAwMDAwMDAwMDAw","kind":1,"last_seen_day":"2026-11-02","nickname":""}],"nickname":"","operator":false}]`
	if got := strings.TrimSpace(call("GET", "/accounts", http.StatusOK)); got != want {
		t.Fatalf("accounts:\n%s\nwant\n%s", got, want)
	}
	if got := strings.TrimSpace(call("GET", "/circles", http.StatusOK)); got != "[]" {
		t.Fatalf("circles: %s", got)
	}
	call("DELETE", "/accounts/"+wire.EncodeB64u(id(1)), http.StatusNoContent)
	call("DELETE", "/accounts/"+wire.EncodeB64u(id(1)), http.StatusNotFound)
	st.View(func(tx store.Tx) error {
		_, e1 := tx.Device(id(3))
		_, e2 := tx.Session(id(5))
		if !errors.Is(e1, store.ErrNotFound) || !errors.Is(e2, store.ErrNotFound) {
			t.Error("the account's device or session is still there")
		}
		return nil
	})
	if got := strings.TrimSpace(call("GET", "/accounts", http.StatusOK)); got != "[]" {
		t.Fatalf("accounts after: %s", got)
	}

	none := (&admin.Admin{Store: st, Clock: clk}).Handler()
	for _, path := range []string{"/accounts/" + wire.EncodeB64u(id(1)), "/devices/" + wire.EncodeB64u(id(3))} {
		rec := httptest.NewRecorder()
		none.ServeHTTP(rec, httptest.NewRequest("DELETE", path, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s without the API server: %d", path, rec.Code)
		}
	}
}

// A backup is a tar archive of a database snapshot and the server's keys, written while the
// server runs; it records when it was made, and won't overwrite a file.
func TestBackup(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "kinfold.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	serverKey, vapidKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	os.WriteFile(filepath.Join(dir, "server.key"), serverKey, 0o600)
	os.WriteFile(filepath.Join(dir, "vapid.key"), vapidKey, 0o600)
	st.Update(func(tx store.Tx) error {
		return tx.PutAccount(store.Account{ID: []byte("a"), IK: []byte("k"), Nickname: "kept"})
	})
	clk := clock.NewFake(1_793_635_200_000)
	h := (&admin.Admin{Store: st, Clock: clk, DataDir: dir}).Handler()
	call := func(body string, want int) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/backup", strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("backup %s: %d %s, want %d", body, rec.Code, rec.Body, want)
		}
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	file := filepath.Join(t.TempDir(), "backup.tar")
	js, _ := json.Marshal(map[string]string{"file": file})
	out := call(string(js), http.StatusOK)
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 || out["size"] != float64(fi.Size()) || out["at"] != float64(clk.Now()) {
		t.Fatalf("the archive: %v %v", out, err)
	}
	got := map[string][]byte{}
	f, _ := os.Open(file)
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		got[hdr.Name], _ = io.ReadAll(tr)
	}
	f.Close()
	if len(got) != 3 || !bytes.Equal(got["server.key"], serverKey) || !bytes.Equal(got["vapid.key"], vapidKey) {
		t.Fatalf("the archive holds %d files", len(got))
	}
	snap := filepath.Join(t.TempDir(), "snap.db")
	os.WriteFile(snap, got["kinfold.db"], 0o600)
	b, err := sqlstore.Open(snap)
	if err != nil {
		t.Fatal(err)
	}
	b.View(func(tx store.Tx) error {
		if a, err := tx.Account([]byte("a")); err != nil || a.Nickname != "kept" {
			t.Errorf("the snapshot's account: %+v %v", a, err)
		}
		return nil
	})
	b.Close()
	st.View(func(tx store.Tx) error {
		if s, _ := tx.Settings(); s.LastBackupAt != clk.Now() {
			t.Errorf("last backup: %d", s.LastBackupAt)
		}
		return nil
	})
	if entries, _ := os.ReadDir(dir); len(entries) != 3+2 { // the database with -wal and -shm, and the keys
		t.Errorf("the data directory holds %d files: the snapshot wasn't cleaned up", len(entries))
	}

	call(string(js), http.StatusConflict)
	call(`{"file": "backup.tar"}`, http.StatusBadRequest)
	os.Remove(filepath.Join(dir, "vapid.key")) // a server without Web Push
	other := filepath.Join(t.TempDir(), "b2.tar")
	js, _ = json.Marshal(map[string]string{"file": other})
	call(string(js), http.StatusOK)
	// The memory store can't be backed up.
	rec := httptest.NewRecorder()
	(&admin.Admin{Store: memstore.New(), Clock: clk, DataDir: dir}).Handler().ServeHTTP(rec,
		httptest.NewRequest("POST", "/backup", strings.NewReader(string(js))))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("memory store: %d", rec.Code)
	}
}

// Night after night into one folder: each backup has a name of its own, only the newest stay, and
// what the operator put there does too, as does the rest of a backup that was cut short not.
func TestNightlyBackups(t *testing.T) {
	dir, folder := t.TempDir(), t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "kinfold.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	os.WriteFile(filepath.Join(dir, "server.key"), make([]byte, 32), 0o600)
	clk := clock.NewFake(1_793_635_200_000) // 2026-11-02 16:00 UTC
	h := (&admin.Admin{Store: st, Clock: clk, DataDir: dir}).Handler()
	call := func(file string, keep, want int) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"file": file, "keep": keep})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/backup", bytes.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("backup to %s: %d %s, want %d", file, rec.Code, rec.Body, want)
		}
		return rec.Body.String()
	}
	for _, name := range []string{"mine.tar", "kinfold-2026-11-01.tar", "kinfold-2026-11-01-1600.tar.part"} {
		os.WriteFile(filepath.Join(folder, name), []byte("x"), 0o600)
	}
	for range 4 {
		call(folder, 3, http.StatusOK)
		clk.Advance(24 * 3_600_000)
	}
	var left []string
	entries, _ := os.ReadDir(folder)
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if want := "[kinfold-2026-11-03-1600.tar kinfold-2026-11-04-1600.tar kinfold-2026-11-05-1600.tar mine.tar]"; fmt.Sprint(left) != want {
		t.Fatalf("after four nights: %v, want %s", left, want)
	}
	call(folder, 0, http.StatusOK) // keeps them all
	if entries, _ := os.ReadDir(folder); len(entries) != 5 {
		t.Errorf("without keep: %d files", len(entries))
	}
	call(folder, 0, http.StatusConflict) // in the same minute
	call(filepath.Join(folder, "one.tar"), 3, http.StatusBadRequest)
	call(folder, -1, http.StatusBadRequest)

	// A backup that can't be finished says why, and leaves nothing under the archive's name.
	os.Remove(filepath.Join(dir, "server.key"))
	if said := call(filepath.Join(folder, "failed.tar"), 0, http.StatusBadRequest); !strings.Contains(said, "server.key") {
		t.Errorf("it doesn't say what failed: %s", said)
	}
	if left, _ := filepath.Glob(filepath.Join(folder, "failed.tar*")); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "backup-*")); len(left) != 0 {
		t.Errorf("left in the data directory: %q", left)
	}
}

// What the server didn't expect is told to the operator, who reads it on their own machine; and a
// setting that is misspelt is refused rather than passed over.
func TestWhatFailedIsSaid(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "kinfold.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := (&admin.Admin{Store: st, Clock: clock.NewFake(1_793_635_200_000)}).Handler()
	call := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	if code, said := call("PATCH", "/settings", `{"member_token": true}`); code != http.StatusBadRequest || !strings.Contains(said, "member_token") {
		t.Errorf("a misspelt setting: %d %s", code, said)
	}
	for _, body := range []string{`{"member_tokens": true} {}`, `{"member_tokens": 1}`, `[`} {
		if code, said := call("PATCH", "/settings", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, code, said)
		}
	}
	if code, said := call("PATCH", "/settings", `{"member_tokens": true}`); code != http.StatusOK {
		t.Errorf("a setting: %d %s", code, said)
	}
	st.Close()
	if code, said := call("GET", "/accounts", ""); code != http.StatusInternalServerError || !strings.Contains(said, "the server failed: ") || !strings.Contains(said, "closed") {
		t.Errorf("with the database gone: %d %s", code, said)
	}
}

// A link from `kinfold admin login` opens the web console once, within 5 minutes; at most 16
// wait at once.
func TestConsoleLinks(t *testing.T) {
	clk := clock.NewFake(1_793_635_200_000)
	h := (&admin.Admin{Store: memstore.New(), Clock: clk}).Handler()
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("%s %s %s: %d %s, want %d", method, path, body, rec.Code, rec.Body, want)
		}
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	redeem := func(code string, want int) {
		t.Helper()
		call("POST", "/console/redeem", `{"code":"`+code+`"}`, want)
	}
	link := call("POST", "/console/links", ``, http.StatusCreated)
	code, _ := link["code"].(string)
	if b, err := wire.DecodeB64u(code); err != nil || len(b) != 32 || link["expires_at"] != float64(clk.Now()+admin.LinkLife) {
		t.Fatalf("link: %v", link)
	}
	redeem(code, http.StatusNoContent)
	redeem(code, http.StatusNotFound) // once only

	late := call("POST", "/console/links", ``, http.StatusCreated)["code"].(string)
	clk.Advance(admin.LinkLife)
	redeem(late, http.StatusNotFound)

	redeem(wire.EncodeB64u(make([]byte, 32)), http.StatusNotFound)
	redeem("not a code", http.StatusNotFound)
	call("POST", "/console/redeem", `not JSON`, http.StatusBadRequest)

	var codes []string
	for range admin.MaxLinks {
		codes = append(codes, call("POST", "/console/links", ``, http.StatusCreated)["code"].(string))
	}
	call("POST", "/console/links", ``, http.StatusTooManyRequests)
	redeem(codes[3], http.StatusNoContent) // one used makes room
	call("POST", "/console/links", ``, http.StatusCreated)
	clk.Advance(admin.LinkLife) // and those that ran out make room
	for range admin.MaxLinks {
		call("POST", "/console/links", ``, http.StatusCreated)
	}
}
