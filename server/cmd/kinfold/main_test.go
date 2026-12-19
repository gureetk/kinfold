// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gureetk/kinfold/server/internal/admin"
	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/sqlstore"
)

// backupOf makes a backup of a data directory holding an account and two keys, through the
// admin socket's handler, as kinfold backup does.
func backupOf(t *testing.T) (file string, serverKey []byte) {
	t.Helper()
	src := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(src, "kinfold.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	serverKey = bytes.Repeat([]byte{7}, 32)
	os.WriteFile(filepath.Join(src, "server.key"), serverKey, 0o600)
	os.WriteFile(filepath.Join(src, "vapid.key"), bytes.Repeat([]byte{8}, 32), 0o600)
	st.Update(func(tx store.Tx) error {
		// A session and a login challenge that are good when the backup is made.
		return errors.Join(tx.PutAccount(store.Account{ID: []byte("acc"), IK: []byte("ik")}),
			tx.PutSession(store.Session{Hash: []byte("session"), Device: []byte("dev"), ExpiresAt: 1 << 60}),
			tx.PutChallenge(store.Challenge{Challenge: []byte("challenge"), Device: []byte("dev"), ExpiresAt: 1 << 60}))
	})
	file = filepath.Join(t.TempDir(), "backup.tar")
	body, _ := json.Marshal(map[string]string{"file": file})
	rec := httptest.NewRecorder()
	(&admin.Admin{Store: st, Clock: clock.NewFake(1_793_635_200_000), DataDir: src}).Handler().
		ServeHTTP(rec, httptest.NewRequest("POST", "/backup", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("backup: %d %s", rec.Code, rec.Body)
	}
	return file, serverKey
}

// printed runs fn and answers what it wrote to the standard output.
func printed(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	fn()
	os.Stdout = old
	w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

// A backup restored into a directory brings back the database and the keys, with repair mode
// on and without the backup's logins: a session that was ended after the backup was made
// would be good again. It says that the rest of what ended since is back. Restore refuses
// while a server runs there, and an archive that isn't a backup changes nothing.
func TestRestore(t *testing.T) {
	file, serverKey := backupOf(t)
	dst := t.TempDir()
	os.WriteFile(filepath.Join(dst, "server.key"), bytes.Repeat([]byte{1}, 32), 0o600) // another server's
	var err error
	said := printed(t, func() { err = restore([]string{file, "--data", dst}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Every device has to log in again", "in force again", "kinfold device remove ID", "revoke ID", "its owner removed in the app", "silence alerts"} {
		if !strings.Contains(said, want) {
			t.Errorf("restore doesn't say %q:\n%s", want, said)
		}
	}
	if k, _ := os.ReadFile(filepath.Join(dst, "server.key")); !bytes.Equal(k, serverKey) {
		t.Fatal("the server key isn't the backup's")
	}
	st, err := sqlstore.Open(filepath.Join(dst, "kinfold.db"))
	if err != nil {
		t.Fatal(err)
	}
	st.View(func(tx store.Tx) error {
		if _, err := tx.Account([]byte("acc")); err != nil {
			t.Errorf("the account: %v", err)
		}
		if s, _ := tx.Settings(); s.RepairUntil <= (clock.System{}).Now() {
			t.Errorf("repair mode isn't on: %+v", s)
		}
		if _, err := tx.Session([]byte("session")); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the backup's session is still good: %v", err)
		}
		if _, err := tx.Challenge([]byte("challenge")); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the backup's login challenge is still good: %v", err)
		}
		return nil
	})
	st.Close()
	entries, _ := os.ReadDir(dst)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".restoring") {
			t.Errorf("left behind: %s", e.Name())
		}
		if fi, _ := e.Info(); fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is readable by others: %v", e.Name(), fi.Mode())
		}
	}

	// An archive that isn't a backup changes nothing.
	keyBefore, _ := os.ReadFile(filepath.Join(dst, "server.key"))
	for name, files := range map[string]map[string][]byte{
		"a stranger's file": {"kinfold.db": []byte("x"), "server.key": serverKey, "../etc/passwd": []byte("x")},
		"no server key":     {"kinfold.db": []byte("x")},
		"a short key":       {"kinfold.db": []byte("x"), "server.key": []byte("short")},
		"not a database":    {"kinfold.db": []byte("not sqlite"), "server.key": bytes.Repeat([]byte{9}, 32)},
	} {
		bad := filepath.Join(t.TempDir(), "bad.tar")
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for n, b := range files {
			tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(b))})
			tw.Write(b)
		}
		tw.Close()
		os.WriteFile(bad, buf.Bytes(), 0o600)
		if err := restore([]string{bad, "--data", dst}); err == nil {
			t.Errorf("%s: restored", name)
		}
		if k, _ := os.ReadFile(filepath.Join(dst, "server.key")); !bytes.Equal(k, keyBefore) {
			t.Fatalf("%s: the server key changed", name)
		}
	}

	// Not while a server runs on the directory.
	l, err := net.Listen("unix", filepath.Join(dst, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := restore([]string{file, "--data", dst}); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("while running: %v", err)
	}
}

// The limits the operator set are in force from the next start; the rest keep their defaults.
func TestSavedLimits(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "kinfold.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if l, err := savedLimits(st); err != nil || l != (api.Limits{}) {
		t.Fatalf("none set: %+v %v", l, err)
	}
	st.Update(func(tx store.Tx) error {
		s, _ := tx.Settings()
		s.Limits = `{"search_per_minute":5,"wake_notify":120}`
		return tx.PutSettings(s)
	})
	if l, err := savedLimits(st); err != nil || l != (api.Limits{SearchPerMinute: 5, WakeNotify: 120}) {
		t.Fatalf("two set: %+v %v", l, err)
	}
}

func TestParseProxies(t *testing.T) {
	got, err := parseProxies(" 127.0.0.1, ::1,10.1.2.3/8 ,::ffff:192.168.0.0/112,, 2001:db8::/48")
	if err != nil {
		t.Fatal(err)
	}
	want := "[127.0.0.1/32 ::1/128 10.0.0.0/8 192.168.0.0/16 2001:db8::/48]"
	if fmt.Sprint(got) != want {
		t.Errorf("got %v, want %s", got, want)
	}
	if got, err := parseProxies(""); err != nil || got != nil {
		t.Errorf("none: %v %v", got, err)
	}
	for _, bad := range []string{"localhost", "127.0.0.1:80", "fe80::1%eth0", "10.0.0.0/33", "0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"} {
		if _, err := parseProxies(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// Apple push keys come from .p8 files under the names Apple gives them, with a team ID and a
// bundle ID; anything less is refused before the server starts.
func TestLoadApple(t *testing.T) {
	dir := t.TempDir()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	sandbox, production := write("AuthKey_ABC123DEFG.p8", p8), write("AuthKey_XYZ987WVUT.p8", p8)
	renamed, notKey := write("apple.p8", p8), write("AuthKey_BAD0000000.p8", []byte("not a key"))

	cfg, err := loadApple("TEAM123456", "ca.gureet.kinfold", sandbox, production)
	if err != nil || cfg.BundleID != "ca.gureet.kinfold" || len(cfg.Keys) != 2 || cfg.Keys["sandbox"].ID != "ABC123DEFG" ||
		cfg.Keys["production"].ID != "XYZ987WVUT" || cfg.Keys["sandbox"].Team != "TEAM123456" || !cfg.Keys["sandbox"].Private.Equal(k) {
		t.Fatalf("two keys: %+v %v", cfg, err)
	}
	if cfg, err := loadApple("", "", "", ""); err != nil || len(cfg.Keys) != 0 {
		t.Fatalf("no keys: %+v %v", cfg, err)
	}
	for name, args := range map[string][4]string{
		"renamed":           {"TEAM123456", "ca.gureet.kinfold", renamed, ""},
		"not a key":         {"TEAM123456", "ca.gureet.kinfold", notKey, ""},
		"missing":           {"TEAM123456", "ca.gureet.kinfold", filepath.Join(dir, "AuthKey_NONE000000.p8"), ""},
		"no team":           {"", "ca.gureet.kinfold", sandbox, ""},
		"a short team":      {"TEAM12345", "ca.gureet.kinfold", "", production},
		"no bundle ID":      {"TEAM123456", "", sandbox, ""},
		"one-part bundle":   {"TEAM123456", "kinfold", sandbox, ""},
		"a bundle with a /": {"TEAM123456", "ca.gureet/kinfold", sandbox, ""},
		"a team, no key":    {"TEAM123456", "ca.gureet.kinfold", "", ""},
	} {
		if _, err := loadApple(args[0], args[1], args[2], args[3]); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestWords(t *testing.T) {
	for _, c := range []struct {
		args []string
		sub  []string
		data string
	}{
		{[]string{"operator", "add", "AbCd", "--data", "/d"}, []string{"operator", "add", "AbCd"}, "/d"},
		// An account ID whose base64url starts with a dash is still an ID.
		{[]string{"operator", "add", "-A6WhP7ZXC8oComJwsV7og", "--data", "/d"}, []string{"operator", "add", "-A6WhP7ZXC8oComJwsV7og"}, "/d"},
		{[]string{"account", "remove", "-x", "-data=/d"}, []string{"account", "remove", "-x"}, "/d"},
		// Values may follow the flags; one that starts with a dash, after "--".
		{[]string{"operator", "add", "--data", "/d", "AbCd"}, []string{"operator", "add", "AbCd"}, "/d"},
		{[]string{"operator", "add", "--data", "/d", "--", "-A6WhP7ZXC8oComJwsV7og"}, []string{"operator", "add", "-A6WhP7ZXC8oComJwsV7og"}, "/d"},
		{[]string{"device", "remove", "--", "--data"}, []string{"device", "remove", "--data"}, "/default"},
		{[]string{"accounts"}, []string{"accounts"}, "/default"},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		data := fs.String("data", "/default", "")
		got := words(fs, c.args)
		if !reflect.DeepEqual(got, c.sub) || *data != c.data {
			t.Errorf("words(%q) = %q with data %q, want %q with %q", c.args, got, *data, c.sub, c.data)
		}
	}
}

func TestConsoleBase(t *testing.T) {
	for in, want := range map[string]string{
		"http://127.0.0.1:8090":    "http://127.0.0.1:8090",
		"http://localhost:8090/":   "http://localhost:8090",
		"https://kinfold.vpn:8443": "https://kinfold.vpn:8443",
	} {
		if got, err := consoleBase(in); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "127.0.0.1:8090", "ftp://box", "http://", "http://box/console", "http://box/?x=1", "http://u@box",
		"javascript:alert(1)"} {
		if got, err := consoleBase(bad); err == nil {
			t.Errorf("%s: %q accepted", bad, got)
		}
	}
}

// The API's server takes TLS 1.3 only, and keeps net/http's own error lines, which name the
// client's address, out of the log.
func TestTheAPIServerIsQuiet(t *testing.T) {
	srv := apiServer("127.0.0.1:0", http.NotFoundHandler())
	if srv.TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Errorf("the API takes TLS %#x and up", srv.TLSConfig.MinVersion)
	}
	if srv.ErrorLog == nil {
		t.Fatal("the API's server writes its errors to the standard logger")
	}
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(old)
	srv.ErrorLog.Print("http: TLS handshake error from 192.0.2.1:50000: EOF")
	if out.Len() != 0 {
		t.Errorf("a failed handshake was logged: %s", out.String())
	}
}
