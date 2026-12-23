// SPDX-License-Identifier: AGPL-3.0-or-later

package datadir_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/gureetk/kinfold/server/internal/datadir"
)

// One program at a time has the directory, until it lets go of it.
func TestLock(t *testing.T) {
	dir := t.TempDir()
	release, err := datadir.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := datadir.Lock(dir); !errors.Is(err, datadir.ErrInUse) {
		t.Fatalf("taken twice: %v", err)
	}
	release()
	release, err = datadir.Lock(dir)
	if err != nil {
		t.Fatalf("after it was let go: %v", err)
	}
	release()

	// A server that knows no lock is told by its socket, and what a killed one left isn't one.
	sock := filepath.Join(dir, datadir.Socket)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	if _, err := datadir.Lock(dir); !errors.Is(err, datadir.ErrInUse) {
		t.Fatalf("under an older server: %v", err)
	}
	l.Close()
	if _, err := os.Stat(sock); err != nil {
		t.Fatal(err)
	}
	if release, err = datadir.Lock(dir); err != nil {
		t.Fatalf("with a socket nobody answers on: %v", err)
	}
	release()
}

// A file is written whole, for its owner alone, in place of what was there.
func TestWriteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.key")
	os.WriteFile(path+".new", []byte("cut sh"), 0o600) // what a crash left
	for _, want := range []string{"one", "two"} {
		if err := datadir.WriteFile(path, []byte(want)); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != want {
			t.Fatalf("%q, want %q", got, want)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if left, _ := filepath.Glob(path + ".*"); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
	if err := datadir.WriteFile(filepath.Join(path, "x"), nil); err == nil {
		t.Error("written where there is no directory")
	}
}

// What a backup or a restore that was killed left goes; everything else stays.
func TestTidy(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"backup-0011223344556677.db", "backup-0011223344556677.db-journal", "kinfold.db.restoring", "kinfold.db.restoring-wal",
		"kinfold.db", "kinfold.db-wal", "server.key", "vapid.key"} {
		os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600)
	}
	if err := datadir.Tidy(dir); err != nil {
		t.Fatal(err)
	}
	var left []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if len(left) != 4 {
		t.Errorf("left: %q", left)
	}
}
