// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func when0(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }

func writePair(t *testing.T, c tls.Certificate, certFile, keyFile string) {
	t.Helper()
	k, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: c.Certificate[0]}, keyFile: {Type: "PRIVATE KEY", Bytes: k}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A command that has a use for everything it was given does it, and any other changes nothing:
// "settings member-tokens on" used to print the settings as if it had.
func TestCommands(t *testing.T) {
	dir, folder := t.TempDir(), t.TempDir()
	var err error
	run := func(line string) (string, error) {
		args := append(strings.Fields(line), "--data", dir)
		return printed(t, func() { err = operate(args) }), err
	}
	printed(t, func() { running(t, dir) })
	for _, c := range []struct{ line, says string }{
		{"settings", "member tokens false, web devices false"},
		{"settings --member-tokens on --web-devices on", "member tokens true, web devices true"},
		{"settings --web-devices off", "member tokens true, web devices false"},
		{"limits set search_per_minute 7", "7  (set)"},
		{"limits reset search_per_minute", "search_per_minute"},
		{"token create --expires 48h", "expires 20"},
		{"token list", "spent false"},
		{"setup", "KFS0"},
		{"status", "last backup: -"},
		{"repair start --hours 1", "repair mode until 20"},
		{"repair end", ""},
		{"accounts", ""},
		{"circles", ""},
		{"region list", "no coarse archive"},
		{"admin login", "/login?code="},
		{"backup " + folder + " --keep 2", "kinfold-20"},
		{"backup " + filepath.Join(folder, "mine.tar"), "mine.tar"},
	} {
		if out, err := run(c.line); err != nil || !strings.Contains(out, c.says) {
			t.Errorf("%s: %v\n%s", c.line, err, out)
		}
	}
	for _, line := range []string{"settings member-tokens on", "settings --member-token off", "settings --member-tokens yes", "settings --hours 3", "status now",
		"token create --expires -1h", "token create --expires 0s", "token revoke", "token", "limits set search_per_minute", "limits set no_such_limit 4",
		"limits --expires 4h", "repair", "repair start 3", "backup", "backup " + filepath.Join(folder, "b.tar") + " --keep 3", "operator add not-an-id!",
		"region add home", "nothing"} {
		if out, err := run(line); err == nil {
			t.Errorf("%s: done\n%s", line, out)
		}
	}
	if out, err := run("settings"); err != nil || !strings.Contains(out, "member tokens true, web devices false") {
		t.Errorf("a command that was refused changed the settings: %v\n%s", err, out)
	}
	for _, line := range []string{"backup --help", "token create -h"} {
		if out, err := run(line); err != nil || !strings.Contains(out, "usage: kinfold "+strings.TrimSuffix(strings.TrimSuffix(line, " --help"), " -h")) {
			t.Errorf("%s: %v\n%s", line, err, out)
		}
	}
	for name := range commands {
		if !strings.Contains(usage(), "kinfold "+name) {
			t.Errorf("the usage text lacks %q", name)
		}
	}
}
