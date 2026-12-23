// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/apns"
	"github.com/gureetk/kinfold/server/internal/datadir"
)

// loadKey reads the server key's seed, making one on first start. It never leaves this file.
func loadKey(path string) (ed25519.PrivateKey, error) {
	seed, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := datadir.WriteFile(path, seed); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a server key", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// loadVAPID reads the server's Web Push key (RFC 8292), making one on first start. Phones
// hand its public half to their distributors, so it stays as long as this file does.
func loadVAPID(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		if raw, err = k.Bytes(); err != nil {
			return nil, err
		}
		if err := datadir.WriteFile(path, raw); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not a VAPID key", path)
	}
	return k, nil
}

// loadApple reads the server's own Apple push keys, if it has any (API.md §12): each a .p8
// file under the name Apple gives it, AuthKey_<key ID>.p8, where the key ID comes from.
func loadApple(team, app, sandbox, production string) (api.AppleConfig, error) {
	cfg := api.AppleConfig{BundleID: app, Keys: map[string]apns.Key{}}
	for _, k := range []struct{ env, path string }{{"sandbox", sandbox}, {"production", production}} {
		if k.path == "" {
			continue
		}
		name := "--apple-" + k.env
		id, named := strings.CutPrefix(filepath.Base(k.path), "AuthKey_")
		id, p8 := strings.CutSuffix(id, ".p8")
		if !named || !p8 || !apns.AppleID(id) {
			return cfg, fmt.Errorf("%s: keep the name Apple gave the key, AuthKey_<key ID>.p8; the server takes the key ID from it", name)
		}
		raw, err := os.ReadFile(k.path)
		if err != nil {
			return cfg, fmt.Errorf("%s: %w", name, err)
		}
		key, err := apns.ParseKey(raw)
		if err != nil {
			return cfg, fmt.Errorf("%s: %w", name, err)
		}
		if fi, err := os.Stat(k.path); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			slog.Warn("other users can read this Apple push key; make it readable only by the server's user", "flag", name)
		}
		cfg.Keys[k.env] = apns.Key{ID: id, Team: team, Private: key}
	}
	switch {
	case len(cfg.Keys) == 0 && (team != "" || app != ""):
		return cfg, errors.New("--apple-team and --apple-app go with --apple-sandbox, --apple-production or both")
	case len(cfg.Keys) == 0:
		return api.AppleConfig{}, nil
	case !apns.AppleID(team):
		return cfg, errors.New("--apple-team is your team's 10-character ID, from the membership details of your Apple developer account")
	case !bundleID(app):
		return cfg, errors.New("--apple-app is the bundle ID of the iOS app you build, such as ca.gureet.kinfold")
	}
	return cfg, nil
}

// bundleID says whether s can be an app's bundle ID: letters, digits, hyphens and periods,
// in two or more parts, at most 255 bytes.
func bundleID(s string) bool {
	parts := strings.Split(s, ".")
	if len(s) > 255 || len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return false
		}
	}
	return true
}
