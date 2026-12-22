// SPDX-License-Identifier: AGPL-3.0-or-later

// Package datadir takes care of the server's data directory: that one program at a time writes
// in it, and that a file there is whole or isn't there at all.
package datadir

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	lockFile = "kinfold.lock"
	// Socket is the admin socket's file.
	Socket = "admin.sock"
)

// ErrInUse says that a server, or a restore, is at work in the directory.
var ErrInUse = errors.New("a kinfold server is running on this data directory: stop it first")

// Lock takes the directory for this process, which holds it until it ends or calls release: a
// restore under a running server, or a second server, would leave the first one writing to a
// database that nobody opens again. The lock file stays; what counts is the lock on it.
func Lock(dir string) (release func(), err error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lock(f); err != nil {
		f.Close()
		return nil, err
	}
	// A server from before there was a lock holds none, but it answers on its socket.
	if c, err := net.DialTimeout("unix", filepath.Join(dir, Socket), 2*time.Second); err == nil {
		c.Close()
		f.Close()
		return nil, ErrInUse
	}
	return func() { f.Close() }, nil
}

// WriteFile puts data at path, for the server's user alone. A crash leaves the file as it was,
// or not there, never cut short.
func WriteFile(path string, data []byte) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Rename moves a file that is already on the disk to path, in place of what is there, and
// returns once the disk has that too.
func Rename(from, path string) error {
	if err := os.Rename(from, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Some file systems, and some systems, don't sync directories: then they have no need to, or no way.
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, errors.ErrUnsupported) && !errors.Is(err, os.ErrPermission) {
		return err
	}
	return nil
}

// Tidy deletes what a backup or a restore that was cut short left in the directory: each is a
// copy of the whole database. Call it with the lock held.
func Tidy(dir string) error {
	var errs []error
	for _, pattern := range []string{"backup-*.db*", "*.restoring*"} {
		left, err := filepath.Glob(filepath.Join(dir, pattern))
		errs = append(errs, err)
		for _, path := range left {
			errs = append(errs, os.Remove(path))
		}
	}
	return errors.Join(errs...)
}
