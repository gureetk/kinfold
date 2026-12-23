// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package datadir

import (
	"errors"
	"os"
	"syscall"
)

// lock takes the file, which the system gives back when the process ends, however it ends.
func lock(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrInUse
	}
	return err
}
