// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/tar"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gureetk/kinfold/server/internal/admin"
	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/datadir"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/sqlstore"
)

// restore puts a backup in place in a data directory while the server is stopped, and starts
// repair mode there (API.md §6) for when it next runs, so phones can post again what the
// backup lacks. The keys come back with the database: the server is the one that was backed up.
func restore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	data := fs.String("data", defaultData, "data directory to restore into, with the server stopped")
	hours := fs.Uint64("hours", admin.MaxRepairHours, "how long repair mode lasts, at most 72 hours")
	var file string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		file, args = args[0], args[1:]
	}
	fs.Parse(args)
	if file == "" || fs.NArg() != 0 {
		return errors.New("usage: kinfold restore FILE [--data DIR] [--hours 72]")
	}
	privateFiles()
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	release, err := datadir.Lock(*data)
	if err != nil {
		return err
	}
	defer release()
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	// Every file is written beside its place first, and moved there once the whole archive
	// has been read.
	staged := map[string]string{}
	defer func() {
		for _, tmp := range staged {
			os.Remove(tmp)
		}
	}()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fmt.Errorf("%s isn't a backup: %w", file, err)
		}
		name := hdr.Name
		if !slices.Contains(admin.BackupFiles, name) || staged[name] != "" || hdr.Typeflag != tar.TypeReg ||
			(name != "kinfold.db" && hdr.Size != 32) {
			return fmt.Errorf("%s isn't a backup: it holds %q", file, name)
		}
		tmp := filepath.Join(*data, name+".restoring")
		out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		staged[name] = tmp
		_, err = io.Copy(out, tr)
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	if staged["kinfold.db"] == "" || staged["server.key"] == "" {
		return fmt.Errorf("%s isn't a backup: it lacks the database or the server key", file)
	}
	// The database is opened, brought to this server's schema and put in repair mode before
	// anything in the directory is replaced, so a backup this server can't read changes nothing.
	now := clock.System{}.Now()
	until := now + min(max(*hours, 1), admin.MaxRepairHours)*3_600_000
	if err := repairFrom(staged["kinfold.db"], now, until); err != nil {
		return fmt.Errorf("the backup's database: %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(filepath.Join(*data, "kinfold.db"+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// The database goes last: until it is there, the server that was here still has its own.
	for _, name := range []string{"vapid.key", "server.key", "kinfold.db"} {
		tmp, ok := staged[name]
		if !ok {
			continue
		}
		if err := datadir.Rename(tmp, filepath.Join(*data, name)); err != nil {
			return err
		}
		delete(staged, name)
	}
	fmt.Printf("Restored into %s. The server starts in repair mode until %v, so phones can post again what the backup lacks.\n",
		*data, when(float64(until)))
	fmt.Print(restoredWarning)
	return nil
}

// restoredWarning is what restore says once it has finished: a backup is the server as it
// was, so what ended after it was made is in force again, and only the operator can know
// what that was.
const restoredWarning = `
Every device has to log in again: the backup's sessions were ended.
A backup is the server as it was when it was made. What ended after that is in force again:
devices and accounts that were removed, registration tokens that were used or revoked, and
invites, share links and silence alerts that were ended, until they run out. Remove again
what you removed since: "kinfold device remove ID", "kinfold account remove ID", "kinfold
token revoke ID". A lost phone that its owner removed in the app since is let in again too,
until the family's phones have sent what the backup lacks, and for longer if the phone that
removed it was set up after the backup: remove it as well. Someone who turned their silence
alerts off since has to do it again, on their phone: no command does it for them.
`

// repairFrom opens a restored database, which brings it to this server's schema, and starts
// repair mode in it, from now until the given time. It ends every login the backup holds:
// a session that was ended since the backup was made, by a logout or with its device, would
// otherwise be good again, and so would an unanswered login challenge.
func repairFrom(path string, from, until uint64) error {
	st, err := sqlstore.Open(path)
	if err != nil {
		return err
	}
	err = st.Update(func(tx store.Tx) error {
		s, err := tx.Settings()
		if err != nil {
			return err
		}
		s.RepairFrom, s.RepairUntil = from, until
		if err := tx.PutSettings(s); err != nil {
			return err
		}
		return tx.EndLogins()
	})
	if cerr := st.Close(); err == nil {
		err = cerr
	}
	if _, serr := os.Stat(path + "-wal"); err == nil && serr == nil {
		err = errors.New("it didn't close cleanly")
	}
	return err
}
