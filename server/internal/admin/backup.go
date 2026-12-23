// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"archive/tar"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gureetk/kinfold/server/internal/datadir"
	"github.com/gureetk/kinfold/server/internal/kcrypto"
	"github.com/gureetk/kinfold/server/internal/store"
)

// BackupFiles are what a backup holds, as the archive names them: a snapshot of the database
// and the server's keys. The map files are left out; they come from the operator's own copies.
var BackupFiles = []string{"kinfold.db", "server.key", "vapid.key"}

// partial is what the name of an archive that is still being written ends with.
const partial = ".part"

// ours is how backup names an archive when it is given a folder. The nightly backups of
// earlier versions have no time in their name.
var ours = regexp.MustCompile(`^kinfold-\d{4}-\d{2}-\d{2}(-\d{4})?\.tar$`)

// backup writes the server's data to a tar archive at file, which must not exist yet, or in
// file if that is a folder, under a name with the time in it. There it then deletes all but
// the newest keep archives of that kind, unless keep is 0. The database is a snapshot taken
// while the server runs. vapid.key is left out if the server has none.
func (a *Admin) backup(r *http.Request) (int, any, error) {
	snap, ok := a.Store.(interface{ Backup(path string) error })
	if !ok || a.DataDir == "" {
		return 0, nil, &httpError{http.StatusServiceUnavailable, "this server's store can't be backed up"}
	}
	var in struct {
		File string `json:"file"`
		Keep int    `json:"keep"`
	}
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	file := in.File
	if !filepath.IsAbs(file) {
		return 0, nil, &httpError{http.StatusBadRequest, "file is an absolute path"}
	}
	now := a.Clock.Now()
	dir := ""
	if fi, err := os.Stat(file); err == nil && fi.IsDir() {
		dir, file = file, filepath.Join(file, "kinfold-"+time.UnixMilli(int64(now)).UTC().Format("2006-01-02-1504")+".tar")
	}
	if in.Keep < 0 || (in.Keep > 0 && dir == "") {
		return 0, nil, &httpError{http.StatusBadRequest, "keep is how many backups stay in a folder: give an existing folder, not a file"}
	}
	if !a.backing.TryLock() {
		return 0, nil, &httpError{http.StatusConflict, "another backup is being made"}
	}
	defer a.backing.Unlock()
	if _, err := os.Lstat(file); err == nil {
		return 0, nil, &httpError{http.StatusConflict, "the file exists"}
	}
	size, err := a.writeBackup(snap.Backup, file, now)
	if err != nil {
		return 0, nil, mapError(err)
	}
	err = a.Store.Update(func(tx store.Tx) error {
		st, err := tx.Settings()
		if err != nil {
			return err
		}
		st.LastBackupAt = now
		return tx.PutSettings(st)
	})
	if err != nil {
		return 0, nil, err
	}
	deleted := 0
	if dir != "" {
		if deleted, err = keepNewest(dir, in.Keep); err != nil {
			return 0, nil, err
		}
	}
	return http.StatusOK, map[string]any{"file": file, "size": size, "at": now, "deleted": deleted}, nil
}

// writeBackup makes the archive beside its place first, so that one under its own name is whole.
func (a *Admin) writeBackup(snapshot func(path string) error, file string, now uint64) (size int64, err error) {
	tmp := file + partial
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() {
		out.Close()
		if err != nil {
			os.Remove(tmp)
		}
	}()
	db := filepath.Join(a.DataDir, "backup-"+hex.EncodeToString(kcrypto.Random(8))+".db") // datadir.Tidy knows the name
	if err := snapshot(db); err != nil {
		return 0, err
	}
	defer os.Remove(db)
	tw := tar.NewWriter(out)
	for _, name := range BackupFiles {
		src := filepath.Join(a.DataDir, name)
		if name == "kinfold.db" {
			src = db
		}
		if err := addFile(tw, name, src, now); errors.Is(err, fs.ErrNotExist) && name == "vapid.key" {
			continue
		} else if err != nil {
			return 0, err
		}
	}
	if err := tw.Close(); err != nil {
		return 0, err
	}
	if err := out.Sync(); err != nil {
		return 0, err
	}
	if size, err = out.Seek(0, io.SeekCurrent); err != nil {
		return 0, err
	}
	if err := out.Close(); err != nil {
		return 0, err
	}
	return size, datadir.Rename(tmp, file)
}

func addFile(tw *tar.Writer, name, src string, now uint64) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: time.UnixMilli(int64(now)), Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, st.Size())
	return err
}

// keepNewest deletes the archives in dir that backup named, but for the newest n of them (all
// stay if n is 0), and those that a backup cut short left half written. It counts them rather
// than going by their age: then a clock that was wrong, or a month without backups, can't leave
// the folder empty.
func keepNewest(dir string, n int) (deleted int, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if whole, cut := strings.CutSuffix(name, partial); cut && ours.MatchString(whole) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return deleted, err
			}
		} else if ours.MatchString(name) && e.Type().IsRegular() {
			names = append(names, name)
		}
	}
	if n == 0 || len(names) <= n {
		return deleted, nil
	}
	slices.Sort(names) // by their dates
	for _, name := range names[:len(names)-n] {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}
