// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sqlstore keeps what the server holds (API.md §15) in an SQLite file in WAL mode,
// so that reads don't wait for writes. One connection writes and every write is synced to
// disk before it is acknowledged. The driver is pure Go: SQLite compiled to WebAssembly and
// translated to Go, which keeps all of SQLite's memory inside one bounds-checked slice.
//
// A circle's public state isn't stored. It is replayed from the circle's log, the signed
// record it comes from, and kept in memory once replayed.
package sqlstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	_ "github.com/ncruces/go-sqlite3/driver"

	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// schema holds one script per schema version, N.sql taking a database from version N-1
// to N. PRAGMA user_version records the version a database is at.
//
//go:embed schema/*.sql
var schema embed.FS

// schemaVersion is the version this server's code reads and writes.
const schemaVersion = 15

// readers is how many connections may read at once.
const readers = 4

// Store is a store.Store in an SQLite file.
type Store struct {
	w, r *sql.DB
	wmu  sync.Mutex // held through a write transaction and the update of states after it
	dsn  func(url.Values) string

	mu     sync.Mutex
	states map[string]*memberlog.State // the latest state known of each circle, by ID
}

// Open opens the database at path, creating it if need be.
func Open(path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Only the server's user may read the file.
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	dsn := func(params url.Values) string {
		return (&url.URL{Scheme: "file", Path: abs, RawQuery: params.Encode()}).String()
	}
	w, err := sql.Open("sqlite3", dsn(url.Values{"_txlock": {"immediate"},
		"_pragma": {"busy_timeout(10000)", "foreign_keys(on)", "synchronous(full)"}}))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	var mode string
	if err := w.QueryRow(`PRAGMA journal_mode = wal`).Scan(&mode); err != nil {
		w.Close()
		return nil, fmt.Errorf("sqlstore: %s: switching to WAL mode: %w", path, err)
	} else if mode != "wal" {
		w.Close()
		return nil, fmt.Errorf("sqlstore: %s: can't use WAL mode, only %q", path, mode)
	}
	if err := migrate(w); err != nil {
		w.Close()
		return nil, fmt.Errorf("sqlstore: %s: %w", path, err)
	}
	r, err := sql.Open("sqlite3", dsn(url.Values{"_pragma": {"busy_timeout(10000)", "query_only(on)"}}))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(readers)
	r.SetMaxIdleConns(readers)
	return &Store{w: w, r: r, dsn: dsn, states: map[string]*memberlog.State{}}, nil
}

// Backup writes a consistent snapshot of the database to path, a file that must not exist yet,
// readable only by the server's user. It reads on a connection of its own, so writes go on
// meanwhile.
func (s *Store) Backup(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	err = func() error {
		db, err := sql.Open("sqlite3", s.dsn(url.Values{"_pragma": {"busy_timeout(10000)"}}))
		if err != nil {
			return err
		}
		defer db.Close()
		if _, err := db.Exec(`VACUUM INTO ?`, path); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		return f.Sync()
	}()
	if err != nil {
		os.Remove(path)
	}
	return err
}

// migrate brings the database to schemaVersion, one version per transaction.
func migrate(w *sql.DB) error {
	var v int
	if err := w.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > schemaVersion {
		return fmt.Errorf("the database has schema version %d, newer than this server's %d", v, schemaVersion)
	}
	for ; v < schemaVersion; v++ {
		script, err := schema.ReadFile(fmt.Sprintf("schema/%d.sql", v+1))
		if err != nil {
			return err
		}
		if err := step(w, string(script), v+1); err != nil {
			return fmt.Errorf("upgrading to schema version %d: %w", v+1, err)
		}
	}
	return nil
}

func step(w *sql.DB, script string, to int) error {
	tx, err := w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(script); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, to)); err != nil {
		return err
	}
	return tx.Commit()
}

// Close closes the database.
func (s *Store) Close() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

// tx is a transaction. pending holds the states of circles this transaction changed.
type tx struct {
	s       *Store
	q       *sql.Tx
	pending map[string]*memberlog.State
	gone    [][]byte // circles this transaction deleted
}

func (s *Store) Update(fn func(store.Tx) error) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	q, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer q.Rollback() // does nothing after a commit; also runs when fn panics
	t := &tx{s: s, q: q, pending: map[string]*memberlog.State{}}
	if err := fn(t); err != nil {
		return err
	}
	if err := q.Commit(); err != nil {
		return err
	}
	// Still holding wmu, so states are remembered in the order they were committed.
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, st := range t.pending {
		s.states[id] = st
	}
	for _, id := range t.gone {
		delete(s.states, string(id))
	}
	return nil
}

func (s *Store) View(fn func(store.Tx) error) error {
	q, err := s.r.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer q.Rollback()
	return fn(&tx{s: s, q: q})
}

// Integers are stored as SQLite's signed 64 bits; a u64 keeps its bits.
func i64(u uint64) int64 { return int64(u) }

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// nilIfEmpty keeps "absent" as nil whatever the driver returns for an empty value.
func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// frames and unframes store a list of byte strings in one column.
func frames(list [][]byte) []byte {
	out := []byte{}
	for _, b := range list {
		out = wire.AppendFrame(out, b)
	}
	return out
}

func unframes(b []byte) ([][]byte, error) {
	if len(b) == 0 {
		return nil, nil
	}
	return wire.Frames(b, 1<<20, 1<<30)
}

// ---- settings and tokens ----

func (t *tx) Settings() (store.Settings, error) {
	var s store.Settings
	var until, from, backup, silences int64
	err := t.q.QueryRow(`SELECT member_tokens, web_devices, repair_until, repair_from, last_backup_at, web_tile_ranges, limits,
		presence_devices, silences_at FROM settings WHERE id = 1`).Scan(&s.MemberTokens, &s.WebDevices, &until, &from, &backup,
		&s.WebTileRanges, &s.Limits, &s.PresenceDevices, &silences)
	s.RepairUntil, s.RepairFrom, s.LastBackupAt, s.SilencesAt = uint64(until), uint64(from), uint64(backup), uint64(silences)
	return s, err
}

func (t *tx) PutSettings(s store.Settings) error {
	_, err := t.q.Exec(`UPDATE settings SET member_tokens = ?, web_devices = ?, repair_until = ?, repair_from = ?, last_backup_at = ?,
		web_tile_ranges = ?, limits = ?, presence_devices = ?, silences_at = ? WHERE id = 1`,
		s.MemberTokens, s.WebDevices, i64(s.RepairUntil), i64(s.RepairFrom), i64(s.LastBackupAt), s.WebTileRanges, s.Limits,
		s.PresenceDevices, i64(s.SilencesAt))
	return err
}

const tokenCols = `hash, created_at, expires_at, spent, invite`

func scanToken(row interface{ Scan(...any) error }) (store.Token, error) {
	var v store.Token
	var created, expires int64
	err := row.Scan(&v.Hash, &created, &expires, &v.Spent, &v.Invite)
	v.CreatedAt, v.ExpiresAt, v.Invite = uint64(created), uint64(expires), nilIfEmpty(v.Invite)
	return v, notFound(err)
}

func (t *tx) PutToken(v store.Token) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO tokens (`+tokenCols+`) VALUES (?, ?, ?, ?, ?)`,
		v.Hash, i64(v.CreatedAt), i64(v.ExpiresAt), v.Spent, nilIfEmpty(v.Invite))
	return err
}

func (t *tx) Token(hash []byte) (store.Token, error) {
	return scanToken(t.q.QueryRow(`SELECT `+tokenCols+` FROM tokens WHERE hash = ?`, hash))
}

func (t *tx) Tokens() ([]store.Token, error) {
	rows, err := t.q.Query(`SELECT ` + tokenCols + ` FROM tokens ORDER BY created_at, hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Token
	for rows.Next() {
		v, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *tx) DeleteToken(hash []byte) error {
	return deleteOne(t.q.Exec(`DELETE FROM tokens WHERE hash = ?`, hash))
}

// deleteOne turns a delete that found nothing into ErrNotFound.
func deleteOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, store.ErrNotFound)
	}
	return nil
}

// ---- accounts, devices, challenges, sessions ----

const accountCols = `id, ik, chain, operator, created_at, nickname`

func scanAccount(row interface{ Scan(...any) error }) (store.Account, error) {
	var v store.Account
	var created int64
	err := row.Scan(&v.ID, &v.IK, &v.Chain, &v.Operator, &created, &v.Nickname)
	v.CreatedAt, v.Chain = uint64(created), nilIfEmpty(v.Chain)
	return v, notFound(err)
}

func (t *tx) PutAccount(v store.Account) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO accounts (`+accountCols+`) VALUES (?, ?, ?, ?, ?, ?)`,
		v.ID, v.IK, nilIfEmpty(v.Chain), v.Operator, i64(v.CreatedAt), v.Nickname)
	return err
}

func (t *tx) Account(id []byte) (store.Account, error) {
	return scanAccount(t.q.QueryRow(`SELECT `+accountCols+` FROM accounts WHERE id = ?`, id))
}

func (t *tx) Accounts() ([]store.Account, error) {
	rows, err := t.q.Query(`SELECT ` + accountCols + ` FROM accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Account
	for rows.Next() {
		v, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *tx) DeleteAccount(id []byte) error {
	_, err := t.q.Exec(`DELETE FROM accounts WHERE id = ?`, id)
	return err
}

const deviceCols = `id, account, kind, dsk, cert, bundle, created_at, last_seen_at, nickname, removed`

func scanDevice(row interface{ Scan(...any) error }) (store.Device, error) {
	var v store.Device
	var created, seen int64
	err := row.Scan(&v.ID, &v.Account, &v.Kind, &v.DSK, &v.Cert, &v.Bundle, &created, &seen, &v.Nickname, &v.Removed)
	v.CreatedAt, v.LastSeenAt, v.Bundle = uint64(created), uint64(seen), nilIfEmpty(v.Bundle)
	return v, notFound(err)
}

func (t *tx) PutDevice(v store.Device) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO devices (`+deviceCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ID, v.Account, v.Kind, v.DSK, v.Cert, nilIfEmpty(v.Bundle), i64(v.CreatedAt), i64(v.LastSeenAt), v.Nickname, v.Removed)
	return err
}

func (t *tx) Device(id []byte) (store.Device, error) {
	return scanDevice(t.q.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE id = ?`, id))
}

func (t *tx) DevicesOf(account []byte) ([]store.Device, error) {
	rows, err := t.q.Query(`SELECT `+deviceCols+` FROM devices WHERE account = ? ORDER BY id`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Device
	for rows.Next() {
		v, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *tx) DeleteDevice(id []byte) error {
	_, err := t.q.Exec(`DELETE FROM devices WHERE id = ?`, id)
	return err
}

func (t *tx) PutChallenge(v store.Challenge) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO challenges (challenge, device, expires_at) VALUES (?, ?, ?)`,
		v.Challenge, v.Device, i64(v.ExpiresAt))
	return err
}

func (t *tx) Challenge(c []byte) (store.Challenge, error) {
	v := store.Challenge{}
	var expires int64
	err := t.q.QueryRow(`SELECT challenge, device, expires_at FROM challenges WHERE challenge = ?`, c).
		Scan(&v.Challenge, &v.Device, &expires)
	v.ExpiresAt = uint64(expires)
	return v, notFound(err)
}

func (t *tx) TakeChallenge(c []byte) (store.Challenge, error) {
	v := store.Challenge{}
	var expires int64
	err := t.q.QueryRow(`DELETE FROM challenges WHERE challenge = ? RETURNING challenge, device, expires_at`, c).
		Scan(&v.Challenge, &v.Device, &expires)
	v.ExpiresAt = uint64(expires)
	return v, notFound(err)
}

func (t *tx) PutSession(v store.Session) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO sessions (hash, device, expires_at) VALUES (?, ?, ?)`,
		v.Hash, v.Device, i64(v.ExpiresAt))
	return err
}

func (t *tx) Session(hash []byte) (store.Session, error) {
	v := store.Session{}
	var expires int64
	err := t.q.QueryRow(`SELECT hash, device, expires_at FROM sessions WHERE hash = ?`, hash).Scan(&v.Hash, &v.Device, &expires)
	v.ExpiresAt = uint64(expires)
	return v, notFound(err)
}

func (t *tx) DeleteSession(hash []byte) error {
	_, err := t.q.Exec(`DELETE FROM sessions WHERE hash = ?`, hash)
	return err
}

func (t *tx) DeleteSessionsOf(device []byte) error {
	_, err := t.q.Exec(`DELETE FROM sessions WHERE device = ?`, device)
	return err
}

func (t *tx) EndLogins() error {
	if _, err := t.q.Exec(`DELETE FROM sessions`); err != nil {
		return err
	}
	_, err := t.q.Exec(`DELETE FROM challenges`)
	return err
}

// ---- circles ----

func (t *tx) CreateCircle(c store.Circle, genesis []byte) error {
	s := c.State
	if s.Seq != 0 {
		return errors.New("sqlstore: a circle starts at entry 0")
	}
	if _, err := t.q.Exec(`INSERT INTO circles (id, seq, head, created_at) VALUES (?, 0, ?, ?)`,
		c.ID, memberlog.Hash(genesis), i64(c.CreatedAt)); err != nil {
		return err
	}
	return t.stored(c.ID, genesis, s, c.CreatedAt)
}

func (t *tx) AppendEntry(circle, raw []byte, s *memberlog.State, at uint64) error {
	res, err := t.q.Exec(`UPDATE circles SET seq = ?, head = ?,
		closed_at = CASE WHEN closed_at IS NULL AND ? THEN ? ELSE closed_at END
		WHERE id = ? AND seq = ?`, s.Seq, memberlog.Hash(raw), len(s.Members) == 0, i64(at), circle, s.Seq-1)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, fmt.Errorf("sqlstore: entry %d doesn't follow the circle's head", s.Seq))
	}
	// A circle with no members has no one to read its envelopes and objects, which go now
	// rather than with the circle: leaving must not keep what was stored.
	if len(s.Members) == 0 {
		if _, err := t.q.Exec(`DELETE FROM envelopes WHERE circle = ?`, circle); err != nil {
			return err
		}
		if _, err := t.q.Exec(`DELETE FROM objects WHERE circle = ?`, circle); err != nil {
			return err
		}
	}
	return t.stored(circle, raw, s, at)
}

// stored records an entry, the circle's members after it, and its state.
func (t *tx) stored(circle, raw []byte, s *memberlog.State, at uint64) error {
	if _, err := t.q.Exec(`INSERT INTO entries (circle, seq, hash, raw, appended_at) VALUES (?, ?, ?, ?, ?)`,
		circle, s.Seq, memberlog.Hash(raw), raw, i64(at)); err != nil {
		return err
	}
	if _, err := t.q.Exec(`DELETE FROM members WHERE circle = ?`, circle); err != nil {
		return err
	}
	for acc := range s.Members {
		if _, err := t.q.Exec(`INSERT INTO members (account, circle) VALUES (?, ?)`, []byte(acc), circle); err != nil {
			return err
		}
	}
	t.pending[string(circle)] = s
	return nil
}

func (t *tx) Circle(id []byte) (store.Circle, error) {
	var seq, created int64
	if err := t.q.QueryRow(`SELECT seq, created_at FROM circles WHERE id = ?`, id).Scan(&seq, &created); err != nil {
		return store.Circle{}, notFound(err)
	}
	st, err := t.state(id, seq)
	if err != nil {
		return store.Circle{}, err
	}
	return store.Circle{ID: id, State: st, CreatedAt: uint64(created)}, nil
}

// state returns the circle's state after entry seq: from this transaction, from memory, or
// replayed from the log, starting from what memory holds when it can.
func (t *tx) state(id []byte, seq int64) (*memberlog.State, error) {
	if st := t.pending[string(id)]; st != nil {
		return st, nil
	}
	t.s.mu.Lock()
	known := t.s.states[string(id)]
	t.s.mu.Unlock()
	if known != nil && known.Seq == seq {
		return known, nil
	}
	st := memberlog.New()
	if known != nil && known.Seq < seq {
		st = known
	}
	rows, err := t.q.Query(`SELECT raw FROM entries WHERE circle = ? AND seq > ? AND seq <= ? ORDER BY seq`, id, st.Seq, seq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		next, _, err := memberlog.Apply(st, raw)
		if err != nil {
			return nil, fmt.Errorf("sqlstore: a circle's stored log fails at entry %d: %w", st.Seq+1, err)
		}
		st = next
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if st.Seq != seq {
		return nil, fmt.Errorf("sqlstore: a circle's stored log ends at entry %d, not %d", st.Seq, seq)
	}
	// Remember it unless memory already holds something newer: a reader may be looking at
	// an older snapshot than the last write.
	t.s.mu.Lock()
	if cur := t.s.states[string(id)]; cur == nil || cur.Seq < st.Seq {
		t.s.states[string(id)] = st
	}
	t.s.mu.Unlock()
	return st, nil
}

func (t *tx) Entries(circle []byte, after int64, limit, maxBytes int) ([][]byte, error) {
	if err := t.circleExists(circle); err != nil {
		return nil, err
	}
	rows, err := t.q.Query(`SELECT raw FROM entries WHERE circle = ? AND seq > ? ORDER BY seq LIMIT ?`, circle, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	size := 0
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if len(out) > 0 && size+len(raw) > maxBytes {
			break
		}
		out = append(out, raw)
		size += len(raw)
	}
	return out, rows.Err()
}

func (t *tx) circleExists(id []byte) error {
	var one int
	return notFound(t.q.QueryRow(`SELECT 1 FROM circles WHERE id = ?`, id).Scan(&one))
}

func (t *tx) SeqOf(circle, hash []byte) (int64, bool, error) {
	var seq int64
	err := t.q.QueryRow(`SELECT seq FROM entries WHERE circle = ? AND hash = ?`, circle, hash).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, t.circleExists(circle)
	}
	return seq, err == nil, err
}

func (t *tx) CirclesOf(account []byte) ([]store.Circle, error) {
	rows, err := t.q.Query(`SELECT circle FROM members WHERE account = ? ORDER BY circle`, account)
	if err != nil {
		return nil, err
	}
	var ids [][]byte
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]store.Circle, 0, len(ids))
	for _, id := range ids {
		c, err := t.Circle(id)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (t *tx) Circles() ([]store.Circle, error) {
	rows, err := t.q.Query(`SELECT id FROM circles ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var ids [][]byte
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]store.Circle, 0, len(ids))
	for _, id := range ids {
		c, err := t.Circle(id)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (t *tx) PutRemoval(v store.Removal) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO removals (circle, device, account, seq, at) VALUES (?, ?, ?, ?, ?)`,
		v.Circle, v.Device, nilIfEmpty(v.Account), v.Seq, i64(v.At))
	return err
}

func (t *tx) Removal(circle, device []byte) (store.Removal, error) {
	v := store.Removal{}
	var at int64
	err := t.q.QueryRow(`SELECT circle, device, account, seq, at FROM removals WHERE circle = ? AND device = ?`, circle, device).
		Scan(&v.Circle, &v.Device, &v.Account, &v.Seq, &at)
	v.At, v.Account = uint64(at), nilIfEmpty(v.Account)
	return v, notFound(err)
}

// ---- envelopes ----

func (t *tx) PutEnvelope(v store.Envelope) (uint64, error) {
	var account any
	if len(v.Account) > 0 {
		account = v.Account
	}
	res, err := t.q.Exec(`INSERT INTO envelopes (circle, sender, received_at, expires_at, raw, account, size)
		VALUES (?, ?, ?, ?, ?, COALESCE(?, (SELECT account FROM devices WHERE id = ?), ?), ?)`,
		v.Circle, v.Sender, i64(v.ReceivedAt), i64(v.ExpiresAt), v.Raw, account, v.Sender, v.Sender, len(v.Raw))
	if err != nil {
		return 0, err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	for _, r := range v.Recipients {
		if _, err := t.q.Exec(`INSERT OR IGNORE INTO deliveries (device, seq) VALUES (?, ?)`, r, seq); err != nil {
			return 0, err
		}
	}
	return uint64(seq), nil
}

func (t *tx) Inbox(device []byte, circles [][]byte, after uint64, limit, maxBytes int, now uint64) ([]store.Envelope, bool, error) {
	in := map[string]bool{}
	for _, c := range circles {
		in[string(c)] = true
	}
	rows, err := t.q.Query(`SELECT e.seq, e.circle, e.sender, e.received_at, e.expires_at, e.raw
		FROM deliveries d JOIN envelopes e ON e.seq = d.seq
		WHERE d.device = ? AND d.seq > ? AND e.expires_at > ?
		ORDER BY d.seq`, device, i64(after), i64(now))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []store.Envelope
	size := 0
	for rows.Next() {
		var e store.Envelope
		var seq, received, expires int64
		if err := rows.Scan(&seq, &e.Circle, &e.Sender, &received, &expires, &e.Raw); err != nil {
			return nil, false, err
		}
		if !in[string(e.Circle)] {
			continue
		}
		if len(out) == limit || (len(out) > 0 && size+8+len(e.Raw) > maxBytes) {
			return out, true, nil
		}
		e.Seq, e.ReceivedAt, e.ExpiresAt = uint64(seq), uint64(received), uint64(expires)
		out = append(out, e)
		size += 8 + len(e.Raw)
	}
	return out, false, rows.Err()
}

// ---- stored objects ----

func (t *tx) PutObject(v store.Object, now uint64) (uint64, error) {
	var last int64
	if err := t.q.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM objects`).Scan(&last); err != nil {
		return 0, err
	}
	v.Seq = max(uint64(last)+1, now*1000)
	_, err := t.q.Exec(`INSERT OR REPLACE INTO objects (circle, id, rev, raw, owner, author, seq, orphaned)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, v.Circle, v.ID, i64(v.Rev), v.Raw, v.Owner, v.Author, i64(v.Seq), i64(v.Orphaned))
	return v.Seq, err
}

const objectColumns = `circle, id, rev, raw, owner, author, seq, orphaned`

func scanObject(row interface{ Scan(...any) error }) (store.Object, error) {
	var v store.Object
	var rev, seq, orphaned int64
	err := row.Scan(&v.Circle, &v.ID, &rev, &v.Raw, &v.Owner, &v.Author, &seq, &orphaned)
	v.Rev, v.Seq, v.Orphaned, v.Raw = uint64(rev), uint64(seq), uint64(orphaned), nilIfEmpty(v.Raw)
	return v, err
}

func (t *tx) Object(circle, id []byte) (store.Object, error) {
	v, err := scanObject(t.q.QueryRow(`SELECT `+objectColumns+` FROM objects WHERE circle = ? AND id = ?`, circle, id))
	return v, notFound(err)
}

func (t *tx) Objects(circle []byte, after uint64, limit, maxBytes int) ([]store.Object, bool, error) {
	rows, err := t.q.Query(`SELECT `+objectColumns+` FROM objects
		WHERE circle = ? AND seq > ? AND raw IS NOT NULL ORDER BY seq`, circle, i64(after))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []store.Object
	size := 0
	for rows.Next() {
		v, err := scanObject(rows)
		if err != nil {
			return nil, false, err
		}
		if len(out) == limit || (len(out) > 0 && size+len(v.Raw) > maxBytes) {
			return out, true, nil
		}
		out = append(out, v)
		size += len(v.Raw)
	}
	return out, false, rows.Err()
}

func (t *tx) ObjectUsage(circle, owner []byte) (int, int, error) {
	var n, size int64
	err := t.q.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(raw)), 0) FROM objects
		WHERE circle = ? AND (? IS NULL OR owner = ?) AND raw IS NOT NULL`, circle, owner, owner).Scan(&n, &size)
	return int(n), int(size), err
}

func (t *tx) OrphanObjects(circle, device []byte, at uint64) error {
	_, err := t.q.Exec(`UPDATE objects SET orphaned = ? WHERE circle = ? AND author = ? AND raw IS NOT NULL AND orphaned = 0`,
		i64(at), circle, device)
	return err
}

func (t *tx) Seen(circle, sender []byte, seq uint64) (store.SeenRecord, bool, error) {
	var r store.SeenRecord
	var digest []byte
	var received, keep int64
	err := t.q.QueryRow(`SELECT digest, received_at, keep_until FROM seen WHERE circle = ? AND sender = ? AND seq = ?`,
		circle, sender, i64(seq)).Scan(&digest, &received, &keep)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	copy(r.Digest[:], digest)
	r.ReceivedAt, r.KeepUntil = uint64(received), uint64(keep)
	return r, true, nil
}

func (t *tx) PutSeen(circle, sender []byte, seq uint64, r store.SeenRecord) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO seen (circle, sender, seq, digest, received_at, keep_until)
		VALUES (?, ?, ?, ?, ?, ?)`, circle, sender, i64(seq), r.Digest[:], i64(r.ReceivedAt), i64(r.KeepUntil))
	return err
}

// ---- invites ----

const inviteCols = `id, circle, account, expires_at, requests, askers, used, result, result_at, ended`

func scanInvite(row interface{ Scan(...any) error }) (store.Invite, error) {
	var v store.Invite
	var expires, resultAt int64
	var requests, askers []byte
	if err := row.Scan(&v.ID, &v.Circle, &v.Account, &expires, &requests, &askers, &v.Used, &v.Result, &resultAt, &v.Ended); err != nil {
		return v, notFound(err)
	}
	var err1, err2 error
	v.Requests, err1 = unframes(requests)
	v.Askers, err2 = unframes(askers)
	v.ExpiresAt, v.ResultAt, v.Result = uint64(expires), uint64(resultAt), nilIfEmpty(v.Result)
	return v, errors.Join(err1, err2)
}

func (t *tx) PutInvite(v store.Invite) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO invites (`+inviteCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ID, v.Circle, v.Account, i64(v.ExpiresAt), frames(v.Requests), frames(v.Askers), v.Used, nilIfEmpty(v.Result),
		i64(v.ResultAt), v.Ended)
	return err
}

func (t *tx) Invite(id []byte) (store.Invite, error) {
	return scanInvite(t.q.QueryRow(`SELECT `+inviteCols+` FROM invites WHERE id = ?`, id))
}

func (t *tx) InvitesOf(circle []byte) ([]store.Invite, error) {
	rows, err := t.q.Query(`SELECT `+inviteCols+` FROM invites WHERE circle = ? ORDER BY id`, circle)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Invite
	for rows.Next() {
		v, err := scanInvite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---- watches ----

const watchCols = `circle, device, watcher, grant_raw, after_min, issued_at, not_after, since, woke_at, alerted, revoked, revoked_at, told`

func scanWatch(row interface{ Scan(...any) error }) (store.Watch, error) {
	var v store.Watch
	var issued, notAfter, since, woke, revokedAt int64
	var told []byte
	err := row.Scan(&v.Circle, &v.Device, &v.Watcher, &v.Grant, &v.AfterMin, &issued, &notAfter, &since, &woke, &v.Alerted,
		&v.Revoked, &revokedAt, &told)
	if err != nil {
		return v, notFound(err)
	}
	v.IssuedAt, v.NotAfter, v.Since, v.WokeAt, v.RevokedAt = uint64(issued), uint64(notAfter), uint64(since), uint64(woke), uint64(revokedAt)
	v.Told, err = unframes(told)
	return v, err
}

func (t *tx) PutWatch(v store.Watch) error {
	if v.Grant == nil {
		v.Grant = []byte{} // an ending kept without its grant, which may come back empty as nil
	}
	_, err := t.q.Exec(`INSERT OR REPLACE INTO watches (`+watchCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.Circle, v.Device, v.Watcher, v.Grant, v.AfterMin, i64(v.IssuedAt), i64(v.NotAfter), i64(v.Since), i64(v.WokeAt),
		v.Alerted, v.Revoked, i64(v.RevokedAt), frames(v.Told))
	return err
}

func (t *tx) Watch(circle, device, watcher []byte) (store.Watch, error) {
	return scanWatch(t.q.QueryRow(`SELECT `+watchCols+` FROM watches WHERE circle = ? AND device = ? AND watcher = ?`,
		circle, device, watcher))
}

func (t *tx) DeleteWatch(circle, device, watcher []byte) error {
	_, err := t.q.Exec(`DELETE FROM watches WHERE circle = ? AND device = ? AND watcher = ?`, circle, device, watcher)
	return err
}

func (t *tx) watches(where string, args ...any) ([]store.Watch, error) {
	rows, err := t.q.Query(`SELECT `+watchCols+` FROM watches `+where+` ORDER BY circle, device, watcher`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Watch
	for rows.Next() {
		v, err := scanWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (t *tx) WatchesIn(circle []byte) ([]store.Watch, error) {
	return t.watches(`WHERE circle = ?`, circle)
}
func (t *tx) Watches() ([]store.Watch, error) { return t.watches(``) }

func (t *tx) Heard(circle, device []byte, at uint64) error {
	if _, err := t.q.Exec(`INSERT OR REPLACE INTO heard (circle, device, at) VALUES (?, ?, ?)`, circle, device, i64(at)); err != nil {
		return err
	}
	_, err := t.q.Exec(`UPDATE watches SET since = ?, woke_at = 0, alerted = 0, told = x'' WHERE circle = ? AND device = ?`,
		i64(at), circle, device)
	return err
}

func (t *tx) LastHeard(circle, device []byte) (uint64, bool, error) {
	var at int64
	err := t.q.QueryRow(`SELECT at FROM heard WHERE circle = ? AND device = ?`, circle, device).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return uint64(at), err == nil, err
}

// ---- share links ----

const shareCols = `id, account, device, expires_at, update_raw, seq, views, last_view, ended`

func scanShare(row interface{ Scan(...any) error }) (store.Share, error) {
	var v store.Share
	var expires, seq, last int64
	err := row.Scan(&v.ID, &v.Account, &v.Device, &expires, &v.Update, &seq, &v.Views, &last, &v.Ended)
	v.ExpiresAt, v.Seq, v.LastView, v.Update = uint64(expires), uint64(seq), uint64(last), nilIfEmpty(v.Update)
	return v, notFound(err)
}

func (t *tx) PutShare(v store.Share) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO shares (`+shareCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ID, v.Account, v.Device, i64(v.ExpiresAt), nilIfEmpty(v.Update), i64(v.Seq), v.Views, i64(v.LastView), v.Ended)
	return err
}

func (t *tx) Share(id []byte) (store.Share, error) {
	return scanShare(t.q.QueryRow(`SELECT `+shareCols+` FROM shares WHERE id = ?`, id))
}

func (t *tx) SharesOf(device []byte) ([]store.Share, error) {
	rows, err := t.q.Query(`SELECT `+shareCols+` FROM shares WHERE device = ? ORDER BY id`, device)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Share
	for rows.Next() {
		v, err := scanShare(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---- push registrations ----

func (t *tx) PutPush(v store.PushReg) error {
	_, err := t.q.Exec(`INSERT OR REPLACE INTO pushes (device, kind, notify, locate, endpoint, p256dh, auth, environment)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		v.Device, v.Kind, nilIfEmpty(v.Notify), nilIfEmpty(v.Locate), v.Endpoint, nilIfEmpty(v.P256dh), nilIfEmpty(v.Auth), v.Environment)
	return err
}

func (t *tx) Push(device []byte) (store.PushReg, error) {
	var v store.PushReg
	err := t.q.QueryRow(`SELECT device, kind, notify, locate, endpoint, p256dh, auth, environment FROM pushes WHERE device = ?`, device).
		Scan(&v.Device, &v.Kind, &v.Notify, &v.Locate, &v.Endpoint, &v.P256dh, &v.Auth, &v.Environment)
	v.Notify, v.Locate, v.P256dh, v.Auth = nilIfEmpty(v.Notify), nilIfEmpty(v.Locate), nilIfEmpty(v.P256dh), nilIfEmpty(v.Auth)
	return v, notFound(err)
}

func (t *tx) DeletePush(device []byte) error {
	_, err := t.q.Exec(`DELETE FROM pushes WHERE device = ?`, device)
	return err
}

// ---- sweeping ----

func (t *tx) Sweep(now uint64, r store.Retention) (store.Swept, error) {
	var n store.Swept
	var err error
	count := func(c *int, query string, args ...any) {
		if err != nil {
			return
		}
		var res sql.Result
		if res, err = t.q.Exec(query, args...); err == nil {
			var k int64
			k, err = res.RowsAffected()
			*c += int(k)
		}
	}
	at := i64(now)
	count(&n.Challenges, `DELETE FROM challenges WHERE expires_at <= ?`, at)
	count(&n.Sessions, `DELETE FROM sessions WHERE expires_at <= ?`, at)
	count(&n.Tokens, `DELETE FROM tokens WHERE expires_at <= ?`, at)
	count(&n.Seen, `DELETE FROM seen WHERE keep_until <= ?`, at)
	count(&n.Removals, `DELETE FROM removals WHERE at <= ? - ?`, at, i64(r.Removals))
	count(&n.Invites, `DELETE FROM invites WHERE expires_at <= ? AND (result IS NULL OR result_at <= ? - ?)`, at, at, i64(r.Results))
	count(&n.Watches, `DELETE FROM watches WHERE revoked AND not_after <= ?`, at)
	count(&n.Shares, `DELETE FROM shares WHERE expires_at <= ?`, at)
	if err != nil {
		return n, err
	}
	// A closed circle goes with everything that names it: its log goes by cascade.
	rows, err := t.q.Query(`DELETE FROM circles WHERE closed_at <= ? - ? RETURNING id`, at, i64(r.ClosedCircles))
	if err != nil {
		return n, err
	}
	var gone [][]byte
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return n, err
		}
		gone = append(gone, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return n, err
	}
	n.Circles = len(gone)
	for _, id := range gone {
		count(&n.Seen, `DELETE FROM seen WHERE circle = ?`, id)
		count(&n.Removals, `DELETE FROM removals WHERE circle = ?`, id)
		count(&n.Invites, `DELETE FROM invites WHERE circle = ?`, id)
		count(&n.Envelopes, `DELETE FROM envelopes WHERE circle = ?`, id)
		count(&n.Watches, `DELETE FROM watches WHERE circle = ?`, id)
		count(&n.Objects, `DELETE FROM objects WHERE circle = ?`, id)
		var heard int
		count(&heard, `DELETE FROM heard WHERE circle = ?`, id)
		delete(t.pending, string(id))
	}
	count(&n.Envelopes, `DELETE FROM envelopes WHERE expires_at <= ?`, at)
	count(&n.Cleared, `UPDATE objects SET raw = NULL, orphaned = 0 WHERE orphaned > 0 AND orphaned <= ? - ?`, at, i64(r.Orphans))
	if err == nil {
		err = t.trim(r, &n.Dropped)
	}
	t.gone = append(t.gone, gone...)
	return n, err
}

// trim drops, in each circle, the oldest envelopes of every account whose envelopes there
// hold more than r.AccountShare bytes, until they hold no more; then the circle's oldest,
// while it holds more than r.CircleBytes. Only a circle holding more than the smaller of
// the two can need either, so the others are passed over.
func (t *tx) trim(r store.Retention, dropped *int) error {
	least := r.CircleBytes
	if r.AccountShare > 0 && (least == 0 || r.AccountShare < least) {
		least = r.AccountShare
	}
	if least == 0 {
		return nil
	}
	circles, err := t.over(`SELECT circle, SUM(size) FROM envelopes GROUP BY circle HAVING SUM(size) > ?`, i64(least))
	if err != nil {
		return err
	}
	for _, c := range circles {
		held := c.total
		if r.AccountShare > 0 && held > i64(r.AccountShare) {
			accounts, err := t.over(`SELECT account, SUM(size) FROM envelopes WHERE circle = ? GROUP BY account HAVING SUM(size) > ?`,
				c.key, i64(r.AccountShare))
			if err != nil {
				return err
			}
			for _, a := range accounts {
				freed, err := t.dropOldest(a.total-i64(r.AccountShare), dropped, `circle = ? AND account = ?`, c.key, a.key)
				if err != nil {
					return err
				}
				held -= freed
			}
		}
		if r.CircleBytes > 0 && held > i64(r.CircleBytes) {
			if _, err := t.dropOldest(held-i64(r.CircleBytes), dropped, `circle = ?`, c.key); err != nil {
				return err
			}
		}
	}
	return nil
}

// dropOldest drops the oldest envelopes that match where until at least excess bytes have
// gone, and says how many bytes did. It reads only as far as it drops.
func (t *tx) dropOldest(excess int64, dropped *int, where string, args ...any) (int64, error) {
	rows, err := t.q.Query(`SELECT seq, size FROM envelopes WHERE `+where+` ORDER BY seq`, args...)
	if err != nil {
		return 0, err
	}
	var freed, upto int64
	for freed < excess && rows.Next() {
		var size int64
		if err := rows.Scan(&upto, &size); err != nil {
			rows.Close()
			return 0, err
		}
		freed += size
	}
	rows.Close()
	if err := rows.Err(); err != nil || freed == 0 {
		return 0, err
	}
	res, err := t.q.Exec(`DELETE FROM envelopes WHERE `+where+` AND seq <= ?`, append(args, upto)...)
	if err != nil {
		return 0, err
	}
	k, err := res.RowsAffected()
	*dropped += int(k)
	return freed, err
}

// total is a key and the bytes it holds.
type total struct {
	key   []byte
	total int64
}

// over runs a query for keys and their totals.
func (t *tx) over(query string, args ...any) ([]total, error) {
	rows, err := t.q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []total
	for rows.Next() {
		var o total
		if err := rows.Scan(&o.key, &o.total); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
