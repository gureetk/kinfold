// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/gureetk/kinfold/server/internal/envelope"
	"github.com/gureetk/kinfold/server/internal/memberlog"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// Message types on the stream (API.md §7): one byte, then the body.
const (
	msgRecord = 0x01
	msgCursor = 0x02
	msgLog    = 0x03
	msgPush   = 0x04
	msgEvent  = 0x05
	msgTime   = 0x06
	msgPost   = 0x10 // device → server: u32 id ‖ u8 wake ‖ upload (stream_post)
	msgResult = 0x11 // server → device: u32 id ‖ u16 status ‖ JSON
)

// wakes are the post message's wake byte: none, notify, locate.
var wakes = []string{"", "notify", "locate"}

// Close codes of the stream (API.md §7).
const (
	CloseRestarting   websocket.StatusCode = 4000
	CloseSessionEnded websocket.StatusCode = 4401
	CloseIdle         websocket.StatusCode = 4408
	CloseReplaced     websocket.StatusCode = 4409
	CloseRateLimited  websocket.StatusCode = 4429
)

var closeReasons = map[websocket.StatusCode]string{
	CloseRestarting:   "the server is restarting",
	CloseSessionEnded: "the session ended",
	CloseIdle:         "idle too long",
	CloseReplaced:     "replaced by a newer connection",
	CloseRateLimited:  "too many connections",
}

// StreamTimes are the stream's intervals, in real time. Zero values take the defaults.
type StreamTimes struct {
	Time  time.Duration // a time message at least this often: 15 minutes
	Idle  time.Duration // closed after nothing has come from the device for this long: 35 minutes
	Check time.Duration // how often idleness and the session are checked: a minute
	Write time.Duration // the longest one message may take to write: 30 seconds
	// Answer is how long a device has to answer the ping that follows an alert: 10 seconds.
	Answer time.Duration
}

func (t StreamTimes) withDefaults() StreamTimes {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&t.Time, 15*time.Minute)
	def(&t.Idle, 35*time.Minute)
	def(&t.Check, time.Minute)
	def(&t.Write, 30*time.Second)
	def(&t.Answer, 10*time.Second)
	return t
}

// maxEvents is how many events and pushes may wait for a slow connection; later ones are
// dropped. Events are hints, each confirmed by a fetch.
const maxEvents = 64

// stream is a device's open WebSocket. Records aren't queued: a stream is woken and reads
// them from the store after its cursor, so it can't skip one, repeat one or fall behind
// in memory. Log frames keep only the latest per circle.
//
// An open stream doesn't mean that the device is still there: a phone that is suspended or has
// lost its signal leaves its connection standing for many minutes. So whoever puts something on
// the stream that has to arrive passes what to do about it: arrived is called once, with true
// when the device has answered a ping sent after it, or with false when it hasn't answered or
// the stream has ended (confirm).
type stream struct {
	dev     store.Device
	session []byte // the session's hash
	expires uint64 // when the session ends, on the server's clock
	conn    *websocket.Conn
	heard   atomic.Int64 // when something last came from the device (Unix ms, real time)

	ready chan struct{} // something is waiting to be sent

	mu      sync.Mutex
	records bool              // records may be waiting in the store
	logs    map[string][]byte // by circle: its latest log frame not yet sent
	events  [][]byte
	arrived []func(bool)         // for what is waiting to be sent
	sent    []func(bool)         // for what has been sent and not asked about yet
	asking  bool                 // a ping is out for something sent
	asks    sync.WaitGroup       // the goroutine that pings, while there is one
	over    bool                 // the stream has finished: nothing more is sent
	end     websocket.StatusCode // why the server ends the stream, once it does
	ended   chan struct{}
}

func newStream(dev store.Device, sess store.Session) *stream {
	st := &stream{dev: dev, session: sess.Hash, expires: sess.ExpiresAt, ready: make(chan struct{}, 1),
		logs: map[string][]byte{}, ended: make(chan struct{})}
	st.heard.Store(time.Now().UnixMilli())
	return st
}

func ring(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// close asks the stream to close with code. The first reason given wins.
func (st *stream) close(code websocket.StatusCode) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.end == 0 {
		st.end = code
		close(st.ended)
	}
}

func (st *stream) log(circle []byte, seq int64, head []byte) {
	st.mu.Lock()
	st.logs[string(circle)] = wire.Concat([]byte{msgLog}, circle, wire.U64(uint64(seq)), head)
	st.mu.Unlock()
	ring(st.ready)
}

// event queues an event. arrived is nil for one that may be missed, as most may.
func (st *stream) event(ev map[string]any, arrived func(bool)) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	st.queue(append([]byte{msgEvent}, b...), arrived)
}

// pushMessage is a Push (PROTOCOL.md §14.2), signed but not sealed, as the stream carries it: a
// silence alert.
func pushMessage(p []byte) []byte { return append([]byte{msgPush}, p...) }

func (st *stream) queue(msg []byte, arrived func(bool)) {
	st.mu.Lock()
	full := len(st.events) >= maxEvents
	if !full {
		st.events = append(st.events, msg)
	}
	st.mu.Unlock()
	if full {
		if arrived != nil {
			arrived(false)
		}
		return
	}
	st.look(false, arrived)
}

// look has the stream send what waits: the events queued, and the records in the store if there
// may be some. With nothing waiting, it only asks the device to answer.
func (st *stream) look(records bool, arrived func(bool)) {
	st.mu.Lock()
	over := st.over
	if !over {
		st.records = st.records || records
		if arrived != nil {
			st.arrived = append(st.arrived, arrived)
		}
	}
	st.mu.Unlock()
	if over && arrived != nil {
		arrived(false)
		return
	}
	ring(st.ready)
}

// take says whether records may be waiting, and takes what is to be called once everything that
// waits now has been sent and answered.
func (st *stream) take() (records bool, arrived []func(bool)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	records, arrived = st.records, st.arrived
	st.records, st.arrived = false, nil
	return records, arrived
}

// finish marks the stream finished, and calls what still waited for the device's answer.
func (st *stream) finish() {
	st.mu.Lock()
	st.over = true
	left := append(st.sent, st.arrived...)
	st.sent, st.arrived = nil, nil
	st.mu.Unlock()
	for _, arrived := range left {
		arrived(false)
	}
}

// notes takes the events, pushes and log frames waiting: events and pushes in order, then
// log frames by circle.
func (st *stream) notes() [][]byte {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := st.events
	st.events = nil
	logs := make([][]byte, 0, len(st.logs))
	for _, m := range st.logs {
		logs = append(logs, m)
	}
	clear(st.logs)
	slices.SortFunc(logs, bytes.Compare)
	return append(out, logs...)
}

// streams are the open streams, one per device.
type streams struct {
	mu      sync.Mutex
	open    map[string]*stream
	closing bool           // the server is shutting down: no new streams
	running sync.WaitGroup // streams that haven't finished
}

func newStreams() *streams { return &streams{open: map[string]*stream{}} }

// add registers st, and closes an older stream of the same device with 4409. It refuses
// while the server shuts down.
func (h *streams) add(st *stream) bool {
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		return false
	}
	old := h.open[string(st.dev.ID)]
	h.open[string(st.dev.ID)] = st
	h.running.Add(1)
	h.mu.Unlock()
	if old != nil {
		old.close(CloseReplaced)
	}
	return true
}

// forget takes st out of the open streams, unless a newer one of the device has its place.
func (h *streams) forget(st *stream) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open[string(st.dev.ID)] == st {
		delete(h.open, string(st.dev.ID))
	}
}

// remove forgets st, once it has finished.
func (h *streams) remove(st *stream) {
	h.forget(st)
	st.finish()
	h.running.Done()
}

func (h *streams) of(device []byte) *stream {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.open[string(device)]
}

func (h *streams) all() []*stream {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*stream, 0, len(h.open))
	for _, st := range h.open {
		out = append(out, st)
	}
	return out
}

// ---- what other calls tell the streams ----

// tellRecords has the streams of the devices an envelope was stored for send it. wakes are the
// wake-ups that were asked for with it, by device: a device that doesn't answer gets a push.
func (s *Server) tellRecords(devices [][]byte, wakes map[string]*wakeUp) {
	for _, d := range devices {
		if st := s.streams.of(d); st != nil {
			var arrived func(bool)
			if u := wakes[string(d)]; u != nil {
				arrived = s.unlessAnswered(u)
			}
			st.look(true, arrived)
		}
	}
}

// tellLog sends a log frame to every active device of the circle after an append, and a
// removed event to each device the entry removed (API.md §6). A stream counts as a device's
// only if it is registered under the account the log gives the device.
func (s *Server) tellLog(circle []byte, old, ns *memberlog.State) {
	streamOf := func(m *memberlog.Member, id string) *stream {
		if st := s.streams.of([]byte(id)); st != nil && bytes.Equal(st.dev.Account, m.Account) {
			return st
		}
		return nil
	}
	for _, m := range ns.Members {
		for id := range m.Devices {
			if st := streamOf(m, id); st != nil {
				st.log(circle, ns.Seq, ns.Head)
			}
		}
	}
	if old == nil {
		return
	}
	for _, m := range old.Members {
		for id := range m.Devices {
			if ns.Device([]byte(id)) != nil {
				continue
			}
			if st := streamOf(m, id); st != nil {
				st.event(map[string]any{"type": "removed", "circle_id": b64(circle), "seq": ns.Seq}, nil)
			}
		}
	}
}

// tellDevices sends an event to the streams of the given devices.
func (s *Server) tellDevices(devices []store.Device, ev map[string]any) {
	for _, d := range devices {
		if st := s.streams.of(d.ID); st != nil {
			st.event(ev, nil)
		}
	}
}

// endStream closes a device's stream because its session ended: all its sessions, or the
// one given.
func (s *Server) endStream(device, session []byte) {
	if st := s.streams.of(device); st != nil && (session == nil || bytes.Equal(st.session, session)) {
		st.close(CloseSessionEnded)
	}
}

// Notice sends every open stream a notice event: repair_mode, moving or restarting.
func (s *Server) Notice(code string) {
	for _, st := range s.streams.all() {
		st.event(map[string]any{"type": "notice", "code": code}, nil)
	}
}

// Stop ends what would keep the server from stopping: the calls that wait for something are
// answered as at the end of their time, and every stream is told that the server restarts and
// closed with 4000. It waits up to the timeout for the streams to finish. New ones are closed
// with 4000 from then on. http.Server.Shutdown waits for the calls, but leaves upgraded
// connections alone: run this beside it.
func (s *Server) Stop(timeout time.Duration) {
	s.stopOnce.Do(func() { close(s.stopping) })
	s.streams.mu.Lock()
	s.streams.closing = true
	s.streams.mu.Unlock()
	s.Notice("restarting")
	for _, st := range s.streams.all() {
		st.close(CloseRestarting)
	}
	done := make(chan struct{})
	go func() { s.streams.running.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// ---- the stream ----

// openStream is GET /v1/stream?since=: live delivery for a receiving device (API.md §7).
func (s *Server) openStream(q *request) error {
	since, err := cursorParam(q)
	if err != nil {
		return err
	}
	if !upgrading(q.r) {
		return badRequest("the stream is a WebSocket")
	}
	if err := s.cfg.Store.View(func(tx store.Tx) error { return s.session(q, tx, receivingOrHA) }); err != nil {
		return err
	}
	st := newStream(q.dev, q.sess)
	heard := func(context.Context, []byte) { st.heard.Store(time.Now().UnixMilli()) }
	conn, err := websocket.Accept(q.w, q.r, &websocket.AcceptOptions{
		OnPingReceived: func(ctx context.Context, p []byte) bool { heard(ctx, p); return true },
		OnPongReceived: heard,
	})
	if err != nil {
		return nil // Accept has answered
	}
	st.conn = conn
	conn.SetReadLimit(1 + 4 + 1 + envelope.MaxUpload) // a post message
	l := s.limits()
	if ok, _ := s.limiter.allow("stream/"+string(q.dev.ID), l.StreamsPerMinute, minute, q.now); !ok {
		conn.Close(CloseRateLimited, closeReasons[CloseRateLimited])
		return nil
	}
	if !s.streams.add(st) {
		conn.Close(CloseRestarting, closeReasons[CloseRestarting])
		return nil
	}
	defer s.streams.remove(st)
	s.wakes.came(st.dev.ID, forInbox, forJoin)
	s.tellDropped(st.dev.ID) // a push registration that died while the device was away
	s.runStream(st, since, q.r)
	return nil
}

// upgrading says whether a request asks for a WebSocket.
func upgrading(r *http.Request) bool {
	for _, v := range r.Header.Values("Upgrade") {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), "websocket") {
				return true
			}
		}
	}
	return false
}

// cursorParam reads since, the cursor of a previous inbox page or stream.
func cursorParam(q *request) (uint64, error) {
	v := q.r.URL.Query().Get("since")
	if v == "" {
		return 0, nil
	}
	c, err := wire.DecodeB64u(v)
	if err != nil || len(c) != 8 {
		return 0, badRequest("bad cursor")
	}
	return wire.NewReader(c).U64(), nil
}

func cursorText(seq uint64) string { return wire.EncodeB64u(wire.U64(seq)) }

// runStream sends the time, what waits after the cursor, the silence alerts the device hasn't
// had and a cursor, then whatever comes, until the stream ends. Meanwhile it reads the device's
// posts; upgrade is the request that opened the stream, whose session each post is checked
// against.
func (s *Server) runStream(st *stream, cursor uint64, upgrade *http.Request) {
	t := s.cfg.Stream
	defer st.asks.Wait()
	ctx, broken := context.WithCancel(context.Background())
	defer broken()
	write := func(msg []byte) error {
		wctx, cancel := context.WithTimeout(ctx, t.Write)
		defer cancel()
		return st.conn.Write(wctx, websocket.MessageBinary, msg)
	}
	reading := make(chan struct{})
	go func() {
		defer close(reading)
		defer broken() // the device closed the stream, or it broke
		s.readPosts(ctx, st, upgrade, write)
	}()
	defer func() { <-reading }() // a post under way finishes before the stream does
	// While the server's clock isn't synchronized the stream says no time, as responses don't
	// (stampTime): the first tick after it is synchronized again does.
	sendTime := func() error {
		if !s.cfg.Clock.Synced() {
			return nil
		}
		return write(wire.Concat([]byte{msgTime}, wire.U64(s.cfg.Clock.Now())))
	}
	// records sends every record after the cursor, and says whether there was any.
	records := func() (sent bool, err error) {
		for {
			envs, more, err := s.waitingRecords(st.dev, cursor)
			if err != nil {
				s.noteFailure("a stream's records", err)
				return sent, err
			}
			for _, e := range envs {
				if c := deliveryCopy(e, st.dev.ID); c != nil {
					if err := write(wire.Concat([]byte{msgRecord}, wire.U64(e.ReceivedAt), c)); err != nil {
						return sent, err
					}
				}
				cursor, sent = e.Seq, true
			}
			if !more {
				return sent, nil
			}
		}
	}
	sendCursor := func() error { return write(append([]byte{msgCursor}, cursorText(cursor)...)) }
	notes := func() error {
		for _, m := range st.notes() {
			if err := write(m); err != nil {
				return err
			}
		}
		return nil
	}
	// waiting sends everything that waits, and asks the device to answer after what has to
	// arrive.
	waiting := func() error {
		more, arrived := st.take()
		err := func() error {
			if more {
				if sent, err := records(); err != nil {
					return err
				} else if sent {
					if err := sendCursor(); err != nil {
						return err
					}
				}
			}
			return notes()
		}()
		s.confirm(ctx, st, arrived)
		return err
	}
	// A phone that opens the stream for a short visit has everything once the first cursor comes,
	// so the silence alerts go before it.
	opening := func() error {
		if err := sendTime(); err != nil {
			return err
		}
		if _, err := records(); err != nil {
			return err
		}
		if err := s.sendSilences(ctx, st, write); err != nil {
			return err
		}
		return sendCursor()
	}

	if err := opening(); err != nil {
		st.conn.CloseNow()
		return
	}
	clock := time.NewTicker(t.Time)
	defer clock.Stop()
	check := time.NewTicker(t.Check)
	defer check.Stop()
	for {
		var err error
		select {
		case <-ctx.Done(): // the device closed it, or it broke
			st.conn.CloseNow()
			return
		case <-st.ended:
			notes() // a notice before a restart, if it can still go
			st.conn.Close(st.end, closeReasons[st.end])
			return
		case <-st.ready:
			err = waiting()
		case <-clock.C:
			err = sendTime()
		case <-check.C:
			if time.Since(time.UnixMilli(st.heard.Load())) >= t.Idle {
				st.close(CloseIdle)
			} else if !s.sessionLive(st) {
				st.close(CloseSessionEnded)
			}
		}
		if err != nil {
			st.conn.CloseNow()
			return
		}
	}
}

// confirm asks the device to answer after something was written that has to arrive, and calls
// arrived with whether it did. One ping is out at a time: what is written meanwhile waits for the
// next.
func (s *Server) confirm(ctx context.Context, st *stream, arrived []func(bool)) {
	if len(arrived) == 0 {
		return
	}
	st.mu.Lock()
	st.sent = append(st.sent, arrived...)
	ask := !st.asking
	st.asking = true
	st.mu.Unlock()
	if ask {
		st.asks.Add(1)
		go func() {
			defer st.asks.Done()
			s.ask(ctx, st)
		}()
	}
}

// ask pings the device for what was sent, until nothing sent waits for an answer. A device that
// can be reached by push and doesn't answer in time has its stream closed: it isn't there, and
// while the stream counts as open it gets no push. A device without a push address keeps it, since
// closing it would gain nothing, and its answer may come once it wakes.
func (s *Server) ask(ctx context.Context, st *stream) {
	for {
		st.mu.Lock()
		sent := st.sent
		st.sent = nil
		st.asking = len(sent) > 0
		st.mu.Unlock()
		if len(sent) == 0 {
			return
		}
		pctx, cancel := context.WithTimeout(ctx, s.cfg.Stream.Answer)
		err := st.conn.Ping(pctx)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			if s.takesPushes(st.dev.ID) {
				st.conn.CloseNow()
			} else {
				err = st.conn.Ping(ctx)
			}
		}
		if err != nil {
			s.streams.forget(st) // before what follows, which asks whether there is a stream
		}
		for _, arrived := range sent {
			arrived(err == nil)
		}
	}
}

// readPosts reads what the device sends until the stream ends: post messages, each stored
// as the upload call would store it and answered with a result carrying the status and the
// JSON that call would have answered (API.md §7). Pings are answered as they come. Anything
// else closes the stream with 1008.
func (s *Server) readPosts(ctx context.Context, st *stream, upgrade *http.Request, write func([]byte) error) {
	for {
		typ, msg, err := st.conn.Read(ctx)
		if err != nil {
			return
		}
		st.heard.Store(time.Now().UnixMilli())
		if typ != websocket.MessageBinary || len(msg) < 6 || msg[0] != msgPost {
			st.conn.Close(websocket.StatusPolicyViolation, "a device sends post messages only")
			return
		}
		status, body := s.streamPost(upgrade, msg[5], msg[6:])
		if write(wire.Concat([]byte{msgResult}, msg[1:5], wire.U16(uint16(status)), body)) != nil {
			return
		}
	}
}

// streamPost stores an envelope posted on the stream, for the circle the envelope names, and
// answers as POST /v1/circles/{id}/envelopes would. A 429 carries retry_after in seconds,
// since a result has no headers.
func (s *Server) streamPost(upgrade *http.Request, wake byte, raw []byte) (int, []byte) {
	q := &request{r: upgrade, now: s.cfg.Clock.Now()}
	var receivedAt uint64
	var err error
	switch {
	case !s.cfg.Clock.Synced():
		err = &apiError{status: http.StatusServiceUnavailable, code: "unavailable", msg: "the server's clock isn't synchronized"}
	case int(wake) >= len(wakes):
		err = badRequest("wake is 0, 1 or 2")
	case len(raw) < 36:
		err = refused("malformed", nil)
	default:
		// The session in a read first, as for the upload call: a stream outlives its
		// session by up to a minute.
		if err = s.signedIn(q, receiving); err == nil {
			receivedAt, err = s.storeEnvelope(q, raw[4:20], wakes[wake], raw) // the circle ID follows version, suite and kind
		}
	}
	if err != nil {
		s.noteFailure("a stream's upload", err)
		e, body := errorBody(err)
		if e.retryAfter > 0 {
			body["retry_after"] = e.retryAfter
		}
		b, _ := json.Marshal(body)
		return e.status, b
	}
	b, _ := json.Marshal(map[string]any{"received_at": receivedAt})
	return http.StatusCreated, b
}

// waitingRecords reads a page of the device's records after the cursor.
func (s *Server) waitingRecords(dev store.Device, after uint64) (envs []store.Envelope, more bool, err error) {
	err = s.cfg.Store.View(func(tx store.Tx) error {
		circles, err := activeCircles(tx, dev)
		if err != nil {
			return err
		}
		envs, more, err = tx.Inbox(dev.ID, circles, after, maxInboxPage, maxPageBytes, s.cfg.Clock.Now())
		return err
	})
	return envs, more, err
}

// sessionLive says whether the stream's session still stands, for a device that may still
// hold a stream: one that its account has removed since may not (session). The removal
// closes the stream itself; this catches one that was being opened at that moment. A store
// that can't answer leaves it open.
func (s *Server) sessionLive(st *stream) bool {
	now := s.cfg.Clock.Now()
	if now >= st.expires {
		return false
	}
	live := true
	s.cfg.Store.View(func(tx store.Tx) error {
		if _, err := tx.Session(st.session); errors.Is(err, store.ErrNotFound) {
			live = false
		}
		if dev, err := tx.Device(st.dev.ID); err == nil && dev.Removed {
			live = false
		}
		return nil
	})
	return live
}
