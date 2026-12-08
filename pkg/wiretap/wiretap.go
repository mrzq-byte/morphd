package wiretap

import (
	"encoding/binary"
	"net"
	"sync"
	"time"
)

// Direction identifies the wire flow direction relative to the client-server link.
type Direction uint8

const (
	DirC2S Direction = 0
	DirS2C Direction = 1
)

func (d Direction) String() string {
	if d == DirC2S {
		return "C2S"
	}
	return "S2C"
}

// RecordEvent captures metadata of a single TLS record observed on the TCP wire.
type RecordEvent struct {
	Seq         int
	Dir         Direction
	At          time.Time
	RelNs       int64
	ContentType uint8
	WireLen     int
}

// Recorder collects RecordEvents in a thread-safe manner across a connection's lifetime.
type Recorder struct {
	mu              sync.Mutex
	start           time.Time
	events          []RecordEvent
	appStartSeq     int
	hasAppStart     bool
	tcpWrites       int
	tcpWriteRecords int
}

// NewRecorder creates a new Recorder initialized to time.Now().
func NewRecorder() *Recorder {
	return &Recorder{
		start: time.Now(),
	}
}

func (r *Recorder) record(dir Direction, contentType uint8, wireLen int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if r.start.IsZero() {
		r.start = now
	}
	ev := RecordEvent{
		Seq:         len(r.events),
		Dir:         dir,
		At:          now,
		RelNs:       now.Sub(r.start).Nanoseconds(),
		ContentType: contentType,
		WireLen:     wireLen,
	}
	r.events = append(r.events, ev)
}

// MarkAppStart marks the current event index as the beginning of post-handshake
// application traffic (e.g., right after TLS handshake and session ticket flight).
func (r *Recorder) MarkAppStart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appStartSeq = len(r.events)
	r.hasAppStart = true
}

// Events returns a copy of all recorded TLS record events.
func (r *Recorder) Events() []RecordEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RecordEvent, len(r.events))
	copy(out, r.events)
	return out
}

// AppDataEvents returns all TLS ApplicationData (0x17) events recorded after
// MarkAppStart (or all 0x17 events if MarkAppStart was not called).
func (r *Recorder) AppDataEvents() []RecordEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	startIdx := 0
	if r.hasAppStart {
		startIdx = r.appStartSeq
	}
	var out []RecordEvent
	for i := startIdx; i < len(r.events); i++ {
		if r.events[i].ContentType == 0x17 {
			out = append(out, r.events[i])
		}
	}
	return out
}

// AppDataEventsSkipTickets returns TLS ApplicationData (0x17) events after
// MarkAppStart, additionally skipping up to skipS2CTickets initial S2C 0x17 records
// (useful when TLS 1.3 NewSessionTicket records arrive immediately post-handshake).
func (r *Recorder) AppDataEventsSkipTickets(skipS2CTickets int) []RecordEvent {
	events := r.AppDataEvents()
	if skipS2CTickets <= 0 {
		return events
	}
	skipped := 0
	var out []RecordEvent
	for _, ev := range events {
		if ev.Dir == DirS2C && skipped < skipS2CTickets {
			skipped++
			continue
		}
		out = append(out, ev)
	}
	return out
}

// WireLengths returns the WireLen sequence for all records in the given direction.
func (r *Recorder) WireLengths(dir Direction) []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []int
	for _, ev := range r.events {
		if ev.Dir == dir {
			out = append(out, ev.WireLen)
		}
	}
	return out
}

// AppDataWireLengths returns the WireLen sequence for post-handshake ApplicationData
// records in the given direction.
func (r *Recorder) AppDataWireLengths(dir Direction) []int {
	events := r.AppDataEvents()
	var out []int
	for _, ev := range events {
		if ev.Dir == dir {
			out = append(out, ev.WireLen)
		}
	}
	return out
}

// FirstFlight returns the first n post-handshake ApplicationData events.
func (r *Recorder) FirstFlight(n int) []RecordEvent {
	events := r.AppDataEvents()
	if n <= 0 || len(events) == 0 {
		return nil
	}
	if len(events) > n {
		events = events[:n]
	}
	return events
}

type tlsStreamParser struct {
	mu        sync.Mutex
	hdr       [5]byte
	hdrLen    int
	remaining int
	dir       Direction
	rec       *Recorder
}

// AvgRecordsPerWrite returns the average number of TLS records emitted per TCP Write() call.
func (r *Recorder) AvgRecordsPerWrite() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tcpWrites == 0 {
		return 0
	}
	return float64(r.tcpWriteRecords) / float64(r.tcpWrites)
}

func (p *tlsStreamParser) feed(b []byte) int {
	p.mu.Lock()
	defer p.mu.Unlock()

	records := 0
	for len(b) > 0 {
		if p.remaining > 0 {
			consume := len(b)
			if consume > p.remaining {
				consume = p.remaining
			}
			p.remaining -= consume
			b = b[consume:]
			continue
		}

		need := 5 - p.hdrLen
		take := len(b)
		if take > need {
			take = need
		}
		copy(p.hdr[p.hdrLen:], b[:take])
		p.hdrLen += take
		b = b[take:]

		if p.hdrLen == 5 {
			contentType := p.hdr[0]
			payloadLen := int(binary.BigEndian.Uint16(p.hdr[3:5]))
			p.rec.record(p.dir, contentType, 5+payloadLen)
			p.hdrLen = 0
			p.remaining = payloadLen
			records++
		}
	}
	return records
}

// TapConn wraps a net.Conn to passively observe TLS records on the wire without
// modifying or delaying any bytes.
type TapConn struct {
	net.Conn
	recorder *Recorder
	writeP   tlsStreamParser
	readP    tlsStreamParser
}

// NewClientTapConn wraps a client-side TCP conn where Writes are DirC2S and Reads are DirS2C.
func NewClientTapConn(conn net.Conn, rec *Recorder) *TapConn {
	return NewTapConn(conn, rec, DirC2S, DirS2C)
}

// NewServerTapConn wraps a server-side TCP conn where Writes are DirS2C and Reads are DirC2S.
func NewServerTapConn(conn net.Conn, rec *Recorder) *TapConn {
	return NewTapConn(conn, rec, DirS2C, DirC2S)
}

// NewTapConn wraps conn with explicit directional labels for Write and Read.
func NewTapConn(conn net.Conn, rec *Recorder, writeDir, readDir Direction) *TapConn {
	if rec == nil {
		rec = NewRecorder()
	}
	return &TapConn{
		Conn:     conn,
		recorder: rec,
		writeP:   tlsStreamParser{dir: writeDir, rec: rec},
		readP:    tlsStreamParser{dir: readDir, rec: rec},
	}
}

func (t *TapConn) Recorder() *Recorder {
	return t.recorder
}

func (t *TapConn) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 {
		t.readP.feed(b[:n])
	}
	return n, err
}

func (t *TapConn) Write(b []byte) (int, error) {
	n, err := t.Conn.Write(b)
	if n > 0 {
		recs := t.writeP.feed(b[:n])
		if recs > 0 {
			t.recorder.mu.Lock()
			t.recorder.tcpWrites++
			t.recorder.tcpWriteRecords += recs
			t.recorder.mu.Unlock()
		}
	}
	return n, err
}

// CloseWrite delegates to the underlying CloseWrite if supported (required by REALITY).
func (t *TapConn) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
