package mux

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrzq-byte/morphd/pkg/framing"
	"github.com/mrzq-byte/morphd/pkg/shaper"
)

const (
	DefaultStreamWindow         = 512 * 1024
	StreamAckThreshold          = 128 * 1024
	MaxStreamRecvBuffer         = 2 * 1024 * 1024
	DefaultMaxConcurrentStreams = 256
	maxWriteChunkSize           = 32 * 1024
)

var (
	ErrSessionClosed = errors.New("mux: session closed")
	ErrStreamReset   = errors.New("mux: stream reset by peer")
)

// AcceptResult holds a server-accepted stream and its requested target host:port.
type AcceptResult struct {
	Stream     *Stream
	TargetAddr string
	IsUDP      bool
}

// SessionConfig configures multiplexing, flow control, and inner session authentication.
type SessionConfig struct {
	IsServer         bool
	AuthSecret       []byte
	RequireAuth      bool
	ReplayFilter     *ReplayFilter
	DisableFlowCtrl  bool
	InitialWindow    int64
	MaxStreamRecvBuf int
	MaxStreams       int // >0 caps concurrent inbound streams; 0 uses DefaultMaxConcurrentStreams on server; <0 unlimited
}

// Session multiplexes many logical Streams over a single ShapedConn.
type Session struct {
	sc         *shaper.ShapedConn
	isServer   bool
	cfg        SessionConfig
	flowCtrl   bool
	initWindow int64
	maxRecvBuf int
	maxStreams int

	mu         sync.Mutex
	streams    map[uint16]*Stream
	nextID     uint32
	closed     bool
	draining   bool
	authed     bool
	closeOnce  sync.Once
	acceptCh   chan AcceptResult
	acceptDone chan struct{}

	createdAt        time.Time
	bytesTransferred atomic.Int64
	activeCount      atomic.Int32
}

// NewSession starts a multiplexer session over sc and launches the inbound frame dispatcher.
func NewSession(sc *shaper.ShapedConn, isServer bool) *Session {
	return NewSessionWithConfig(sc, SessionConfig{IsServer: isServer})
}

// NewSessionWithConfig starts a multiplexer session with custom flow-control and auth settings.
func NewSessionWithConfig(sc *shaper.ShapedConn, cfg SessionConfig) *Session {
	initWin := cfg.InitialWindow
	if initWin <= 0 {
		initWin = DefaultStreamWindow
	}
	maxBuf := cfg.MaxStreamRecvBuf
	if maxBuf <= 0 {
		maxBuf = MaxStreamRecvBuffer
	}
	maxStreams := cfg.MaxStreams
	if cfg.IsServer && maxStreams == 0 {
		maxStreams = DefaultMaxConcurrentStreams
	}
	authed := !cfg.IsServer || !cfg.RequireAuth || len(cfg.AuthSecret) == 0

	s := &Session{
		sc:         sc,
		isServer:   cfg.IsServer,
		cfg:        cfg,
		flowCtrl:   !cfg.DisableFlowCtrl,
		initWindow: initWin,
		maxRecvBuf: maxBuf,
		maxStreams: maxStreams,
		streams:    make(map[uint16]*Stream),
		authed:     authed,
		acceptCh:   make(chan AcceptResult, 64),
		acceptDone: make(chan struct{}),
		createdAt:  time.Now(),
	}

	if !cfg.IsServer && len(cfg.AuthSecret) > 0 {
		if body, err := BuildAuthBody(cfg.AuthSecret, time.Now()); err == nil {
			_ = sc.EnqueueControlLazy(framing.Frame{
				Type:     framing.FrameAUTH,
				StreamID: 0,
				Body:     body,
			})
		}
	}

	go s.dispatchLoop()
	return s
}

func (s *Session) CreatedAt() time.Time {
	return s.createdAt
}

func (s *Session) BytesTransferred() int64 {
	return s.bytesTransferred.Load()
}

func (s *Session) ActiveStreams() int {
	return int(s.activeCount.Load())
}

func (s *Session) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// OpenStream creates a new outbound multiplexed TCP stream to targetAddr ("host:port" or "").
func (s *Session) OpenStream(targetAddr string) (*Stream, error) {
	var host string
	var port uint16
	if targetAddr != "" {
		h, pStr, err := net.SplitHostPort(targetAddr)
		if err != nil {
			return nil, fmt.Errorf("mux: invalid target address %q: %w", targetAddr, err)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 0 || p > 65535 {
			return nil, fmt.Errorf("mux: invalid port in %q", targetAddr)
		}
		host = h
		port = uint16(p)
	}

	synBody, err := framing.EncodeSYNBody(host, port)
	if err != nil {
		return nil, err
	}
	return s.openStreamFrame(framing.FrameSYN, synBody)
}

// OpenUDPStream creates a new outbound multiplexed UDP relay stream.
func (s *Session) OpenUDPStream() (*Stream, error) {
	return s.openStreamFrame(framing.FrameSYNUDP, []byte{0})
}

func (s *Session) openStreamFrame(ft framing.FrameType, body []byte) (*Stream, error) {
	s.mu.Lock()
	if s.closed || s.draining {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	var id uint16
	for {
		s.nextID++
		cand := uint16(s.nextID & 0xFFFF)
		if cand == 0 {
			continue
		}
		if _, exists := s.streams[cand]; !exists {
			id = cand
			break
		}
	}
	st := newStream(s, id, s.initWindow)
	s.streams[id] = st
	s.activeCount.Add(1)
	s.mu.Unlock()

	if err := s.sc.EnqueueControl(framing.Frame{
		Type:     ft,
		StreamID: id,
		Body:     body,
	}); err != nil {
		s.removeStream(id)
		return nil, err
	}
	return st, nil
}

// AcceptStreamResult waits for the next inbound TCP or UDP stream opened by the peer.
func (s *Session) AcceptStreamResult() (AcceptResult, error) {
	select {
	case res, ok := <-s.acceptCh:
		if !ok {
			return AcceptResult{}, ErrSessionClosed
		}
		return res, nil
	case <-s.acceptDone:
		select {
		case res, ok := <-s.acceptCh:
			if ok {
				return res, nil
			}
		default:
		}
		return AcceptResult{}, ErrSessionClosed
	}
}

// AcceptStream waits for the next inbound stream opened by the peer.
func (s *Session) AcceptStream() (*Stream, string, error) {
	res, err := s.AcceptStreamResult()
	if err != nil {
		return nil, "", err
	}
	return res.Stream, res.TargetAddr, nil
}

// DrainAndCloseWhenIdle prevents new outbound streams and closes the session once
// all currently active streams finish.
func (s *Session) DrainAndCloseWhenIdle() {
	s.mu.Lock()
	s.draining = true
	empty := len(s.streams) == 0
	s.mu.Unlock()
	if empty {
		_ = s.Close()
	}
}

// Close tears down the session and all active streams immediately.
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint16]*Stream)
		s.mu.Unlock()

		for _, st := range streams {
			st.abort(ErrSessionClosed)
		}
		err = s.sc.Close()
	})
	return err
}

func (s *Session) removeStream(id uint16) {
	s.mu.Lock()
	_, existed := s.streams[id]
	if existed {
		delete(s.streams, id)
	}
	drainDone := s.draining && len(s.streams) == 0 && !s.closed
	s.mu.Unlock()
	if existed {
		s.activeCount.Add(-1)
	}
	if drainDone {
		_ = s.Close()
	}
}

func (s *Session) dispatchLoop() {
	defer close(s.acceptDone)
	defer close(s.acceptCh)

	for {
		f, err := s.sc.ReadFrame()
		if err != nil {
			_ = s.Close()
			return
		}

		switch f.Type {
		case framing.FrameAUTH:
			if s.isServer && len(s.cfg.AuthSecret) > 0 {
				if !VerifyAuthBody(s.cfg.AuthSecret, f.Body, time.Now(), s.cfg.ReplayFilter) {
					_ = s.Close()
					return
				}
				s.mu.Lock()
				s.authed = true
				s.mu.Unlock()
			}

		case framing.FrameSYN, framing.FrameSYNUDP:
			isUDP := f.Type == framing.FrameSYNUDP
			var target string
			if !isUDP {
				host, port, decErr := framing.DecodeSYNBody(f.Body)
				if decErr != nil {
					_ = s.sc.EnqueueControl(framing.Frame{Type: framing.FrameRST, StreamID: f.StreamID})
					continue
				}
				if host != "" {
					target = net.JoinHostPort(host, strconv.Itoa(int(port)))
				}
			}

			s.mu.Lock()
			if !s.authed {
				s.mu.Unlock()
				_ = s.Close()
				return
			}
			if s.closed {
				s.mu.Unlock()
				continue
			}
			if _, exists := s.streams[f.StreamID]; exists {
				s.mu.Unlock()
				continue
			}
			if s.maxStreams > 0 && len(s.streams) >= s.maxStreams {
				s.mu.Unlock()
				_ = s.sc.EnqueueControl(framing.Frame{Type: framing.FrameRST, StreamID: f.StreamID})
				continue
			}
			st := newStream(s, f.StreamID, s.initWindow)
			s.streams[f.StreamID] = st
			s.activeCount.Add(1)
			s.mu.Unlock()

			s.sc.NotifyUpstreamRequest()

			select {
			case s.acceptCh <- AcceptResult{Stream: st, TargetAddr: target, IsUDP: isUDP}:
			default:
				s.removeStream(f.StreamID)
				st.abort(ErrSessionClosed)
				_ = s.sc.EnqueueControl(framing.Frame{Type: framing.FrameRST, StreamID: f.StreamID})
			}

		case framing.FrameDATA:
			s.mu.Lock()
			st := s.streams[f.StreamID]
			s.mu.Unlock()
			if st != nil {
				s.bytesTransferred.Add(int64(len(f.Body)))
				st.pushData(f.Body)
			}

		case framing.FrameFIN:
			s.mu.Lock()
			st := s.streams[f.StreamID]
			s.mu.Unlock()
			if st != nil {
				st.pushEOF()
			}

		case framing.FrameRST:
			s.mu.Lock()
			st := s.streams[f.StreamID]
			s.mu.Unlock()
			if st != nil {
				st.abort(ErrStreamReset)
				s.removeStream(f.StreamID)
			}

		case framing.FrameACK:
			if f.StreamID == 0 {
				continue
			}
			delta, decErr := framing.DecodeACKBody(f.Body)
			if decErr != nil || delta == 0 {
				continue
			}
			s.mu.Lock()
			st := s.streams[f.StreamID]
			s.mu.Unlock()
			if st != nil {
				st.addSendWindow(int64(delta))
			}
		}
	}
}

// Stream represents a multiplexed logical connection implementing net.Conn.
type Stream struct {
	sess *Session
	id   uint16

	mu              sync.Mutex
	cond            *sync.Cond
	recvBuf         bytes.Buffer
	sendWindow      int64
	consumedUnacked uint32
	remoteEOF       bool
	remoteErr       error
	localClosed     bool
	writeClosed     bool
	readDead        time.Time
	writeDead       time.Time
	finOnce         sync.Once
	closeOnce       sync.Once
}

func newStream(sess *Session, id uint16, initWindow int64) *Stream {
	st := &Stream{
		sess:       sess,
		id:         id,
		sendWindow: initWindow,
	}
	st.cond = sync.NewCond(&st.mu)
	return st
}

func (st *Stream) addSendWindow(delta int64) {
	st.mu.Lock()
	st.sendWindow += delta
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) pushData(b []byte) {
	if len(b) == 0 {
		return
	}
	st.mu.Lock()
	if st.localClosed {
		st.mu.Unlock()
		return
	}
	if st.sess.maxRecvBuf > 0 && st.recvBuf.Len()+len(b) > st.sess.maxRecvBuf {
		st.mu.Unlock()
		_ = st.sess.sc.EnqueueControl(framing.Frame{Type: framing.FrameRST, StreamID: st.id})
		st.abort(errors.New("mux: stream receive window exceeded"))
		st.sess.removeStream(st.id)
		return
	}
	st.recvBuf.Write(b)
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) pushEOF() {
	st.mu.Lock()
	st.remoteEOF = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) abort(err error) {
	st.mu.Lock()
	if st.remoteErr == nil {
		st.remoteErr = err
	}
	st.remoteEOF = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	st.mu.Lock()
	for st.recvBuf.Len() == 0 {
		if st.localClosed {
			st.mu.Unlock()
			return 0, net.ErrClosed
		}
		if st.remoteErr != nil {
			err := st.remoteErr
			st.mu.Unlock()
			return 0, err
		}
		if st.remoteEOF {
			st.mu.Unlock()
			return 0, io.EOF
		}
		if !st.readDead.IsZero() {
			rem := time.Until(st.readDead)
			if rem <= 0 {
				st.mu.Unlock()
				return 0, osTimeoutErr{}
			}
			timer := time.AfterFunc(rem, func() {
				st.mu.Lock()
				st.cond.Broadcast()
				st.mu.Unlock()
			})
			st.cond.Wait()
			timer.Stop()
		} else {
			st.cond.Wait()
		}
	}

	n, err := st.recvBuf.Read(b)
	var ackDelta uint32
	if n > 0 && st.sess.flowCtrl && !st.remoteEOF && !st.localClosed {
		st.consumedUnacked += uint32(n)
		thresh := uint32(StreamAckThreshold)
		if quarter := uint32(st.sess.initWindow / 4); quarter > 0 && quarter < thresh {
			thresh = quarter
		}
		if thresh == 0 {
			thresh = 1
		}
		if st.consumedUnacked >= thresh {
			ackDelta = st.consumedUnacked
			st.consumedUnacked = 0
		}
	}
	st.mu.Unlock()

	if ackDelta > 0 {
		_ = st.sess.sc.EnqueueControl(framing.Frame{
			Type:     framing.FrameACK,
			StreamID: st.id,
			Body:     framing.EncodeACKBody(ackDelta),
		})
	}
	return n, err
}

func (st *Stream) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if !st.sess.flowCtrl {
		st.mu.Lock()
		if st.localClosed || st.writeClosed {
			st.mu.Unlock()
			return 0, net.ErrClosed
		}
		st.mu.Unlock()
		if err := st.sess.sc.EnqueueData(st.id, b); err != nil {
			return 0, err
		}
		st.sess.bytesTransferred.Add(int64(len(b)))
		return len(b), nil
	}

	written := 0
	for len(b) > 0 {
		st.mu.Lock()
		for st.sendWindow <= 0 {
			if st.localClosed || st.writeClosed {
				st.mu.Unlock()
				return written, net.ErrClosed
			}
			if st.remoteErr != nil {
				err := st.remoteErr
				st.mu.Unlock()
				return written, err
			}
			if !st.writeDead.IsZero() {
				rem := time.Until(st.writeDead)
				if rem <= 0 {
					st.mu.Unlock()
					return written, osTimeoutErr{}
				}
				timer := time.AfterFunc(rem, func() {
					st.mu.Lock()
					st.cond.Broadcast()
					st.mu.Unlock()
				})
				st.cond.Wait()
				timer.Stop()
			} else {
				st.cond.Wait()
			}
		}
		if st.localClosed || st.writeClosed {
			st.mu.Unlock()
			return written, net.ErrClosed
		}
		if st.remoteErr != nil {
			err := st.remoteErr
			st.mu.Unlock()
			return written, err
		}

		chunk := len(b)
		if int64(chunk) > st.sendWindow {
			chunk = int(st.sendWindow)
		}
		if chunk > maxWriteChunkSize {
			chunk = maxWriteChunkSize
		}
		st.sendWindow -= int64(chunk)
		st.mu.Unlock()

		if err := st.sess.sc.EnqueueData(st.id, b[:chunk]); err != nil {
			return written, err
		}
		st.sess.bytesTransferred.Add(int64(chunk))
		written += chunk
		b = b[chunk:]
	}
	return written, nil
}

func (st *Stream) CloseWrite() error {
	var err error
	st.finOnce.Do(func() {
		st.mu.Lock()
		st.writeClosed = true
		st.cond.Broadcast()
		st.mu.Unlock()
		err = st.sess.sc.EnqueueControl(framing.Frame{
			Type:     framing.FrameFIN,
			StreamID: st.id,
		})
	})
	return err
}

func (st *Stream) Close() error {
	st.closeOnce.Do(func() {
		_ = st.CloseWrite()
		st.mu.Lock()
		st.localClosed = true
		st.cond.Broadcast()
		st.mu.Unlock()
		st.sess.removeStream(st.id)
	})
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return st.sess.sc.LocalAddr() }
func (st *Stream) RemoteAddr() net.Addr { return st.sess.sc.RemoteAddr() }

func (st *Stream) SetDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDead = t
	st.writeDead = t
	st.cond.Broadcast()
	st.mu.Unlock()
	return nil
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDead = t
	st.cond.Broadcast()
	st.mu.Unlock()
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.mu.Lock()
	st.writeDead = t
	st.cond.Broadcast()
	st.mu.Unlock()
	return nil
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }
