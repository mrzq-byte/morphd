package mux

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrzq-byte/morphd/pkg/framing"
	"github.com/mrzq-byte/morphd/pkg/profiler"
	"github.com/mrzq-byte/morphd/pkg/shaper"
)

func TestMuxPoolConcurrentStreamsAndRotation(t *testing.T) {
	prof := profiler.DefaultAppleProfile()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// Echo server accepting multiplexed sessions
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(raw net.Conn) {
				defer srvWG.Done()
				sc := shaper.NewShapedConn(raw, shaper.Config{
					Mode:            shaper.ModeSNIAdaptive,
					Profile:         prof,
					IsServer:        true,
					DisableIdlePing: true,
				})
				sess := NewSession(sc, true)
				defer sess.Close()

				for {
					st, target, err := sess.AcceptStream()
					if err != nil {
						return
					}
					_ = target
					srvWG.Add(1)
					go func(s *Stream) {
						defer srvWG.Done()
						defer s.Close()
						_, _ = io.Copy(s, s)
					}(st)
				}
			}(c)
		}
	}()

	pool, err := NewPool(PoolConfig{
		MaxConns:        2,
		MaxConnBytesMin: 64 * 1024, // force aggressive rotation mid-test
		MaxConnBytesMax: 96 * 1024,
		MaxConnAgeMin:   30 * time.Second,
		MaxConnAgeMax:   60 * time.Second,
		DialSession: func(ctx context.Context) (*Session, error) {
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				return nil, err
			}
			sc := shaper.NewShapedConn(raw, shaper.Config{
				Mode:            shaper.ModeSNIAdaptive,
				Profile:         prof,
				IsServer:        false,
				DisableIdlePing: true,
			})
			return NewSession(sc, false), nil
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Launch 16 concurrent streams across 2 batches (64 KiB each = 1 MiB total) to trigger session rotation.
	const numStreams = 16
	const chunkSize = 64 * 1024
	for batch := 0; batch < 2; batch++ {
		var wg sync.WaitGroup
		errCh := make(chan error, numStreams/2)
		for i := 0; i < numStreams/2; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				st, err := pool.OpenStream(ctx, fmt.Sprintf("echo-%d.local:443", idx))
				if err != nil {
					errCh <- err
					return
				}
				defer st.Close()

				data := make([]byte, chunkSize)
				for k := range data {
					data[k] = byte((k + idx*19 + batch*7) & 0xFF)
				}
				if _, err := st.Write(data); err != nil {
					errCh <- err
					return
				}
				if err := st.CloseWrite(); err != nil {
					errCh <- err
					return
				}
				got, err := io.ReadAll(st)
				if err != nil {
					errCh <- err
					return
				}
				if sha256.Sum256(got) != sha256.Sum256(data) {
					errCh <- fmt.Errorf("stream %d sha256 mismatch (got %d want %d)", idx, len(got), len(data))
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("batch %d stream failed: %v", batch, err)
		}
	}

	if pool.RotateCount() == 0 {
		t.Fatalf("expected at least 1 session rotation after 1 MiB transfer with 64-96 KiB limit")
	}
	t.Logf("16 streams (1 MiB) passed with %d session rotations", pool.RotateCount())
}

func TestStreamFlowControlBackpressure(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	const totalBytes = 128 * 1024
	const initWin = 32 * 1024

	readDone := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			readErr <- err
			return
		}
		sc := shaper.NewShapedConn(raw, shaper.Config{
			Mode:            shaper.ModePassthru,
			Profile:         prof,
			IsServer:        true,
			DisableIdlePing: true,
		})
		sess := NewSessionWithConfig(sc, SessionConfig{
			IsServer:      true,
			InitialWindow: initWin,
		})
		defer sess.Close()

		st, _, err := sess.AcceptStream()
		if err != nil {
			readErr <- err
			return
		}
		defer st.Close()

		// Hold off reading briefly so sender exhausts initial 32KiB window and blocks on backpressure.
		time.Sleep(80 * time.Millisecond)
		got, err := io.ReadAll(st)
		if err != nil {
			readErr <- err
			return
		}
		readDone <- got
	}()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	sc := shaper.NewShapedConn(raw, shaper.Config{
		Mode:            shaper.ModePassthru,
		Profile:         prof,
		IsServer:        false,
		DisableIdlePing: true,
	})
	sess := NewSessionWithConfig(sc, SessionConfig{
		IsServer:      false,
		InitialWindow: initWin,
	})
	defer sess.Close()

	st, err := sess.OpenStream("flow.test:443")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	payload := bytes.Repeat([]byte{0x5A}, totalBytes)
	writeDone := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		if _, err := st.Write(payload); err != nil {
			t.Errorf("Write: %v", err)
		}
		_ = st.CloseWrite()
		writeDone <- time.Since(start)
	}()

	select {
	case d := <-writeDone:
		if d < 50*time.Millisecond {
			t.Fatalf("expected Write to block on 32KiB window until reader drained, finished in %v", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("Write timed out under flow control")
	}

	select {
	case err := <-readErr:
		t.Fatalf("server read error: %v", err)
	case got := <-readDone:
		if len(got) != totalBytes || sha256.Sum256(got) != sha256.Sum256(payload) {
			t.Fatalf("payload mismatch: got %d want %d", len(got), totalBytes)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("server read timed out")
	}
}

func TestSessionAuthAndReplayRejection(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	rf := NewReplayFilter()
	now := time.Now()

	authBody, err := BuildAuthBody(secret, now)
	if err != nil {
		t.Fatalf("BuildAuthBody: %v", err)
	}
	if !VerifyAuthBody(secret, authBody, now, rf) {
		t.Fatalf("expected first VerifyAuthBody to succeed")
	}
	if VerifyAuthBody(secret, authBody, now, rf) {
		t.Fatalf("expected replayed FrameAUTH to be rejected")
	}
	if VerifyAuthBody([]byte("wrong-secret"), authBody, now, nil) {
		t.Fatalf("expected wrong secret to be rejected")
	}
	if _, err := framing.DecodeACKBody(framing.EncodeACKBody(1024)); err != nil {
		t.Fatalf("Encode/DecodeACKBody failed: %v", err)
	}

	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	srvAccepted := make(chan bool, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				sc := shaper.NewShapedConn(raw, shaper.Config{
					Mode:            shaper.ModePassthru,
					Profile:         prof,
					IsServer:        true,
					DisableIdlePing: true,
				})
				sess := NewSessionWithConfig(sc, SessionConfig{
					IsServer:     true,
					AuthSecret:   secret,
					RequireAuth:  true,
					ReplayFilter: rf,
				})
				defer sess.Close()
				_, _, err := sess.AcceptStream()
				srvAccepted <- (err == nil)
			}(c)
		}
	}()

	// 1. Valid AuthSecret should succeed
	c1, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial1: %v", err)
	}
	sc1 := shaper.NewShapedConn(c1, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, DisableIdlePing: true})
	s1 := NewSessionWithConfig(sc1, SessionConfig{AuthSecret: secret})
	st1, err := s1.OpenStream("ok.example:443")
	if err != nil {
		t.Fatalf("OpenStream1: %v", err)
	}
	if ok := <-srvAccepted; !ok {
		t.Fatalf("expected valid authenticated stream to be accepted")
	}
	_ = st1.Close()
	_ = s1.Close()

	// 2. Wrong AuthSecret should be closed cleanly by server without accepting stream
	c2, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial2: %v", err)
	}
	sc2 := shaper.NewShapedConn(c2, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, DisableIdlePing: true})
	s2 := NewSessionWithConfig(sc2, SessionConfig{AuthSecret: []byte("wrong-key")})
	_, _ = s2.OpenStream("bad.example:443")
	if ok := <-srvAccepted; ok {
		t.Fatalf("expected unauthenticated stream with wrong secret to be rejected")
	}
	_ = s2.Close()
}

func TestPoolConcurrentBurstNoStampede(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, IsServer: true, DisableIdlePing: true})
				sess := NewSession(sc, true)
				defer sess.Close()
				for {
					st, _, err := sess.AcceptStream()
					if err != nil {
						return
					}
					go func(s *Stream) {
						defer s.Close()
						_, _ = io.Copy(s, s)
					}(st)
				}
			}(c)
		}
	}()

	var dials atomic.Int32
	pool, err := NewPool(PoolConfig{
		MaxConns: 2,
		DialSession: func(ctx context.Context) (*Session, error) {
			dials.Add(1)
			time.Sleep(30 * time.Millisecond)
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				return nil, err
			}
			sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, DisableIdlePing: true})
			return NewSession(sc, false), nil
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	const burst = 64
	var wg sync.WaitGroup
	errCh := make(chan error, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := pool.OpenStream(context.Background(), fmt.Sprintf("burst-%d.test:443", idx))
			if err != nil {
				errCh <- err
				return
			}
			_ = st.Close()
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("burst OpenStream error: %v", err)
	}
	if got := dials.Load(); got > 2 {
		t.Fatalf("stampede detected: %d concurrent dials for MaxConns=2", got)
	}
	t.Logf("64 concurrent cold-start OpenStream calls resulted in %d underlying DialSession call(s)", dials.Load())
}

func TestPoolExtraDialFailureFallsBackToExistingSession(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, IsServer: true, DisableIdlePing: true})
				sess := NewSession(sc, true)
				defer sess.Close()
				for {
					st, _, err := sess.AcceptStream()
					if err != nil {
						return
					}
					go func(s *Stream) {
						defer s.Close()
						_, _ = io.Copy(s, s)
					}(st)
				}
			}(c)
		}
	}()

	var dials atomic.Int32
	pool, err := NewPool(PoolConfig{
		MaxConns: 2,
		DialSession: func(ctx context.Context) (*Session, error) {
			n := dials.Add(1)
			if n > 1 {
				time.Sleep(300 * time.Millisecond)
				return nil, errors.New("dial fail")
			}
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				return nil, err
			}
			sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, DisableIdlePing: true})
			return NewSession(sc, false), nil
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	var streams []*Stream
	defer func() {
		for _, st := range streams {
			_ = st.Close()
		}
	}()

	for i := 0; i < 2; i++ {
		st, err := pool.OpenStream(context.Background(), fmt.Sprintf("stream-%d.test:443", i))
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		streams = append(streams, st)
	}

	start := time.Now()
	st3, err := pool.OpenStream(context.Background(), "stream-2.test:443")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("OpenStream 3 failed despite active session: %v", err)
	}
	streams = append(streams, st3)
	if elapsed >= 150*time.Millisecond {
		t.Fatalf("OpenStream 3 blocked on extra dial: took %v", elapsed)
	}

	deadline := time.Now().Add(2 * time.Second)
	for dials.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if dials.Load() < 2 {
		t.Fatalf("expected background extra dial to run, dials=%d", dials.Load())
	}
}

func TestPoolReapsExpiredIdleSessions(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, IsServer: true, DisableIdlePing: true})
				sess := NewSession(sc, true)
				defer sess.Close()
				for {
					st, _, err := sess.AcceptStream()
					if err != nil {
						return
					}
					go func(s *Stream) {
						defer s.Close()
						_, _ = io.Copy(s, s)
					}(st)
				}
			}(c)
		}
	}()

	pool, err := NewPool(PoolConfig{
		MaxConns:      1,
		MaxConnAgeMin: 60 * time.Millisecond,
		MaxConnAgeMax: 60 * time.Millisecond,
		ReapInterval:  20 * time.Millisecond,
		DialSession: func(ctx context.Context) (*Session, error) {
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				return nil, err
			}
			sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, DisableIdlePing: true})
			return NewSession(sc, false), nil
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(context.Background(), "reap.test:443")
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()

	if pool.ActiveSessionCount() != 1 {
		t.Fatalf("expected 1 active session right after OpenStream, got %d", pool.ActiveSessionCount())
	}

	// Wait with ZERO OpenStream calls; background reaper must prune and rotate the aged session.
	time.Sleep(200 * time.Millisecond)

	if got := pool.ActiveSessionCount(); got != 0 {
		t.Fatalf("expected reaper to prune idle aged session to 0, got %d", got)
	}
	if got := pool.RotateCount(); got < 1 {
		t.Fatalf("expected RotateCount >= 1 after reaping idle aged session, got %d", got)
	}
}

func TestSessionEnforcesMaxStreamsCap(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, IsServer: true, DisableIdlePing: true})
		sess := NewSessionWithConfig(sc, SessionConfig{
			IsServer:   true,
			MaxStreams: 2,
		})
		defer sess.Close()
		for {
			st, _, err := sess.AcceptStream()
			if err != nil {
				return
			}
			go func(s *Stream) {
				defer s.Close()
				_, _ = io.Copy(s, s)
			}(st)
		}
	}()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	sc := shaper.NewShapedConn(raw, shaper.Config{Mode: shaper.ModePassthru, Profile: prof, DisableIdlePing: true})
	sess := NewSession(sc, false)
	defer sess.Close()

	st1, err := sess.OpenStream("s1.test:443")
	if err != nil {
		t.Fatalf("OpenStream 1: %v", err)
	}
	defer st1.Close()
	st2, err := sess.OpenStream("s2.test:443")
	if err != nil {
		t.Fatalf("OpenStream 2: %v", err)
	}
	defer st2.Close()

	// Ensure streams 1 & 2 are established on the server before opening stream 3.
	for idx, st := range []*Stream{st1, st2} {
		msg := []byte(fmt.Sprintf("ok-%d", idx))
		if _, err := st.Write(msg); err != nil {
			t.Fatalf("Write stream %d: %v", idx+1, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(st, got); err != nil {
			t.Fatalf("ReadFull stream %d: %v", idx+1, err)
		}
	}

	st3, err := sess.OpenStream("s3.test:443")
	if err != nil {
		t.Fatalf("OpenStream 3: %v", err)
	}
	defer st3.Close()

	_ = st3.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := st3.Read(buf); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("expected 3rd stream over cap=2 to receive ErrStreamReset, got %v", err)
	}

	// Verify session remains healthy for existing streams 1 and 2.
	if _, err := st1.Write([]byte("still-alive")); err != nil {
		t.Fatalf("Write stream 1 after cap reject: %v", err)
	}
	alive := make([]byte, len("still-alive"))
	if _, err := io.ReadFull(st1, alive); err != nil || string(alive) != "still-alive" {
		t.Fatalf("expected stream 1 to keep echoing, got (%q, %v)", alive, err)
	}
}
