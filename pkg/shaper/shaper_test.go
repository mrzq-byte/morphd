package shaper

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/mrzq-byte/morphd/pkg/framing"
	"github.com/mrzq-byte/morphd/pkg/profiler"
)

// recordObservingConn wraps a net.Conn (e.g. net.Pipe) and records each Write's
// implied TLS 1.3 wire record length (len(b) + 22) and timestamp.
type obsWrite struct {
	at      time.Time
	wireLen int
}

type observingConn struct {
	net.Conn
	mu     sync.Mutex
	writes []obsWrite
}

func (o *observingConn) Write(b []byte) (int, error) {
	n, err := o.Conn.Write(b)
	if n > 0 {
		o.mu.Lock()
		o.writes = append(o.writes, obsWrite{
			at:      time.Now(),
			wireLen: n + framing.TLSRecordOverhead,
		})
		o.mu.Unlock()
	}
	return n, err
}

func (o *observingConn) snapshot() []obsWrite {
	o.mu.Lock()
	defer o.mu.Unlock()
	cp := make([]obsWrite, len(o.writes))
	copy(cp, o.writes)
	return cp
}

func TestShaperIntegrityAllModes(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	for _, mode := range []Mode{ModePassthru, ModeSNIAdaptive, ModeSNIStrict} {
		t.Run(string(mode), func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			scClient := NewShapedConn(c1, Config{
				Mode:            mode,
				Profile:         prof,
				IsServer:        false,
				Seed:            []byte("test-seed-" + string(mode)),
				DisableIdlePing: true,
			})
			scServer := NewShapedConn(c2, Config{
				Mode:            mode,
				Profile:         prof,
				IsServer:        true,
				Seed:            []byte("test-seed-" + string(mode)),
				DisableIdlePing: true,
			})
			defer scClient.Close()
			defer scServer.Close()

			payload := make([]byte, 128*1024)
			for i := range payload {
				payload[i] = byte(i*37 + 9)
			}

			srvDone := make(chan error, 1)
			go func() {
				buf := make([]byte, len(payload))
				_, err := io.ReadFull(scServer, buf)
				if err != nil {
					srvDone <- err
					return
				}
				if _, err := scServer.Write(buf); err != nil {
					srvDone <- err
					return
				}
				_ = scServer.CloseWrite()
				srvDone <- nil
			}()

			if _, err := scClient.Write(payload); err != nil {
				t.Fatalf("client write: %v", err)
			}
			got, err := io.ReadAll(scClient)
			if err != nil {
				t.Fatalf("client readAll: %v", err)
			}
			if err := <-srvDone; err != nil {
				t.Fatalf("server err: %v", err)
			}
			if sha256.Sum256(got) != sha256.Sum256(payload) {
				t.Fatalf("sha256 mismatch: got %d bytes want %d", len(got), len(payload))
			}
		})
	}
}

func TestShaperErasesSSHSmallPacketLengths(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	obsClient := &observingConn{Conn: c1}
	prof := profiler.DefaultAppleProfile()

	scClient := NewShapedConn(obsClient, Config{
		Mode:            ModeSNIAdaptive,
		Profile:         prof,
		IsServer:        false,
		Seed:            []byte("ssh-mask-seed"),
		DisableIdlePing: true,
		CoalesceMin:     2 * time.Millisecond,
		CoalesceMax:     3 * time.Millisecond,
	})
	scServer := NewShapedConn(c2, Config{
		Mode:            ModeSNIAdaptive,
		Profile:         prof,
		IsServer:        true,
		Seed:            []byte("ssh-mask-seed"),
		DisableIdlePing: true,
	})
	defer scClient.Close()
	defer scServer.Close()

	// Drain server reads
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := scServer.Read(buf); err != nil {
				return
			}
		}
	}()

	// Send 20 SSH-like 36B and 52B keystroke writes spaced 12ms apart
	ssh36 := bytes.Repeat([]byte("k"), 36)
	ssh52 := bytes.Repeat([]byte("m"), 52)
	for i := 0; i < 20; i++ {
		pkt := ssh36
		if i%2 == 1 {
			pkt = ssh52
		}
		if _, err := scClient.Write(pkt); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		time.Sleep(12 * time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)

	writes := obsClient.snapshot()
	if len(writes) == 0 {
		t.Fatalf("expected outbound writes")
	}
	for i, w := range writes {
		// Unframed raw SSH lengths: 36+22=58, 52+22=74; framed passthru: 36+27=63, 52+27=79
		if w.wireLen == 58 || w.wireLen == 74 || w.wireLen == 63 || w.wireLen == 79 {
			t.Fatalf("write %d leaked raw SSH packet length %d", i, w.wireLen)
		}
	}
	t.Logf("SSH 20 writes shaped into %d TLS records; sample wire lengths: %v",
		len(writes), func() []int {
			out := make([]int, 0, minInt(8, len(writes)))
			for i := 0; i < len(writes) && i < 8; i++ {
				out = append(out, writes[i].wireLen)
			}
			return out
		}())
}

func TestShaperMasks2RTTUpstreamTTFB(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	obsServer := &observingConn{Conn: c2}
	prof := profiler.DefaultAppleProfile()
	prof.TTFBMs = profiler.QuantilesMS{Min: 15, P50: 25, P90: 35}

	scClient := NewShapedConn(c1, Config{
		Mode:            ModeSNIAdaptive,
		Profile:         prof,
		IsServer:        false,
		Seed:            []byte("ttfb-test"),
		DisableIdlePing: true,
	})
	scServer := NewShapedConn(obsServer, Config{
		Mode:            ModeSNIAdaptive,
		Profile:         prof,
		IsServer:        true,
		Seed:            []byte("ttfb-test"),
		DisableIdlePing: true,
	})
	defer scClient.Close()
	defer scServer.Close()

	// Server simulates a 180ms slow upstream connect/handshake before writing response
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 1024)
		_, _ = scServer.Read(buf)
		time.Sleep(180 * time.Millisecond)
		_, _ = scServer.Write([]byte("slow-upstream-response-payload"))
		_ = scServer.CloseWrite()
	}()

	reqStart := time.Now()
	if _, err := scClient.Write(bytes.Repeat([]byte("R"), 200)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	resp, err := io.ReadAll(scClient)
	if err != nil {
		t.Fatalf("client readAll: %v", err)
	}
	<-srvDone
	if string(resp) != "slow-upstream-response-payload" {
		t.Fatalf("unexpected response: %q", resp)
	}

	writes := obsServer.snapshot()
	var firstHeaderLatency time.Duration
	var firstHeaderAt time.Time
	var maxPostTTFBGap time.Duration
	var prevAt time.Time
	for _, w := range writes {
		if firstHeaderLatency == 0 && w.wireLen >= 120 {
			firstHeaderLatency = w.at.Sub(reqStart)
			firstHeaderAt = w.at
			prevAt = w.at
			continue
		}
		if !firstHeaderAt.IsZero() {
			gap := w.at.Sub(prevAt)
			if gap > maxPostTTFBGap {
				maxPostTTFBGap = gap
			}
			prevAt = w.at
		}
	}
	if firstHeaderLatency == 0 || firstHeaderLatency >= 100*time.Millisecond {
		t.Fatalf("expected server >=120B cover record within <100ms (SNI TTFB window), got %v (writes=%+v)", firstHeaderLatency, writes)
	}
	if maxPostTTFBGap >= 60*time.Millisecond {
		t.Fatalf("expected profile-driven bridge pacing to keep post-TTFB gap <60ms, got %v (writes=%+v)", maxPostTTFBGap, writes)
	}
	t.Logf("180ms upstream delay masked: first >=120B S2C at %v, max post-TTFB gap %v (%d S2C records)",
		firstHeaderLatency, maxPostTTFBGap, len(writes))
}

func TestKeepaliveKeepsIdleConnAlive(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	srvRawCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvRawCh <- c
		}
	}()

	cliRaw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	srvRaw := <-srvRawCh

	scServer := NewShapedConn(srvRaw, Config{
		Mode:            ModeSNIAdaptive,
		Profile:         prof,
		IsServer:        true,
		DisableIdlePing: true,
	})
	defer scServer.Close()
	go func() {
		for {
			if _, err := scServer.ReadFrame(); err != nil {
				return
			}
		}
	}()

	scClient := NewShapedConn(cliRaw, Config{
		Mode:            ModeSNIAdaptive,
		Profile:         prof,
		IsServer:        false,
		DisableIdlePing: true,
		KeepaliveProbe:  100 * time.Millisecond,
		ReadIdleTimeout: 400 * time.Millisecond,
	})
	defer scClient.Close()

	errCh := make(chan error, 1)
	go func() {
		for {
			if _, err := scClient.ReadFrame(); err != nil {
				errCh <- err
				return
			}
		}
	}()

	select {
	case err := <-errCh:
		t.Fatalf("idle connection died despite keepalive: %v", err)
	case <-time.After(1500 * time.Millisecond):
	}
}

func TestReadIdleTimeoutDetectsDeadPeer(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	srvRawCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvRawCh <- c
		}
	}()

	cliRaw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	srvRaw := <-srvRawCh
	defer srvRaw.Close()
	go func() {
		_, _ = io.Copy(io.Discard, srvRaw)
	}()

	scClient := NewShapedConn(cliRaw, Config{
		Mode:            ModePassthru,
		Profile:         prof,
		IsServer:        false,
		DisableIdlePing: true,
		KeepaliveProbe:  100 * time.Millisecond,
		ReadIdleTimeout: 400 * time.Millisecond,
	})

	errCh := make(chan error, 1)
	go func() {
		_, err := scClient.ReadFrame()
		errCh <- err
	}()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatalf("expected non-nil error from ReadFrame on dead peer")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ReadFrame did not time out within 2s on dead peer")
	}

	closedCh := make(chan struct{})
	go func() {
		_ = scClient.Close()
		close(closedCh)
	}()
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("Close hung after ReadIdleTimeout")
	}
}

func TestServerDoesNotSendUnsolicitedIdlePingAndRepliesExactPong(t *testing.T) {
	prof := profiler.DefaultAppleProfile()
	prof.IdlePingMinMs = 50
	prof.IdlePingMaxMs = 80
	prof.ControlFrames.PingWire = 39

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	obsSrv := &observingConn{Conn: c2}
	scSrv := NewShapedConn(obsSrv, Config{
		Mode:            ModeSNIAdaptive,
		Profile:         prof,
		IsServer:        true,
		DisableIdlePing: false,
	})
	defer scSrv.Close()

	// Stay completely idle for 250ms (> 3x IdlePingMaxMs): server must emit 0 records.
	time.Sleep(250 * time.Millisecond)
	if w := obsSrv.snapshot(); len(w) != 0 {
		t.Fatalf("expected server to emit 0 unsolicited idle pings, got %+v", w)
	}

	// Now send a client FramePING(flag=1) -> server must emit exactly one 39B PONG record.
	scCli := NewShapedConn(c1, Config{
		Mode:            ModePassthru,
		Profile:         prof,
		IsServer:        false,
		DisableIdlePing: true,
	})
	defer scCli.Close()

	var body [9]byte
	body[0] = 1
	binary.BigEndian.PutUint64(body[1:], uint64(time.Now().UnixNano()))
	if err := scCli.EnqueueControl(framing.Frame{Type: framing.FramePING, StreamID: 0, Body: body[:]}); err != nil {
		t.Fatalf("EnqueueControl PING: %v", err)
	}
	time.Sleep(80 * time.Millisecond)

	w := obsSrv.snapshot()
	if len(w) != 1 || w[0].wireLen != 39 {
		t.Fatalf("expected server to reply with single exact 39B PONG, got %+v", w)
	}
}
