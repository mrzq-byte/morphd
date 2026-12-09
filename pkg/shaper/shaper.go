package shaper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrzq-byte/morphd/pkg/framing"
)

// ShapedConn wraps an established TLS/REALITY net.Conn and enforces SNI-Morph
// framing, micro-batch coalescing, first-flight alignment, 2-RTT upstream TTFB
// masking, and seeded alias-sampled record lengths.
//
// It can be used either as a frame-level transport (EnqueueControl/EnqueueData/ReadFrame)
// by pkg/mux, or directly as a standard net.Conn (Read/Write on StreamID 0).
type ShapedConn struct {
	conn net.Conn
	cfg  Config

	mu      sync.Mutex
	sm      *stateMachine
	queue   framing.OutboundQueue
	dec     framing.StreamDecoder
	writeMu sync.Mutex // serializes conn.Write

	kickCh      chan struct{}
	ttfbArmCh   chan struct{}
	ctrlCoverCh chan int
	pongCh      chan [8]byte
	stopCh      chan struct{}
	doneCh      chan struct{}
	readDoneCh  chan struct{}
	closeOnce   sync.Once
	closed      atomic.Bool

	writeErr atomic.Value // stores error
	readErr  atomic.Value // stores error

	frameCh chan framing.Frame

	// Single-stream net.Conn Read() buffer (StreamID 0)
	stream0Mu  sync.Mutex
	stream0Buf bytes.Buffer
	stream0EOF bool

	// Stats
	recordsOut atomic.Int64
	bytesReal  atomic.Int64
	bytesPad   atomic.Int64
	lastRecv   atomic.Int64
	lastSend   atomic.Int64
}

// NewShapedConn wraps conn (typically *reality.Conn or *utls.UConn with DynamicRecordSizingDisabled=true)
// and starts the shaper's outbound scheduler and inbound frame decoder.
func NewShapedConn(conn net.Conn, cfg Config) *ShapedConn {
	cfg.normalize()
	sc := &ShapedConn{
		conn:        conn,
		cfg:         cfg,
		sm:          newStateMachine(cfg),
		kickCh:      make(chan struct{}, 1),
		ttfbArmCh:   make(chan struct{}, 1),
		ctrlCoverCh: make(chan int, 8),
		pongCh:      make(chan [8]byte, 4),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
		readDoneCh:  make(chan struct{}),
		frameCh:     make(chan framing.Frame, 256),
	}
	now := time.Now().UnixNano()
	sc.lastRecv.Store(now)
	sc.lastSend.Store(now)
	go sc.writeLoop()
	go sc.readLoop()
	return sc
}

// NotifyUpstreamRequest signals that the client just sent a request and the server
// may experience a 2-RTT delay dialing or waiting on the upstream target.
// If no real data is queued within the SNI's TTFB window, a Bootstrap cover record is sent.
func (sc *ShapedConn) NotifyUpstreamRequest() {
	if !sc.cfg.IsServer || sc.cfg.Mode == ModePassthru {
		return
	}
	select {
	case sc.ttfbArmCh <- struct{}{}:
	default:
	}
}

// EnqueueControl queues a control frame (SYN, SYNUDP, AUTH, FIN, RST, ACK, PING) for shaped transmission.
func (sc *ShapedConn) EnqueueControl(f framing.Frame) error {
	if sc.closed.Load() {
		return net.ErrClosed
	}
	if err := sc.lastWriteErr(); err != nil {
		return err
	}
	sc.queue.EnqueueControl(f)
	sc.kick()
	return nil
}

// EnqueueControlLazy queues a control frame without triggering an immediate flush kick,
// allowing session setup frames (e.g., FrameAUTH) to piggyback inside the first outbound record.
func (sc *ShapedConn) EnqueueControlLazy(f framing.Frame) error {
	if sc.closed.Load() {
		return net.ErrClosed
	}
	if err := sc.lastWriteErr(); err != nil {
		return err
	}
	sc.queue.EnqueueControl(f)
	return nil
}

// EnqueueData queues application data for streamID for shaped transmission.
func (sc *ShapedConn) EnqueueData(streamID uint16, payload []byte) error {
	if sc.closed.Load() {
		return net.ErrClosed
	}
	if err := sc.lastWriteErr(); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	sc.queue.EnqueueData(streamID, payload)
	sc.kick()
	return nil
}

// ReadFrame returns the next decoded non-padding frame from the peer.
func (sc *ShapedConn) ReadFrame() (framing.Frame, error) {
	select {
	case f, ok := <-sc.frameCh:
		if !ok {
			if err := sc.lastReadErr(); err != nil {
				return framing.Frame{}, err
			}
			return framing.Frame{}, io.EOF
		}
		return f, nil
	case <-sc.stopCh:
		select {
		case f, ok := <-sc.frameCh:
			if ok {
				return f, nil
			}
		default:
		}
		if err := sc.lastReadErr(); err != nil {
			return framing.Frame{}, err
		}
		return framing.Frame{}, io.EOF
	}
}

// Read implements net.Conn on StreamID 0. Do not mix with ReadFrame() on the same ShapedConn.
func (sc *ShapedConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		sc.stream0Mu.Lock()
		if sc.stream0Buf.Len() > 0 {
			n, _ := sc.stream0Buf.Read(b)
			sc.stream0Mu.Unlock()
			return n, nil
		}
		if sc.stream0EOF {
			sc.stream0Mu.Unlock()
			return 0, io.EOF
		}
		sc.stream0Mu.Unlock()

		f, err := sc.ReadFrame()
		if err != nil {
			return 0, err
		}
		switch f.Type {
		case framing.FrameDATA:
			if f.StreamID == 0 && len(f.Body) > 0 {
				sc.stream0Mu.Lock()
				sc.stream0Buf.Write(f.Body)
				sc.stream0Mu.Unlock()
			}
		case framing.FrameFIN, framing.FrameRST:
			if f.StreamID == 0 {
				sc.stream0Mu.Lock()
				sc.stream0EOF = true
				sc.stream0Mu.Unlock()
				if f.Type == framing.FrameRST {
					return 0, io.ErrUnexpectedEOF
				}
				return 0, io.EOF
			}
		default:
			// Ignore ACK/PING/SYN in raw single-stream mode
		}
	}
}

// Write implements net.Conn on StreamID 0.
func (sc *ShapedConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if err := sc.EnqueueData(0, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// CloseWrite sends a FrameFIN on StreamID 0 without tearing down the underlying connection immediately.
func (sc *ShapedConn) CloseWrite() error {
	return sc.EnqueueControl(framing.Frame{Type: framing.FrameFIN, StreamID: 0})
}

// Close flushes pending outbound data briefly, stops the shaper loops, and closes the underlying net.Conn.
func (sc *ShapedConn) Close() error {
	var err error
	sc.closeOnce.Do(func() {
		// Briefly allow queued final frames (e.g., FIN / trailing data) to flush before closing.
		deadline := time.Now().Add(80 * time.Millisecond)
		for sc.queue.PendingBytes() > 0 && sc.lastWriteErr() == nil && time.Now().Before(deadline) {
			sc.kick()
			time.Sleep(2 * time.Millisecond)
		}
		sc.closed.Store(true)
		close(sc.stopCh)
		err = sc.conn.Close()
		<-sc.doneCh
		<-sc.readDoneCh
	})
	return err
}

func (sc *ShapedConn) LocalAddr() net.Addr                { return sc.conn.LocalAddr() }
func (sc *ShapedConn) RemoteAddr() net.Addr               { return sc.conn.RemoteAddr() }
func (sc *ShapedConn) SetDeadline(t time.Time) error      { return sc.conn.SetDeadline(t) }
func (sc *ShapedConn) SetReadDeadline(t time.Time) error  { return sc.conn.SetReadDeadline(t) }
func (sc *ShapedConn) SetWriteDeadline(t time.Time) error { return sc.conn.SetWriteDeadline(t) }

// Stats returns (recordsOut, realPlainBytes, padPlainBytes).
func (sc *ShapedConn) Stats() (recordsOut, realBytes, padBytes int64) {
	return sc.recordsOut.Load(), sc.bytesReal.Load(), sc.bytesPad.Load()
}

func (sc *ShapedConn) kick() {
	select {
	case sc.kickCh <- struct{}{}:
	default:
	}
}

func (sc *ShapedConn) lastWriteErr() error {
	if v := sc.writeErr.Load(); v != nil {
		return v.(error)
	}
	return nil
}

func (sc *ShapedConn) lastReadErr() error {
	if v := sc.readErr.Load(); v != nil {
		return v.(error)
	}
	return nil
}

func (sc *ShapedConn) readLoop() {
	defer close(sc.readDoneCh)
	defer close(sc.frameCh)

	buf := make([]byte, 32*1024)
	for {
		if sc.cfg.ReadIdleTimeout > 0 {
			_ = sc.conn.SetReadDeadline(time.Now().Add(sc.cfg.ReadIdleTimeout))
		}
		n, err := sc.conn.Read(buf)
		if n > 0 {
			sc.lastRecv.Store(time.Now().UnixNano())
			frames, decErr := sc.dec.Feed(buf[:n])
			if decErr != nil {
				sc.readErr.Store(decErr)
				return
			}

			var sawData bool
			var sawServerReq bool
			for _, f := range frames {
				switch f.Type {
				case framing.FramePING:
					// Reply to ping request (flag == 1) with an exact pingWireLen pong record (flag == 2).
					if len(f.Body) == 9 && f.Body[0] == 1 {
						var ts [8]byte
						copy(ts[:], f.Body[1:9])
						select {
						case sc.pongCh <- ts:
						default:
						}
					}
					continue
				case framing.FrameACK:
					if f.StreamID == 0 {
						continue
					}
				case framing.FrameSYN, framing.FrameSYNUDP, framing.FrameDATA:
					sawData = true
					if sc.cfg.IsServer {
						sawServerReq = true
					}
				}
				select {
				case sc.frameCh <- f:
				case <-sc.stopCh:
					return
				}
			}

			if sawServerReq {
				sc.NotifyUpstreamRequest()
			}
			if sawData {
				sc.mu.Lock()
				sc.sm.onRealRecv()
				sendWU := sc.sm.onRecvDataRecord()
				wuWire := 0
				if sendWU {
					wuWire = sc.sm.sampleC2SControlWireLen()
				}
				sc.mu.Unlock()
				if sendWU && sc.queue.PendingBytes() == 0 && wuWire > 0 {
					select {
					case sc.ctrlCoverCh <- wuWire:
					default:
					}
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !sc.closed.Load() {
				sc.readErr.Store(err)
			}
			return
		}
	}
}

func (sc *ShapedConn) writeLoop() {
	defer close(sc.doneCh)

	var (
		coalesceTimer  *time.Timer
		coalesceCh     <-chan time.Time
		ttfbTimer      *time.Timer
		ttfbCh         <-chan time.Time
		bridgeTimer    *time.Timer
		bridgeCh       <-chan time.Time
		companionTimer *time.Timer
		companionCh    <-chan time.Time
		companionWire  int
		idleTimer      *time.Timer
		idleCh         <-chan time.Time
		frontTimer     *time.Timer
		frontCh        <-chan time.Time
		kaTimer        *time.Timer
		kaCh           <-chan time.Time
	)

	stopTimer := func(t *time.Timer, ch *<-chan time.Time) {
		if t != nil {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
		*ch = nil
	}

	resetIdle := func() {
		if sc.cfg.IsServer || sc.cfg.DisableIdlePing || sc.cfg.Mode == ModePassthru {
			return
		}
		sc.mu.Lock()
		d := sc.sm.sampleIdlePingDelay()
		sc.mu.Unlock()
		if idleTimer == nil {
			idleTimer = time.NewTimer(d)
		} else {
			stopTimer(idleTimer, &idleCh)
			idleTimer.Reset(d)
		}
		idleCh = idleTimer.C
	}

	scheduleFront := func() {
		if sc.cfg.Mode != ModeSNIStrict {
			return
		}
		sc.mu.Lock()
		sent := sc.sm.frontCoverSent
		budget := sc.sm.frontCoverBudget
		elapsed := time.Since(sc.sm.startedAt)
		var delay time.Duration
		if sent < budget && elapsed < 1500*time.Millisecond {
			// Rayleigh-like front-loaded spacing (15ms .. 140ms)
			u := sc.sm.rng.Float64()
			delay = time.Duration((15.0 + 120.0*u) * float64(time.Millisecond))
		}
		sc.mu.Unlock()
		if delay > 0 {
			if frontTimer == nil {
				frontTimer = time.NewTimer(delay)
			} else {
				stopTimer(frontTimer, &frontCh)
				frontTimer.Reset(delay)
			}
			frontCh = frontTimer.C
		} else {
			stopTimer(frontTimer, &frontCh)
		}
	}

	scheduleKA := func() {
		if sc.cfg.KeepaliveProbe <= 0 {
			return
		}
		probe := sc.cfg.KeepaliveProbe
		var jitter time.Duration
		if half := int64(probe / 2); half > 0 {
			sc.mu.Lock()
			jitter = time.Duration(sc.sm.rng.Int64N(half))
			sc.mu.Unlock()
		}
		delay := probe + jitter
		if kaTimer == nil {
			kaTimer = time.NewTimer(delay)
		} else {
			stopTimer(kaTimer, &kaCh)
			kaTimer.Reset(delay)
		}
		kaCh = kaTimer.C
	}

	resetIdle()
	scheduleFront()
	scheduleKA()

	defer func() {
		stopTimer(coalesceTimer, &coalesceCh)
		stopTimer(ttfbTimer, &ttfbCh)
		stopTimer(bridgeTimer, &bridgeCh)
		stopTimer(companionTimer, &companionCh)
		stopTimer(idleTimer, &idleCh)
		stopTimer(frontTimer, &frontCh)
		stopTimer(kaTimer, &kaCh)
	}()

	armCompanion := func(totalReal int) {
		if totalReal <= 0 {
			return
		}
		sc.mu.Lock()
		w, delay, ok := sc.sm.shouldEmitInteractiveCompanion(totalReal)
		sc.mu.Unlock()
		if ok {
			companionWire = w
			if companionTimer == nil {
				companionTimer = time.NewTimer(delay)
			} else {
				stopTimer(companionTimer, &companionCh)
				companionTimer.Reset(delay)
			}
			companionCh = companionTimer.C
		}
	}

	for {
		select {
		case <-sc.stopCh:
			// Final flush before exiting
			for sc.queue.PendingBytes() > 0 {
				if _, err := sc.flushBurst(); err != nil {
					return
				}
			}
			return

		case <-sc.kickCh:
			// Real outbound data/control arrived -> cancel pending cover timers.
			stopTimer(ttfbTimer, &ttfbCh)
			stopTimer(bridgeTimer, &bridgeCh)
			stopTimer(companionTimer, &companionCh)
			sc.mu.Lock()
			sc.sm.bridgingUpstream = false
			sc.mu.Unlock()

			pending := sc.queue.PendingBytes()
			if pending == 0 {
				continue
			}
			if sc.cfg.Mode == ModePassthru || pending >= 12000 || sc.queue.HasControl() && pending >= 64 {
				stopTimer(coalesceTimer, &coalesceCh)
				flushed, err := sc.flushBurst()
				if err != nil {
					return
				}
				armCompanion(flushed)
				resetIdle()
				continue
			}
			if coalesceCh == nil {
				sc.mu.Lock()
				d := sc.sm.sampleCoalesceDelay()
				sc.mu.Unlock()
				if coalesceTimer == nil {
					coalesceTimer = time.NewTimer(d)
				} else {
					coalesceTimer.Reset(d)
				}
				coalesceCh = coalesceTimer.C
			}

		case <-coalesceCh:
			coalesceCh = nil
			stopTimer(ttfbTimer, &ttfbCh)
			stopTimer(bridgeTimer, &bridgeCh)
			flushed, err := sc.flushBurst()
			if err != nil {
				return
			}
			armCompanion(flushed)
			resetIdle()

		case <-sc.ttfbArmCh:
			if sc.queue.PendingBytes() > 0 || ttfbCh != nil || bridgeCh != nil {
				continue
			}
			sc.mu.Lock()
			inBootOrEmpty := sc.sm.state == StateBootstrap || sc.sm.realBytesSent < 4096
			delay := sc.sm.sampleTTFBDelay()
			sc.mu.Unlock()
			if inBootOrEmpty {
				if ttfbTimer == nil {
					ttfbTimer = time.NewTimer(delay)
				} else {
					stopTimer(ttfbTimer, &ttfbCh)
					ttfbTimer.Reset(delay)
				}
				ttfbCh = ttfbTimer.C
			}

		case <-ttfbCh:
			ttfbCh = nil
			if sc.queue.PendingBytes() > 0 {
				if _, err := sc.flushBurst(); err != nil {
					return
				}
			} else {
				sc.mu.Lock()
				batch := sc.sm.nextResponseCoverBatch()
				nextDelay, hasBridge := sc.sm.nextBridgeDelay()
				sc.mu.Unlock()
				if len(batch) > 1 && sc.cfg.Corker != nil {
					sc.cfg.Corker.Cork()
				}
				for _, targetWire := range batch {
					if err := sc.emitCoverRecord(targetWire); err != nil {
						if len(batch) > 1 && sc.cfg.Corker != nil {
							_ = sc.cfg.Corker.UncorkFlush()
						}
						return
					}
				}
				if len(batch) > 1 && sc.cfg.Corker != nil {
					if err := sc.cfg.Corker.UncorkFlush(); err != nil {
						return
					}
				}
				if hasBridge {
					if bridgeTimer == nil {
						bridgeTimer = time.NewTimer(nextDelay)
					} else {
						stopTimer(bridgeTimer, &bridgeCh)
						bridgeTimer.Reset(nextDelay)
					}
					bridgeCh = bridgeTimer.C
				}
			}
			resetIdle()

		case <-bridgeCh:
			bridgeCh = nil
			if sc.queue.PendingBytes() > 0 {
				if _, err := sc.flushBurst(); err != nil {
					return
				}
			} else {
				sc.mu.Lock()
				targetWire, nextDelay, ok := sc.sm.nextBridgeStep()
				sc.mu.Unlock()
				if ok {
					if err := sc.emitCoverRecord(targetWire); err != nil {
						return
					}
					if bridgeTimer == nil {
						bridgeTimer = time.NewTimer(nextDelay)
					} else {
						bridgeTimer.Reset(nextDelay)
					}
					bridgeCh = bridgeTimer.C
				}
			}
			resetIdle()

		case <-companionCh:
			companionCh = nil
			if sc.queue.PendingBytes() == 0 && companionWire > 0 {
				if err := sc.emitCoverRecord(companionWire); err != nil {
					return
				}
				resetIdle()
			}

		case ctrlWire := <-sc.ctrlCoverCh:
			if sc.queue.PendingBytes() == 0 && ctrlWire > 0 {
				if err := sc.emitCoverRecord(ctrlWire); err != nil {
					return
				}
				resetIdle()
			}

		case <-frontCh:
			frontCh = nil
			if sc.queue.PendingBytes() == 0 {
				sc.mu.Lock()
				var targetWire int
				var ok bool
				if sc.sm.frontCoverSent < sc.sm.frontCoverBudget && time.Since(sc.sm.startedAt) < 1500*time.Millisecond {
					cand := sc.sm.sampler.Sample()
					if cand > 1500 {
						cand = 180 + sc.sm.rng.IntN(400)
					}
					if sc.sm.canSpendCoverPadding(cand - framing.TLSRecordOverhead) {
						targetWire = cand
						sc.sm.frontCoverSent++
						ok = true
					}
				}
				sc.mu.Unlock()
				if ok {
					if err := sc.emitCoverRecord(targetWire); err != nil {
						return
					}
				}
			}
			scheduleFront()

		case <-idleCh:
			idleCh = nil
			if sc.queue.PendingBytes() == 0 {
				pingWire := sc.pingWireLen()
				sc.mu.Lock()
				sc.sm.state = StateIdle
				ok := sc.sm.canSpendCoverPadding(pingWire - framing.TLSRecordOverhead)
				sc.mu.Unlock()
				if ok {
					if err := sc.emitPingRecord(pingWire); err != nil {
						return
					}
				}
			}
			resetIdle()

		case ts := <-sc.pongCh:
			if err := sc.emitPingPongRecord(sc.pingWireLen(), 2, ts); err != nil {
				return
			}

		case <-kaCh:
			kaCh = nil
			now := time.Now().UnixNano()
			p := int64(sc.cfg.KeepaliveProbe)
			if now-sc.lastSend.Load() >= p || now-sc.lastRecv.Load() >= p {
				if err := sc.emitPingRecord(sc.pingWireLen()); err != nil {
					return
				}
			}
			scheduleKA()
		}
	}
}

func (sc *ShapedConn) pingWireLen() int {
	pingWire := sc.cfg.Profile.ControlFrames.PingWire
	if pingWire < framing.MinTLSWireLen {
		pingWire = 39
	}
	return pingWire
}

func (sc *ShapedConn) flushBurst() (int, error) {
	totalReal := 0
	corkedCount := 0
	corkedBytes := 0

	uncork := func() error {
		if corkedCount > 0 && sc.cfg.Corker != nil {
			corkedCount = 0
			corkedBytes = 0
			return sc.cfg.Corker.UncorkFlush()
		}
		return nil
	}

	for {
		pending := sc.queue.PendingBytes()
		if pending == 0 {
			if err := uncork(); err != nil {
				return totalReal, err
			}
			return totalReal, nil
		}
		sc.mu.Lock()
		preface := sc.sm.popClientLeadingPrefaceSlots(pending)
		sc.mu.Unlock()

		headMin := sc.queue.HeadMinPlain()
		sc.mu.Lock()
		targetWire := sc.sm.selectTargetWireLen(pending, headMin)
		gap := sc.sm.sampleBurstGap()
		sc.mu.Unlock()

		if sc.cfg.Corker != nil && corkedCount == 0 && (len(preface) > 0 || sc.cfg.Mode != ModePassthru) {
			sc.cfg.Corker.Cork()
		}
		for _, slot := range preface {
			if err := sc.emitCoverRecord(slot); err != nil {
				_ = uncork()
				return totalReal, err
			}
			corkedCount++
			corkedBytes += slot
		}

		var realPulled int
		plain := framing.PackExactRecord(targetWire, func(maxBytes int) []byte {
			b := sc.queue.Pull(maxBytes)
			realPulled = len(b)
			return b
		})
		padBytes := len(plain) - realPulled
		totalReal += realPulled

		if err := sc.writeWireRecord(plain, realPulled, padBytes); err != nil {
			_ = uncork()
			return totalReal, err
		}
		corkedCount++
		corkedBytes += len(plain) + framing.TLSRecordOverhead

		morePending := sc.queue.PendingBytes() > 0
		if !morePending || gap > 0 || corkedCount >= 4 || corkedBytes >= 32768 {
			if err := uncork(); err != nil {
				return totalReal, err
			}
		}

		if gap > 0 && morePending {
			select {
			case <-time.After(gap):
			case <-sc.stopCh:
				return totalReal, nil
			}
		}
	}
}

func (sc *ShapedConn) emitCoverRecord(targetWire int) error {
	var ackBody [4]byte
	binary.BigEndian.PutUint32(ackBody[:], 0)
	ack := framing.EncodeFrame(framing.Frame{Type: framing.FrameACK, StreamID: 0, Body: ackBody[:]})

	if targetWire < framing.TLSRecordOverhead+len(ack) {
		plain := framing.PackExactRecord(targetWire, nil)
		return sc.writeWireRecord(plain, 0, len(plain))
	}
	plain := framing.PackExactRecord(targetWire, func(maxBytes int) []byte {
		if len(ack) <= maxBytes {
			return ack
		}
		return nil
	})
	return sc.writeWireRecord(plain, 0, len(plain))
}

func (sc *ShapedConn) emitPingRecord(targetWire int) error {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
	return sc.emitPingPongRecord(targetWire, 1, ts)
}

func (sc *ShapedConn) emitPingPongRecord(targetWire int, flag byte, ts [8]byte) error {
	var body [9]byte
	body[0] = flag
	copy(body[1:], ts[:])
	ping := framing.EncodeFrame(framing.Frame{Type: framing.FramePING, StreamID: 0, Body: body[:]})
	if targetWire < framing.TLSRecordOverhead+len(ping) {
		targetWire = framing.TLSRecordOverhead + len(ping)
	}
	plain := framing.PackExactRecord(targetWire, func(maxBytes int) []byte {
		if len(ping) <= maxBytes {
			return ping
		}
		return nil
	})
	return sc.writeWireRecord(plain, 0, len(plain))
}

func (sc *ShapedConn) writeWireRecord(plain []byte, realBytes, padBytes int) error {
	sc.writeMu.Lock()
	_, err := sc.conn.Write(plain)
	sc.writeMu.Unlock()
	if err != nil {
		sc.writeErr.Store(err)
		return err
	}
	sc.lastSend.Store(time.Now().UnixNano())
	sc.mu.Lock()
	sc.sm.recordSent(realBytes, padBytes)
	if realBytes > 0 {
		sc.sm.onRealSent()
	}
	sc.mu.Unlock()
	sc.recordsOut.Add(1)
	sc.bytesReal.Add(int64(realBytes))
	sc.bytesPad.Add(int64(padBytes))
	return nil
}
