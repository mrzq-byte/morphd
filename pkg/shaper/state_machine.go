package shaper

import (
	"crypto/hkdf"
	"crypto/sha256"
	"math"
	"math/rand/v2"
	"time"

	"github.com/mrzq-byte/morphd/pkg/framing"
	"github.com/mrzq-byte/morphd/pkg/profiler"
)

// Mode controls the traffic-shaping aggressiveness.
type Mode string

const (
	// ModePassthru performs binary framing with zero extra padding or timing delay (ablation baseline).
	ModePassthru Mode = "passthru"
	// ModeSNIAdaptive shapes first-flight sequences, small-packet lengths, 2-RTT upstream TTFB gaps,
	// slow-start ramp, and H2 WINDOW_UPDATE ratios toward the target SNIProfile with low latency overhead.
	ModeSNIAdaptive Mode = "sni-adaptive"
	// ModeSNIStrict additionally injects FRONT-style Rayleigh early cover packets and intra-burst pacing.
	ModeSNIStrict Mode = "sni-strict"
)

// ParseMode normalizes a mode string.
func ParseMode(s string) Mode {
	switch Mode(s) {
	case ModePassthru:
		return ModePassthru
	case ModeSNIStrict:
		return ModeSNIStrict
	default:
		return ModeSNIAdaptive
	}
}

// State represents the Maybenot/WTF-PAD-inspired connection shaping phase.
type State uint8

const (
	StateBootstrap State = iota
	StateBurst
	StateIdle
)

func (s State) String() string {
	switch s {
	case StateBootstrap:
		return "Bootstrap"
	case StateBurst:
		return "Burst"
	case StateIdle:
		return "Idle"
	default:
		return "Unknown"
	}
}

// Corker optionally brackets multi-record TLS flights into coalesced TCP writes.
type Corker interface {
	Cork()
	UncorkFlush() error
}

// Config configures a ShapedConn.
type Config struct {
	Mode               Mode
	Profile            *profiler.SNIProfile
	IsServer           bool
	Seed               []byte
	MaxPaddingRatio    float64
	BootstrapAllowance int64
	CoalesceMin        time.Duration
	CoalesceMax        time.Duration
	DisableIdlePing    bool
	Corker             Corker
	// KeepaliveProbe: if >0, force a PING (bypassing padding budget) when nothing was sent
	// or received for this long. Checked on a jittered timer in [d, 1.5d).
	KeepaliveProbe time.Duration
	// ReadIdleTimeout: if >0, the underlying conn read deadline is pushed forward before
	// every Read; expiry closes the conn (dead-peer detection).
	ReadIdleTimeout time.Duration
}

func (c *Config) normalize() {
	if c.Mode == "" {
		c.Mode = ModeSNIAdaptive
	}
	if c.Profile == nil {
		c.Profile = profiler.DefaultAppleProfile()
	}
	if c.MaxPaddingRatio <= 0 {
		if c.Mode == ModeSNIStrict {
			c.MaxPaddingRatio = 0.65
		} else {
			c.MaxPaddingRatio = 0.40
		}
	}
	if c.BootstrapAllowance <= 0 {
		c.BootstrapAllowance = 8192
	}
	if c.CoalesceMin <= 0 {
		c.CoalesceMin = 1500 * time.Microsecond
	}
	if c.CoalesceMax <= c.CoalesceMin {
		c.CoalesceMax = 3500 * time.Microsecond
	}
}

type stateMachine struct {
	cfg           Config
	state         State
	rng           *rand.Rand
	sampler       *profiler.AliasSampler
	bootstrap     []int
	slowStart     []int
	bootIdx       int
	slowIdx       int
	startedAt     time.Time
	realBytesSent int64
	padBytesSent  int64

	// Client-side H2 WINDOW_UPDATE mimicry tracking
	s2cDataSinceAck  int
	nextAckThreshold int

	// FRONT cover counter for strict mode
	frontCoverBudget int
	frontCoverSent   int

	// Turn-taking damping & progressive TTFB bridge state
	lastEventDir     uint8 // 0=none, 1=sent, 2=recv
	alternatingTurns int
	bridgingUpstream bool
	bridgeSent       int
	bridgeStartedAt  time.Time
}

const (
	// maxBridgeRecords bounds cover records emitted while waiting on a slow upstream.
	maxBridgeRecords = 24
	// bridgeWindow bounds how long post-TTFB bridging continues (covers ~2 trans-oceanic RTTs).
	bridgeWindow = 450 * time.Millisecond
)

func newStateMachine(cfg Config) *stateMachine {
	cfg.normalize()
	dirTag := "c2s"
	buckets := cfg.Profile.C2SBuckets
	bootstrap := cfg.Profile.BootstrapC2S
	if cfg.IsServer {
		dirTag = "s2c"
		buckets = cfg.Profile.S2CBuckets
		bootstrap = cfg.Profile.BootstrapS2C
	}

	okm, err := hkdf.Key(sha256.New, ensureSeed(cfg.Seed), nil, "sni-morph-sm-"+dirTag, 32)
	var key [32]byte
	if err == nil {
		copy(key[:], okm)
	} else {
		key = sha256.Sum256(append([]byte(dirTag), cfg.Seed...))
	}
	rng := rand.New(rand.NewChaCha8(key))

	sm := &stateMachine{
		cfg:              cfg,
		state:            StateBootstrap,
		rng:              rng,
		sampler:          profiler.NewAliasSampler(buckets, key[:], 0.12),
		bootstrap:        append([]int(nil), bootstrap...),
		slowStart:        append([]int(nil), cfg.Profile.SlowStartS2C...),
		startedAt:        time.Now(),
		frontCoverBudget: 12,
	}
	if len(sm.bootstrap) == 0 {
		sm.state = StateBurst
	}
	sm.resetAckThreshold()
	return sm
}

func ensureSeed(seed []byte) []byte {
	if len(seed) > 0 {
		return seed
	}
	return []byte("default-sni-morph-state-machine-seed")
}

func (sm *stateMachine) resetAckThreshold() {
	base := int(math.Round(sm.cfg.Profile.DownUpRatio))
	if base < 3 {
		base = 3
	}
	jitter := sm.rng.IntN(3) - 1 // [-1, +1]
	sm.nextAckThreshold = base + jitter
	if sm.nextAckThreshold < 2 {
		sm.nextAckThreshold = 2
	}
}

func (sm *stateMachine) remainingPaddingBudget() int64 {
	if sm.cfg.Mode == ModePassthru {
		return 0
	}
	r := sm.cfg.MaxPaddingRatio
	if r >= 0.95 {
		return framing.MaxTLSPlaintext
	}
	// Enforce: (pad + x) / (real + bootstrap + pad + x) <= r
	// => x <= (r*(real + bootstrap) - (1-r)*pad) / (1 - r)
	denom := 1.0 - r
	maxAllowedPad := (r*float64(sm.realBytesSent+sm.cfg.BootstrapAllowance) - denom*float64(sm.padBytesSent)) / denom
	if maxAllowedPad <= 0 {
		return 0
	}
	return int64(maxAllowedPad)
}

func (sm *stateMachine) canSpendPadding(pad int) bool {
	if pad <= 0 {
		return true
	}
	return int64(pad) <= sm.remainingPaddingBudget()
}

// selectTargetWireLen chooses the exact outer TLS wire length [23..16406] for the next flush.
// pendingPlainBytes is the total queued frame bytes (control + data), and minRequiredPlain
// is the minimum plaintext needed to fit at least the head control/data frame.
func (sm *stateMachine) selectTargetWireLen(pendingPlainBytes, minRequiredPlain int) int {
	if minRequiredPlain < 1 {
		minRequiredPlain = 1
	}
	if minRequiredPlain > framing.MaxTLSPlaintext {
		minRequiredPlain = framing.MaxTLSPlaintext
	}
	minWire := minRequiredPlain + framing.TLSRecordOverhead

	if sm.cfg.Mode == ModePassthru {
		w := pendingPlainBytes + framing.TLSRecordOverhead
		if w < minWire {
			w = minWire
		}
		return framing.ClampWireLen(w)
	}

	// 1. FRONT-style Bootstrap first-flight alignment.
	if sm.state == StateBootstrap && sm.bootIdx < len(sm.bootstrap) {
		for sm.bootIdx < len(sm.bootstrap) {
			slot := framing.ClampWireLen(sm.bootstrap[sm.bootIdx])
			sm.bootIdx++
			if sm.bootIdx >= len(sm.bootstrap) {
				sm.state = StateBurst
			}
			if slot >= minWire {
				// Preserve exact H2 preface/control frame lengths (<= 100); add slight seeded jitter on larger slots
				// only when it doesn't break minWire or hit forbidden exact raw lengths.
				if slot > 100 && slot < framing.MaxTLSWireLen && slot != pendingPlainBytes+framing.TLSRecordOverhead {
					jitter := sm.rng.IntN(17) - 8
					cand := framing.ClampWireLen(slot + jitter)
					if cand >= minWire && cand != pendingPlainBytes+framing.TLSRecordOverhead {
						slot = cand
					}
				}
				return slot
			}
		}
	}
	if sm.state == StateIdle {
		sm.state = StateBurst
	}

	// 2. Server slow-start ramp for bulk S2C data.
	if sm.cfg.IsServer && sm.slowIdx < len(sm.slowStart) && pendingPlainBytes > 256 {
		slot := framing.ClampWireLen(sm.slowStart[sm.slowIdx])
		sm.slowIdx++
		if slot >= minWire {
			return slot
		}
	}

	// 3. Large queued buffer (>= 4096B): keep high efficiency & avoid Go 8K (8214B) chunk spikes.
	if pendingPlainBytes >= 4096 {
		if pendingPlainBytes >= 14000 {
			return framing.MaxTLSWireLen // 16406B
		}
		target := sm.sampler.SampleAtLeast(maxInt(minWire, minInt(pendingPlainBytes+framing.TLSRecordOverhead+5, framing.MaxTLSWireLen)))
		// Never mirror an exact 8192B write as 8214B on the wire.
		if target == 8214 || target == pendingPlainBytes+framing.TLSRecordOverhead {
			if target+128 <= framing.MaxTLSWireLen {
				target = sm.sampler.SampleAtLeast(target + 32)
			} else {
				target = framing.MaxTLSWireLen
			}
		}
		return framing.ClampWireLen(target)
	}

	// 4. Small/medium writes (SSH keystrokes, inner TLS handshake, HTTP headers):
	// Break 1:1 size correlation via empirical SNI AliasSampler + non-zero minimum padding jitter.
	minTarget := pendingPlainBytes + framing.TLSRecordOverhead
	if minTarget < minWire {
		minTarget = minWire
	}
	// Ensure we don't emit exact unpadded inner payload length when data is present.
	searchFloor := minTarget + 1
	if searchFloor > framing.MaxTLSWireLen {
		searchFloor = framing.MaxTLSWireLen
	}
	target := sm.sampler.SampleAtLeast(searchFloor)
	if target == minTarget || target == 8214 || target == 539 {
		bump := 1 + sm.rng.IntN(48)
		target = framing.ClampWireLen(target + bump)
	}

	// Respect padding ratio budget for non-bootstrap small packets.
	padNeeded := target - minTarget
	if padNeeded > 0 && !sm.canSpendPadding(padNeeded) {
		budget := int(sm.remainingPaddingBudget())
		if budget < 16 {
			budget = 16
		}
		capped := framing.ClampWireLen(minTarget + budget)
		if capped == minTarget && capped < framing.MaxTLSWireLen {
			capped++
		}
		return capped
	}
	return framing.ClampWireLen(target)
}

func (sm *stateMachine) nextBootstrapCoverWireLen() (int, bool) {
	if sm.cfg.Mode == ModePassthru {
		return 0, false
	}
	if sm.state == StateBootstrap && sm.bootIdx < len(sm.bootstrap) {
		slot := framing.ClampWireLen(sm.bootstrap[sm.bootIdx])
		sm.bootIdx++
		if sm.bootIdx >= len(sm.bootstrap) {
			sm.state = StateBurst
		}
		if sm.canSpendPadding(slot - framing.TLSRecordOverhead) {
			return slot, true
		}
	}
	return 0, false
}

// nextResponseCoverBatch emits realistic H2 control + response-header cover records
// when upstream hasn't responded by TTFB, WITHOUT wasting >=1400B BootstrapS2C bulk
// slots on dummy zero-padding (preserving bulk slots for real response data).
// It also arms progressive tail-bridge pacing so slow upstreams avoid a 130ms+ two-stage gap.
func (sm *stateMachine) nextResponseCoverBatch() []int {
	if sm.cfg.Mode == ModePassthru {
		return nil
	}
	var batch []int
	hasRespHeader := false
	for sm.state == StateBootstrap && sm.bootIdx < len(sm.bootstrap) {
		slot := framing.ClampWireLen(sm.bootstrap[sm.bootIdx])
		if slot >= 1400 {
			// Preserve large bulk slots for real upstream response data!
			break
		}
		sm.bootIdx++
		if sm.bootIdx >= len(sm.bootstrap) {
			sm.state = StateBurst
		}
		if !sm.canSpendPadding(slot - framing.TLSRecordOverhead) {
			break
		}
		batch = append(batch, slot)
		if slot >= 120 {
			hasRespHeader = true
			break
		}
	}
	if !hasRespHeader {
		cand := sm.sampleS2CHeaderCoverWireLen()
		if sm.canSpendPadding(cand - framing.TLSRecordOverhead) {
			batch = append(batch, cand)
		}
	}
	sm.bridgingUpstream = true
	sm.bridgeSent = 0
	sm.bridgeStartedAt = time.Now()
	return batch
}

// bridgeActive reports whether progressive post-TTFB bridging should continue.
func (sm *stateMachine) bridgeActive() bool {
	if !sm.bridgingUpstream || sm.cfg.Mode == ModePassthru || sm.bridgeSent >= maxBridgeRecords {
		return false
	}
	return sm.bridgeStartedAt.IsZero() || time.Since(sm.bridgeStartedAt) < bridgeWindow
}

// sampleBridgeGap draws an inter-record gap from the target SNI's measured burst-gap
// quantiles so post-TTFB silence matches the real site instead of a fixed 35-65ms cadence.
func (sm *stateMachine) sampleBridgeGap() time.Duration {
	q := sm.cfg.Profile.BurstGapMs
	lo := q.P50
	if lo < 4 {
		lo = 4
	}
	if lo > 25 {
		lo = 25
	}
	hi := q.P90
	if hi < lo+6 {
		hi = lo + 6
	}
	if hi > 40 {
		hi = 40
	}
	ms := lo + sm.rng.Float64()*(hi-lo)
	return time.Duration(ms * float64(time.Millisecond))
}

func (sm *stateMachine) sampleC2SControlWireLen() int {
	ctrls := sm.cfg.Profile.ControlC2SSizes
	if len(ctrls) > 0 {
		return framing.ClampWireLen(ctrls[sm.rng.IntN(len(ctrls))])
	}
	w := sm.cfg.Profile.ControlFrames.WindowUpdateWire
	if w < framing.MinTLSWireLen {
		w = 35
	}
	return framing.ClampWireLen(w)
}

func (sm *stateMachine) sampleS2CHeaderCoverWireLen() int {
	hdrs := sm.cfg.Profile.HeaderS2CSizes
	if len(hdrs) > 0 {
		base := hdrs[sm.rng.IntN(len(hdrs))]
		jitter := sm.rng.IntN(33) - 16
		return framing.ClampWireLen(maxInt(140, base+jitter))
	}
	return 240 + sm.rng.IntN(240)
}

func (sm *stateMachine) nextBridgeStep() (targetWire int, delay time.Duration, ok bool) {
	if !sm.bridgeActive() {
		return 0, 0, false
	}
	var cand int
	if sm.bridgeSent%2 == 0 {
		cand = sm.cfg.Profile.ControlFrames.SettingsAckWire
		if cand < framing.MinTLSWireLen {
			cand = 31
		}
		if sm.rng.Float64() < 0.55 {
			cand = 140 + sm.rng.IntN(220)
		}
	} else {
		cand = 160 + sm.rng.IntN(280)
	}
	if !sm.canSpendPadding(cand - framing.TLSRecordOverhead) {
		return 0, 0, false
	}
	sm.bridgeSent++
	return cand, sm.sampleBridgeGap(), true
}

func (sm *stateMachine) nextBridgeDelay() (time.Duration, bool) {
	if !sm.bridgeActive() {
		return 0, false
	}
	return sm.sampleBridgeGap(), true
}

func (sm *stateMachine) onRealSent() {
	if sm.lastEventDir == 2 {
		sm.alternatingTurns++
	} else {
		sm.alternatingTurns = 0
	}
	sm.lastEventDir = 1
}

func (sm *stateMachine) onRealRecv() {
	if sm.lastEventDir == 1 {
		sm.alternatingTurns++
	} else {
		sm.alternatingTurns = 0
	}
	sm.lastEventDir = 2
}

// shouldEmitInteractiveCompanion breaks robotic 1:1 alternation on SSH/chat flows
// and converges C2S control-frame density toward the probed SNI profile.
func (sm *stateMachine) shouldEmitInteractiveCompanion(flushedBytes int) (targetWire int, delay time.Duration, ok bool) {
	if sm.cfg.Mode == ModePassthru || flushedBytes <= 0 {
		return 0, 0, false
	}
	if !sm.cfg.IsServer {
		if sm.alternatingTurns >= 2 && flushedBytes >= 40 && sm.rng.Float64() < 0.65 {
			w := sm.sampleC2SControlWireLen()
			if sm.canSpendPadding(w - framing.TLSRecordOverhead) {
				d := time.Duration((1.0 + sm.rng.Float64()*2.5) * float64(time.Millisecond))
				return w, d, true
			}
		}
		return 0, 0, false
	}
	if sm.alternatingTurns >= 3 && flushedBytes < 256 && sm.rng.Float64() < 0.45 {
		w := sm.cfg.Profile.ControlFrames.SettingsAckWire
		if w < framing.MinTLSWireLen {
			w = 31
		}
		if sm.canSpendPadding(w - framing.TLSRecordOverhead) {
			d := time.Duration((1.0 + sm.rng.Float64()*2.5) * float64(time.Millisecond))
			return w, d, true
		}
	}
	return 0, 0, false
}

// popClientLeadingPrefaceSlots pops any leading BootstrapC2S slots <= 100B that
// are too small for the currently queued client request, so the opening C2S flight
// reproduces Chrome's H2 preface + SETTINGS + WINDOW_UPDATE sequence.
func (sm *stateMachine) popClientLeadingPrefaceSlots(pendingPlain int) []int {
	if sm.cfg.IsServer || sm.cfg.Mode == ModePassthru || sm.state != StateBootstrap {
		return nil
	}
	var slots []int
	for sm.bootIdx < len(sm.bootstrap) {
		slot := framing.ClampWireLen(sm.bootstrap[sm.bootIdx])
		if slot > 100 || pendingPlain <= slot-framing.TLSRecordOverhead {
			break
		}
		// Ensure there's still a larger bootstrap slot left (or burst sampler) after popping.
		if !sm.canSpendPadding(slot - framing.TLSRecordOverhead) {
			break
		}
		sm.bootIdx++
		if sm.bootIdx >= len(sm.bootstrap) {
			sm.state = StateBurst
		}
		slots = append(slots, slot)
	}
	return slots
}

func (sm *stateMachine) sampleTTFBDelay() time.Duration {
	q := sm.cfg.Profile.TTFBMs
	lo := q.Min
	hi := q.P50
	if hi <= lo {
		hi = q.P90
	}
	if lo <= 0 || lo > 45 {
		lo = 15
	}
	if hi <= lo {
		hi = lo + 18
	}
	if hi > 80 {
		hi = 80
	}
	if lo >= hi {
		lo = hi * 0.5
	}
	ms := lo + sm.rng.Float64()*(hi-lo)
	return time.Duration(ms * float64(time.Millisecond))
}

func (sm *stateMachine) sampleCoalesceDelay() time.Duration {
	span := sm.cfg.CoalesceMax - sm.cfg.CoalesceMin
	if span <= 0 {
		return sm.cfg.CoalesceMin
	}
	return sm.cfg.CoalesceMin + time.Duration(sm.rng.Int64N(int64(span)))
}

func (sm *stateMachine) sampleBurstGap() time.Duration {
	if sm.cfg.Mode != ModeSNIStrict {
		return 0
	}
	q := sm.cfg.Profile.BurstGapMs
	lo := q.Min
	hi := q.P50
	if lo <= 0 {
		lo = 0.2
	}
	if hi < lo {
		hi = lo + 1.0
	}
	ms := lo + sm.rng.Float64()*(hi-lo)
	return time.Duration(ms * float64(time.Millisecond))
}

func (sm *stateMachine) sampleIdlePingDelay() time.Duration {
	lo := sm.cfg.Profile.IdlePingMinMs
	hi := sm.cfg.Profile.IdlePingMaxMs
	if lo <= 0 {
		lo = 15000
	}
	if hi <= lo {
		hi = lo + 15000
	}
	ms := lo + sm.rng.IntN(hi-lo)
	return time.Duration(ms) * time.Millisecond
}

func (sm *stateMachine) recordSent(realBytes, padBytes int) {
	sm.realBytesSent += int64(realBytes)
	sm.padBytesSent += int64(padBytes)
}

func (sm *stateMachine) onRecvDataRecord() (shouldSendWindowUpdate bool) {
	if sm.cfg.IsServer || sm.cfg.Mode == ModePassthru {
		return false
	}
	sm.s2cDataSinceAck++
	if sm.s2cDataSinceAck >= sm.nextAckThreshold {
		sm.s2cDataSinceAck = 0
		sm.resetAckThreshold()
		if sm.canSpendPadding(sm.cfg.Profile.ControlFrames.WindowUpdateWire - framing.TLSRecordOverhead) {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
