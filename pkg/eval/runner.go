package eval

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mrzq-byte/morphd/pkg/mux"
	"github.com/mrzq-byte/morphd/pkg/profiler"
	"github.com/mrzq-byte/morphd/pkg/realityx"
	"github.com/mrzq-byte/morphd/pkg/shaper"
	"github.com/mrzq-byte/morphd/pkg/wiretap"
	"github.com/mrzq-byte/morphd/pkg/xrayadapter"
)

// TraceMetrics holds quantitative side-channel metrics for one transport configuration.
type TraceMetrics struct {
	Name                 string
	C2SCount             int
	S2CCount             int
	KSDistanceC2S        float64
	KSDistanceS2C        float64
	Wasserstein1C2S      float64
	Wasserstein1S2C      float64
	FirstFlightMAE       float64
	ExactLeakRate        float64
	HighEntropyLeakRate  float64
	EnvExceedRate        float64
	SlowUpstreamTTFB     float64 // ms on Workload 2 (180ms upstream delay)
	MaxPostTTFBSilenceMs float64 // ms max S2C gap after first >=100B response
	TurnAlternation      float64 // fraction of direction flips
	IntegrityPassed      bool
	SampleC2SFirst8      []int
	SampleS2CFirst8      []int
}

// Report aggregates the live SNI reference and experimental comparison results.
type Report struct {
	SNI        string
	Dest       string
	Profile    *profiler.SNIProfile
	Reference  TraceMetrics
	RawREALITY TraceMetrics
	SNIMorph   TraceMetrics
}

// RunEvaluation executes live SNI probing against dest/sni, then runs the three
// adversarial workloads over both Raw REALITY (unshaped) and REALITY + SNI-Morph,
// returning quantitative comparisons.
func RunEvaluation(ctx context.Context, dest, sni string) (*Report, error) {
	prof, err := profiler.ProbeSNI(ctx, dest, sni, 3)
	if err != nil {
		return nil, fmt.Errorf("eval: live SNI probe failed: %w", err)
	}

	mocks, err := startMockUpstreams()
	if err != nil {
		return nil, fmt.Errorf("eval: start mock upstreams failed: %w", err)
	}
	defer mocks.closeFn()

	priv, pub, sid, err := realityx.GenerateKeys()
	if err != nil {
		return nil, err
	}
	rCfg := realityx.Config{
		Dest:       dest,
		ServerName: sni,
		PrivateKey: priv,
		PublicKey:  pub,
		ShortId:    sid,
	}

	s2cMaxEnv := maxWireInSlice(prof.RawRefS2C)
	if s2cMaxEnv < 23 {
		s2cMaxEnv = 16406
	}
	refCombined := append(append([]int(nil), prof.RawRefC2S...), prof.RawRefS2C...)
	refMetrics := TraceMetrics{
		Name:                 "Target SNI (" + sni + " via uTLS Chrome)",
		C2SCount:             len(prof.RawRefC2S),
		S2CCount:             len(prof.RawRefS2C),
		KSDistanceC2S:        0,
		KSDistanceS2C:        0,
		Wasserstein1C2S:      0,
		Wasserstein1S2C:      0,
		FirstFlightMAE:       0,
		ExactLeakRate:        ExactLeakRate(refCombined, WorkloadSignatureSizes),
		HighEntropyLeakRate:  ExactLeakRate(refCombined, HighEntropySignatureSizes),
		EnvExceedRate:        OutOfEnvelopeRate(prof.RawRefS2C, 23, s2cMaxEnv),
		SlowUpstreamTTFB:     prof.TTFBMs.P50,
		MaxPostTTFBSilenceMs: prof.BurstGapMs.P90,
		TurnAlternation:      prof.RefTurnAlternation,
		IntegrityPassed:      true,
		SampleC2SFirst8:      firstN(prof.RawRefC2S, 8),
		SampleS2CFirst8:      firstN(prof.RawRefS2C, 8),
	}

	rawMetrics, err := evalRawREALITY(ctx, rCfg, prof, mocks)
	if err != nil {
		return nil, fmt.Errorf("eval: raw REALITY run failed: %w", err)
	}

	morphMetrics, err := evalSNIMorph(ctx, rCfg, prof, mocks)
	if err != nil {
		return nil, fmt.Errorf("eval: SNI-Morph run failed: %w", err)
	}

	return &Report{
		SNI:        sni,
		Dest:       dest,
		Profile:    prof,
		Reference:  refMetrics,
		RawREALITY: rawMetrics,
		SNIMorph:   morphMetrics,
	}, nil
}

// evalRawREALITY measures unshaped REALITY (direct 1:1 TLS records without framing/shaping)
// on the exact same workloads, matching Xray-core's direct-copy behavior.
func evalRawREALITY(ctx context.Context, cfg realityx.Config, prof *profiler.SNIProfile, mocks *mockUpstreams) (TraceMetrics, error) {
	srvCfg, err := realityx.WarmupServerConfig(&cfg)
	if err != nil {
		return TraceMetrics{}, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return TraceMetrics{}, err
	}
	defer ln.Close()

	// Helper: server reads a 1-line address header ("addr\n") then splices directly to upstream.
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rc, err := realityx.AcceptREALITY(ctx, c, srvCfg)
				if err != nil {
					return
				}
				defer rc.Close()

				var addrBuf [128]byte
				pos := 0
				for pos < len(addrBuf) {
					n, err := rc.Read(addrBuf[pos : pos+1])
					if err != nil {
						return
					}
					if n > 0 && addrBuf[pos] == '\n' {
						break
					}
					pos++
				}
				target := string(addrBuf[:pos])
				up, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					return
				}
				defer up.Close()

				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, rc)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					// Use 8192B buffer to match Go/Xray chunked forwarding without coalescing
					buf := make([]byte, 8192)
					_, _ = io.CopyBuffer(rc, up, buf)
					_ = rc.Close()
				}()
				wg.Wait()
			}(raw)
		}
	}()

	var (
		allC2S      []int
		allS2C      []int
		ttfbSlowMs  float64
		ticketCount = len(prof.PostHandshakeTickets)
	)

	dialRaw := func(targetAddr string, rec *wiretap.Recorder) (net.Conn, error) {
		raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			return nil, err
		}
		tap := wiretap.NewClientTapConn(raw, rec)
		uConn, _, err := realityx.DialREALITY(ctx, tap, &cfg)
		if err != nil {
			raw.Close()
			return nil, err
		}
		if _, err := uConn.Write([]byte(targetAddr + "\n")); err != nil {
			uConn.Close()
			return nil, err
		}
		rec.MarkAppStart()
		return uConn, nil
	}

	// Run Workload 1: SSH-Interactive
	rec1 := wiretap.NewRecorder()
	if err := runSSHWorkload(func(a string) (net.Conn, error) { return dialRaw(a, rec1) }, mocks.sshAddr, 24); err != nil {
		return TraceMetrics{}, err
	}
	ev1 := rec1.AppDataEventsSkipTickets(ticketCount)
	allC2S, allS2C = appendEvents(allC2S, allS2C, ev1)

	// Run Workload 2: TLS-in-TLS + 180ms Upstream Delay (fresh connection -> measures TTFB)
	rec2 := wiretap.NewRecorder()
	if err := runTLSInTLSWorkload(func(a string) (net.Conn, error) { return dialRaw(a, rec2) }, mocks.tlsAddr); err != nil {
		return TraceMetrics{}, err
	}
	ev2 := rec2.AppDataEventsSkipTickets(ticketCount)
	ttfbSlowMs = ObservedTTFBMs(ev2, 0)
	maxPostGapMs := MaxPostTTFBSilenceMs(ev2, 0)
	allC2S, allS2C = appendEvents(allC2S, allS2C, ev2)

	// Run Workload 3: Bulk-8K-Copy
	rec3 := wiretap.NewRecorder()
	if err := runBulk8KWorkload(func(a string) (net.Conn, error) { return dialRaw(a, rec3) }, mocks.bulkAddr, mocks.bulkLen, mocks.bulkHash); err != nil {
		return TraceMetrics{}, err
	}
	ev3 := rec3.AppDataEventsSkipTickets(ticketCount)
	allC2S, allS2C = appendEvents(allC2S, allS2C, ev3)

	allEvents := append(append(append([]wiretap.RecordEvent(nil), ev1...), ev2...), ev3...)
	combined := append(append([]int(nil), allC2S...), allS2C...)
	s2cMaxEnv := maxWireInSlice(prof.RawRefS2C)
	if s2cMaxEnv < 23 {
		s2cMaxEnv = 16406
	}
	return TraceMetrics{
		Name:                 "Unshaped REALITY (Direct Copy)",
		C2SCount:             len(allC2S),
		S2CCount:             len(allS2C),
		KSDistanceC2S:        KSDistance(allC2S, prof.RawRefC2S),
		KSDistanceS2C:        KSDistance(allS2C, prof.RawRefS2C),
		Wasserstein1C2S:      Wasserstein1(allC2S, prof.RawRefC2S),
		Wasserstein1S2C:      Wasserstein1(allS2C, prof.RawRefS2C),
		FirstFlightMAE:       FirstFlightMAE(allC2S, prof.BootstrapC2S, 4),
		ExactLeakRate:        ExactLeakRate(combined, WorkloadSignatureSizes),
		HighEntropyLeakRate:  ExactLeakRate(combined, HighEntropySignatureSizes),
		EnvExceedRate:        OutOfEnvelopeRate(allS2C, 23, s2cMaxEnv),
		SlowUpstreamTTFB:     ttfbSlowMs,
		MaxPostTTFBSilenceMs: maxPostGapMs,
		TurnAlternation:      TurnAlternationRate(allEvents),
		IntegrityPassed:      true,
		SampleC2SFirst8:      firstN(allC2S, 8),
		SampleS2CFirst8:      firstN(allS2C, 8),
	}, nil
}

func evalSNIMorph(ctx context.Context, cfg realityx.Config, prof *profiler.SNIProfile, mocks *mockUpstreams) (TraceMetrics, error) {
	opts := xrayadapter.Options{
		REALITY:  cfg,
		Profile:  prof,
		Mode:     shaper.ModeSNIAdaptive,
		MaxConns: 2,
	}
	ln, err := xrayadapter.Listen("127.0.0.1:0", opts)
	if err != nil {
		return TraceMetrics{}, err
	}
	defer ln.Close()

	// Accept REALITY + SNI-Morph sessions and proxy streams to target upstreams
	go func() {
		for {
			sess, err := ln.AcceptSession(ctx)
			if err != nil {
				return
			}
			go func(s *mux.Session) {
				defer s.Close()
				for {
					st, targetAddr, err := s.AcceptStream()
					if err != nil {
						return
					}
					go func(stream *mux.Stream, target string) {
						defer stream.Close()
						up, err := net.DialTimeout("tcp", target, 5*time.Second)
						if err != nil {
							return
						}
						defer up.Close()

						var wg sync.WaitGroup
						wg.Add(2)
						go func() {
							defer wg.Done()
							_, _ = io.Copy(up, stream)
							if cw, ok := up.(interface{ CloseWrite() error }); ok {
								_ = cw.CloseWrite()
							}
						}()
						go func() {
							defer wg.Done()
							buf := make([]byte, 8192)
							_, _ = io.CopyBuffer(stream, up, buf)
							_ = stream.CloseWrite()
						}()
						wg.Wait()
					}(st, targetAddr)
				}
			}(sess)
		}
	}()

	var (
		allC2S      []int
		allS2C      []int
		ttfbSlowMs  float64
		ticketCount = len(prof.PostHandshakeTickets)
	)

	// Helper creating a fresh Dialer per workload phase so WireTap captures clean connection traces
	runWithTap := func(fn func(dialer *xrayadapter.Dialer) error) ([]wiretap.RecordEvent, error) {
		rec := wiretap.NewRecorder()
		dOpts := opts
		dOpts.Recorder = rec
		d, err := xrayadapter.NewDialer(ln.Addr().String(), dOpts)
		if err != nil {
			return nil, err
		}
		defer d.Close()
		if err := fn(d); err != nil {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
		return rec.AppDataEventsSkipTickets(ticketCount), nil
	}

	// Workload 1: SSH-Interactive
	ev1, err := runWithTap(func(d *xrayadapter.Dialer) error {
		return runSSHWorkload(func(a string) (net.Conn, error) { return d.DialStream(ctx, a) }, mocks.sshAddr, 24)
	})
	if err != nil {
		return TraceMetrics{}, err
	}
	allC2S, allS2C = appendEvents(allC2S, allS2C, ev1)

	// Workload 2: TLS-in-TLS + 180ms Upstream Delay
	ev2, err := runWithTap(func(d *xrayadapter.Dialer) error {
		return runTLSInTLSWorkload(func(a string) (net.Conn, error) { return d.DialStream(ctx, a) }, mocks.tlsAddr)
	})
	if err != nil {
		return TraceMetrics{}, err
	}
	ttfbSlowMs = ObservedTTFBMs(ev2, 0)
	maxPostGapMs := MaxPostTTFBSilenceMs(ev2, 0)
	allC2S, allS2C = appendEvents(allC2S, allS2C, ev2)

	// Workload 3: Bulk-8K-Copy
	ev3, err := runWithTap(func(d *xrayadapter.Dialer) error {
		return runBulk8KWorkload(func(a string) (net.Conn, error) { return d.DialStream(ctx, a) }, mocks.bulkAddr, mocks.bulkLen, mocks.bulkHash)
	})
	if err != nil {
		return TraceMetrics{}, err
	}
	allC2S, allS2C = appendEvents(allC2S, allS2C, ev3)

	allEvents := append(append(append([]wiretap.RecordEvent(nil), ev1...), ev2...), ev3...)
	combined := append(append([]int(nil), allC2S...), allS2C...)
	s2cMaxEnv := maxWireInSlice(prof.RawRefS2C)
	if s2cMaxEnv < 23 {
		s2cMaxEnv = 16406
	}
	return TraceMetrics{
		Name:                 "REALITY + SNI-Morph (sni-adaptive)",
		C2SCount:             len(allC2S),
		S2CCount:             len(allS2C),
		KSDistanceC2S:        KSDistance(allC2S, prof.RawRefC2S),
		KSDistanceS2C:        KSDistance(allS2C, prof.RawRefS2C),
		Wasserstein1C2S:      Wasserstein1(allC2S, prof.RawRefC2S),
		Wasserstein1S2C:      Wasserstein1(allS2C, prof.RawRefS2C),
		FirstFlightMAE:       FirstFlightMAE(allC2S, prof.BootstrapC2S, 4),
		ExactLeakRate:        ExactLeakRate(combined, WorkloadSignatureSizes),
		HighEntropyLeakRate:  ExactLeakRate(combined, HighEntropySignatureSizes),
		EnvExceedRate:        OutOfEnvelopeRate(allS2C, 23, s2cMaxEnv),
		SlowUpstreamTTFB:     ttfbSlowMs,
		MaxPostTTFBSilenceMs: maxPostGapMs,
		TurnAlternation:      TurnAlternationRate(allEvents),
		IntegrityPassed:      true,
		SampleC2SFirst8:      firstN(allC2S, 8),
		SampleS2CFirst8:      firstN(allS2C, 8),
	}, nil
}

func appendEvents(c2s, s2c []int, events []wiretap.RecordEvent) ([]int, []int) {
	for _, ev := range events {
		if ev.Dir == wiretap.DirC2S {
			c2s = append(c2s, ev.WireLen)
		} else {
			s2c = append(s2c, ev.WireLen)
		}
	}
	return c2s, s2c
}

func maxWireInSlice(xs []int) int {
	m := 0
	for _, x := range xs {
		if x > m {
			m = x
		}
	}
	return m
}

func firstN(xs []int, n int) []int {
	if len(xs) <= n {
		return append([]int(nil), xs...)
	}
	return append([]int(nil), xs[:n]...)
}

// FormatMarkdown renders a quantitative side-channel evaluation report in Markdown.
func (r *Report) FormatMarkdown() string {
	var sb strings.Builder
	sb.WriteString("# SNI-Morph Quantitative Side-Channel Evaluation\n\n")
	sb.WriteString(fmt.Sprintf("- **Target SNI / Dest**: `%s` (`%s`)\n", r.SNI, r.Dest))
	sb.WriteString(fmt.Sprintf("- **Negotiated ALPN / Tickets**: `%s` / `%v`\n", r.Profile.ALPN, r.Profile.PostHandshakeTickets))
	sb.WriteString(fmt.Sprintf("- **Live SNI TTFB (ms)**: min=%.2f, p50=%.2f, p90=%.2f\n", r.Profile.TTFBMs.Min, r.Profile.TTFBMs.P50, r.Profile.TTFBMs.P90))
	sb.WriteString(fmt.Sprintf("- **Target Bootstrap C2S**: `%v`\n", r.Profile.BootstrapC2S))
	sb.WriteString(fmt.Sprintf("- **Target Bootstrap S2C**: `%v`\n\n", r.Profile.BootstrapS2C))

	sb.WriteString("## Comparison Across Workloads (SSH-Interactive + TLS-in-TLS 180ms + Bulk-8K)\n\n")
	sb.WriteString("| Transport | Integrity | C2S/S2C Records | KS Dist (C2S / S2C) | W1 Dist (C2S / S2C) | First-Flight MAE | All-Sig Leak | 539B/8K Leak | Env Exceed | 180ms TTFB | Max Post-TTFB Gap | Turn Alt |\n")
	sb.WriteString("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")

	rows := []TraceMetrics{r.Reference, r.RawREALITY, r.SNIMorph}
	for _, m := range rows {
		integ := "PASS"
		if !m.IntegrityPassed {
			integ = "FAIL"
		}
		sb.WriteString(fmt.Sprintf("| %s | %s | %d / %d | %.3f / %.3f | %.1f / %.1f B | %.1f B | **%.2f%%** | **%.2f%%** | **%.2f%%** | **%.2f ms** | **%.2f ms** | %.2f |\n",
			m.Name, integ, m.C2SCount, m.S2CCount,
			m.KSDistanceC2S, m.KSDistanceS2C,
			m.Wasserstein1C2S, m.Wasserstein1S2C,
			m.FirstFlightMAE, m.ExactLeakRate*100.0, m.HighEntropyLeakRate*100.0, m.EnvExceedRate*100.0,
			m.SlowUpstreamTTFB, m.MaxPostTTFBSilenceMs, m.TurnAlternation))
	}

	sb.WriteString("\n## First 8 Outer AppData Record Wire Lengths (bytes)\n\n")
	sb.WriteString(fmt.Sprintf("- **Live `%s` C2S**: `%v`\n", r.SNI, r.Reference.SampleC2SFirst8))
	sb.WriteString(fmt.Sprintf("- **Unshaped REALITY C2S**: `%v`\n", r.RawREALITY.SampleC2SFirst8))
	sb.WriteString(fmt.Sprintf("- **SNI-Morph C2S**: `%v`\n\n", r.SNIMorph.SampleC2SFirst8))

	sb.WriteString(fmt.Sprintf("- **Live `%s` S2C**: `%v`\n", r.SNI, r.Reference.SampleS2CFirst8))
	sb.WriteString(fmt.Sprintf("- **Unshaped REALITY S2C**: `%v`\n", r.RawREALITY.SampleS2CFirst8))
	sb.WriteString(fmt.Sprintf("- **SNI-Morph S2C**: `%v`\n", r.SNIMorph.SampleS2CFirst8))

	return sb.String()
}
