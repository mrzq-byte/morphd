package eval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/mrzq-byte/morphd/pkg/mux"
	"github.com/mrzq-byte/morphd/pkg/profiler"
	"github.com/mrzq-byte/morphd/pkg/shaper"
	"github.com/mrzq-byte/morphd/pkg/wiretap"
)

func TestMetricsSanity(t *testing.T) {
	a := []int{31, 35, 120, 480, 16406}
	b := []int{31, 35, 120, 480, 16406}
	if ks := KSDistance(a, b); ks != 0 {
		t.Fatalf("identical distributions should have KS=0, got %v", ks)
	}
	if w1 := Wasserstein1(a, b); w1 != 0 {
		t.Fatalf("identical distributions should have W1=0, got %v", w1)
	}
	if leak := ExactLeakRate([]int{58, 74, 539, 8214, 480}, WorkloadSignatureSizes); leak != 0.8 {
		t.Fatalf("expected leak=0.8, got %v", leak)
	}
	events := []wiretap.RecordEvent{
		{Dir: wiretap.DirC2S, RelNs: 0, WireLen: 92},
		{Dir: wiretap.DirS2C, RelNs: 20_000_000, WireLen: 320},
		{Dir: wiretap.DirS2C, RelNs: 65_000_000, WireLen: 180},
		{Dir: wiretap.DirS2C, RelNs: 190_000_000, WireLen: 4300},
	}
	if alt := TurnAlternationRate(events); alt <= 0 || alt >= 0.5 {
		t.Fatalf("expected TurnAlternationRate=0.333, got %v", alt)
	}
	if gap := MaxPostTTFBSilenceMs(events, 0); gap < 124 || gap > 126 {
		t.Fatalf("expected MaxPostTTFBSilenceMs=125ms, got %v", gap)
	}
}

func TestMultiSNIProfileConvergence(t *testing.T) {
	// Verify SNI-Morph dynamically converges toward distinct target SNI shapes (not Apple-specific):
	// Profile A: Cloudflare-style progressive dynamic record sizing (~1392..5500B)
	// Profile B: Nginx-style full 16406B record API endpoint
	cfProf := profiler.DefaultHTTPSProfile("cdn.cloudflare-demo.example", "cdn.cloudflare-demo.example:443")
	cfProf.BootstrapC2S = []int{92, 240, 31}
	cfProf.BootstrapS2C = []int{49, 31, 290, 1392}
	cfProf.SlowStartS2C = []int{1392, 2762, 4132}
	cfProf.S2CBuckets = []profiler.RangeBucket{
		{Min: 31, Max: 31, Weight: 0.10},
		{Min: 200, Max: 400, Weight: 0.25},
		{Min: 1350, Max: 1450, Weight: 0.65},
	}

	ngxProf := profiler.DefaultHTTPSProfile("api.nginx-demo.example", "api.nginx-demo.example:443")
	ngxProf.BootstrapC2S = []int{92, 410, 31}
	ngxProf.BootstrapS2C = []int{49, 31, 420, 16406}
	ngxProf.SlowStartS2C = []int{16406}
	ngxProf.S2CBuckets = []profiler.RangeBucket{
		{Min: 31, Max: 31, Weight: 0.05},
		{Min: 380, Max: 520, Weight: 0.15},
		{Min: 16406, Max: 16406, Weight: 0.80},
	}

	measureS2C := func(prof *profiler.SNIProfile) []int {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		var (
			mu      sync.Mutex
			s2cLens []int
		)
		obsSrv := &pipeLenRecorder{Conn: c2, onWrite: func(n int) {
			mu.Lock()
			s2cLens = append(s2cLens, n+22)
			mu.Unlock()
		}}

		scCli := shaper.NewShapedConn(c1, shaper.Config{Mode: shaper.ModeSNIAdaptive, Profile: prof, IsServer: false, DisableIdlePing: true})
		scSrv := shaper.NewShapedConn(obsSrv, shaper.Config{Mode: shaper.ModeSNIAdaptive, Profile: prof, IsServer: true, DisableIdlePing: true})
		sessCli := mux.NewSession(scCli, false)
		sessSrv := mux.NewSession(scSrv, true)
		defer sessCli.Close()
		defer sessSrv.Close()

		go func() {
			st, _, err := sessSrv.AcceptStream()
			if err != nil {
				return
			}
			defer st.Close()
			buf := make([]byte, 512)
			_, _ = st.Read(buf)
			_, _ = st.Write(make([]byte, 24*1024))
			_ = st.CloseWrite()
		}()

		st, err := sessCli.OpenStream("target.local:443")
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		_, _ = st.Write([]byte("hello"))
		got := make([]byte, 24*1024)
		_, _ = st.Read(got[:1])
		time.Sleep(40 * time.Millisecond)
		st.Close()
		_ = sessCli.Close()
		_ = sessSrv.Close()
		mu.Lock()
		out := append([]int(nil), s2cLens...)
		mu.Unlock()
		return out
	}

	cfLens := measureS2C(cfProf)
	ngxLens := measureS2C(ngxProf)
	if len(cfLens) < 4 || len(ngxLens) < 4 {
		t.Fatalf("expected >=4 S2C records for both profiles, got cf=%v ngx=%v", cfLens, ngxLens)
	}
	// Cloudflare bootstrap slot 3 is 1392 vs Nginx 16406
	if ngxLens[3] < 16000 || cfLens[3] > 2000 {
		t.Fatalf("expected profile-specific convergence (cf[3]~1392, ngx[3]~16406), got cf=%v ngx=%v", cfLens, ngxLens)
	}
}

type pipeLenRecorder struct {
	net.Conn
	onWrite func(int)
}

func (p *pipeLenRecorder) Write(b []byte) (int, error) {
	n, err := p.Conn.Write(b)
	if n > 0 && p.onWrite != nil {
		p.onWrite(n)
	}
	return n, err
}

func TestLiveEvaluationAgainstApple(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network test in -short mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rep, err := RunEvaluation(ctx, "www.apple.com:443", "www.apple.com")
	if err != nil {
		t.Fatalf("RunEvaluation failed: %v", err)
	}

	t.Log("\n" + rep.FormatMarkdown())

	if !rep.SNIMorph.IntegrityPassed {
		t.Fatalf("SNIMorph payload integrity failed")
	}
	if rep.SNIMorph.HighEntropyLeakRate > 0.0001 {
		t.Fatalf("expected 0.0%% high-entropy (539B/8K) leak rate in SNIMorph, got %.2f%%", rep.SNIMorph.HighEntropyLeakRate*100)
	}
	if rep.RawREALITY.ExactLeakRate <= rep.SNIMorph.ExactLeakRate*2 {
		t.Fatalf("expected RawREALITY leak rate (%.2f%%) >> SNIMorph (%.2f%%)",
			rep.RawREALITY.ExactLeakRate*100, rep.SNIMorph.ExactLeakRate*100)
	}
	if rep.SNIMorph.SlowUpstreamTTFB <= 0 || rep.SNIMorph.SlowUpstreamTTFB >= 90.0 {
		t.Fatalf("expected masked slow-upstream TTFB < 90ms, got %.2fms (raw=%.2fms)",
			rep.SNIMorph.SlowUpstreamTTFB, rep.RawREALITY.SlowUpstreamTTFB)
	}
	if rep.SNIMorph.MaxPostTTFBSilenceMs >= 110.0 {
		t.Fatalf("expected progressive bridge pacing max post-TTFB gap < 110ms, got %.2fms", rep.SNIMorph.MaxPostTTFBSilenceMs)
	}
	if rep.SNIMorph.KSDistanceC2S >= 0.40 || rep.SNIMorph.KSDistanceC2S >= rep.RawREALITY.KSDistanceC2S {
		t.Fatalf("expected SNIMorph C2S KS < 0.40 and < RawREALITY, got %.3f vs %.3f",
			rep.SNIMorph.KSDistanceC2S, rep.RawREALITY.KSDistanceC2S)
	}
	if rep.SNIMorph.KSDistanceS2C >= 0.35 || rep.SNIMorph.KSDistanceS2C >= rep.RawREALITY.KSDistanceS2C {
		t.Fatalf("expected SNIMorph S2C KS < 0.35 and < RawREALITY, got %.3f vs %.3f",
			rep.SNIMorph.KSDistanceS2C, rep.RawREALITY.KSDistanceS2C)
	}
	if rep.SNIMorph.C2SCount >= 68 {
		t.Fatalf("expected reduced C2S record count < 68, got %d", rep.SNIMorph.C2SCount)
	}
	if rep.SNIMorph.S2CCount > 90 {
		t.Fatalf("expected reduced S2C record count <= 90, got %d", rep.SNIMorph.S2CCount)
	}
	if rep.SNIMorph.Wasserstein1S2C >= rep.RawREALITY.Wasserstein1S2C*0.65 {
		t.Fatalf("expected SNIMorph S2C W1 < 0.65*RawREALITY, got %.1f vs %.1f",
			rep.SNIMorph.Wasserstein1S2C, rep.RawREALITY.Wasserstein1S2C)
	}
	if rep.SNIMorph.EnvExceedRate > 0 {
		t.Fatalf("expected 0.0%% envelope exceedance, got %.2f%%", rep.SNIMorph.EnvExceedRate*100)
	}
}

func TestMultiSNIEnvelopeAndSizeDecorrelation(t *testing.T) {
	t.Run("Cloudflare_1391B_Envelope", func(t *testing.T) {
		cfProf := profiler.DefaultHTTPSProfile("cdn-demo.example", "cdn-demo.example:443")
		cfProf.BootstrapC2S = []int{92, 395, 31, 137}
		cfProf.BootstrapS2C = []int{31, 334, 1391, 1391}
		cfProf.SlowStartS2C = []int{1391, 1391}
		cfProf.C2SBuckets = []profiler.RangeBucket{
			{Min: 31, Max: 31, Weight: 0.2},
			{Min: 92, Max: 140, Weight: 0.3},
			{Min: 380, Max: 420, Weight: 0.5},
		}
		cfProf.S2CBuckets = []profiler.RangeBucket{
			{Min: 31, Max: 31, Weight: 0.08},
			{Min: 334, Max: 334, Weight: 0.12},
			{Min: 1391, Max: 1391, Weight: 0.80},
		}

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		var (
			mu      sync.Mutex
			s2cLens []int
			c2sLens []int
		)
		obsCli := &pipeLenRecorder{Conn: c1, onWrite: func(n int) {
			mu.Lock()
			c2sLens = append(c2sLens, n+22)
			mu.Unlock()
		}}
		obsSrv := &pipeLenRecorder{Conn: c2, onWrite: func(n int) {
			mu.Lock()
			s2cLens = append(s2cLens, n+22)
			mu.Unlock()
		}}

		scCli := shaper.NewShapedConn(obsCli, shaper.Config{Mode: shaper.ModeSNIAdaptive, Profile: cfProf, IsServer: false, DisableIdlePing: true})
		scSrv := shaper.NewShapedConn(obsSrv, shaper.Config{Mode: shaper.ModeSNIAdaptive, Profile: cfProf, IsServer: true, DisableIdlePing: true})
		sessCli := mux.NewSession(scCli, false)
		sessSrv := mux.NewSession(scSrv, true)
		defer sessCli.Close()
		defer sessSrv.Close()

		payload := make([]byte, 64*1024)
		for i := range payload {
			payload[i] = byte(i*31 + 7)
		}

		go func() {
			st, _, err := sessSrv.AcceptStream()
			if err != nil {
				return
			}
			defer st.Close()
			buf := make([]byte, 16)
			_, _ = st.Read(buf[:4])
			_, _ = st.Write(payload)
			_ = st.CloseWrite()
		}()

		st, err := sessCli.OpenStream("cf.test:443")
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		_, _ = st.Write([]byte("GET "))
		got, err := io.ReadAll(st)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if sha256.Sum256(got) != sha256.Sum256(payload) {
			t.Fatalf("64KiB bulk payload mismatch")
		}
		_ = st.Close()
		_ = sessCli.Close()
		_ = sessSrv.Close()

		mu.Lock()
		s2cCopy := append([]int(nil), s2cLens...)
		c2sCopy := append([]int(nil), c2sLens...)
		mu.Unlock()

		if rate := OutOfEnvelopeRate(s2cCopy, 23, 1391); rate != 0 {
			t.Fatalf("Cloudflare S2C exceeded 1391B envelope (rate=%.2f%%): %v", rate*100, s2cCopy)
		}
		if rate := OutOfEnvelopeRate(c2sCopy, 23, 1391); rate != 0 {
			t.Fatalf("Cloudflare C2S exceeded 1391B envelope (rate=%.2f%%): %v", rate*100, c2sCopy)
		}
	})

	t.Run("SSH_SmallPacket_Decorrelation", func(t *testing.T) {
		prof := profiler.DefaultAppleProfile()
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		var (
			mu      sync.Mutex
			s2cLens []int
		)
		obsSrv := &pipeLenRecorder{Conn: c2, onWrite: func(n int) {
			mu.Lock()
			s2cLens = append(s2cLens, n+22)
			mu.Unlock()
		}}

		scCli := shaper.NewShapedConn(c1, shaper.Config{Mode: shaper.ModeSNIAdaptive, Profile: prof, IsServer: false, DisableIdlePing: true})
		scSrv := shaper.NewShapedConn(obsSrv, shaper.Config{Mode: shaper.ModeSNIAdaptive, Profile: prof, IsServer: true, DisableIdlePing: true})
		sessCli := mux.NewSession(scCli, false)
		sessSrv := mux.NewSession(scSrv, true)
		defer sessCli.Close()
		defer sessSrv.Close()

		go func() {
			st, _, err := sessSrv.AcceptStream()
			if err != nil {
				return
			}
			defer st.Close()
			buf := make([]byte, 512)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					if _, werr := st.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()

		st, err := sessCli.OpenStream("ssh.test:22")
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		defer st.Close()

		// Exhaust initial bootstrap slots first.
		for i := 0; i < 6; i++ {
			msg := bytes.Repeat([]byte{'B'}, 40)
			if _, err := st.Write(msg); err != nil {
				t.Fatalf("warmup write %d: %v", i, err)
			}
			resp := make([]byte, len(msg))
			if _, err := io.ReadFull(st, resp); err != nil {
				t.Fatalf("warmup read %d: %v", i, err)
			}
		}

		mu.Lock()
		baseIdx := len(s2cLens)
		mu.Unlock()

		pattern := []int{36, 52, 68}
		var innerSizes []int
		var pairedOuter []int
		for i := 0; i < 30; i++ {
			sz := pattern[i%len(pattern)]
			msg := bytes.Repeat([]byte{byte('a' + i%26)}, sz)
			mu.Lock()
			before := len(s2cLens)
			mu.Unlock()
			if _, err := st.Write(msg); err != nil {
				t.Fatalf("ssh write %d: %v", i, err)
			}
			resp := make([]byte, sz)
			if _, err := io.ReadFull(st, resp); err != nil {
				t.Fatalf("ssh read %d: %v", i, err)
			}
			time.Sleep(5 * time.Millisecond)
			mu.Lock()
			if len(s2cLens) > before {
				innerSizes = append(innerSizes, sz)
				pairedOuter = append(pairedOuter, s2cLens[before])
			}
			mu.Unlock()
		}

		_ = st.Close()
		_ = sessCli.Close()
		_ = sessSrv.Close()

		mu.Lock()
		tailS2C := append([]int(nil), s2cLens[baseIdx:]...)
		mu.Unlock()

		corr := SizeCorrelation(innerSizes, pairedOuter)
		if corr >= 0.45 {
			t.Fatalf("linear size correlation too high (r=%.3f >= 0.45); paired inner=%v outer=%v", corr, innerSizes[:8], pairedOuter[:8])
		}
		constOffsets := 0
		for i := 1; i < len(innerSizes); i++ {
			if pairedOuter[i]-innerSizes[i] == pairedOuter[i-1]-innerSizes[i-1] &&
				pairedOuter[i]-innerSizes[i] <= 48 {
				constOffsets++
			}
		}
		if constOffsets >= 3 {
			t.Fatalf("detected constant-offset length leakage (%d pairs), outer=%v", constOffsets, tailS2C)
		}
		t.Logf("SSH 30-write decorrelation passed: |r|=%.3f, sample S2C=%v", corr, firstN(tailS2C, 10))
	})
}
