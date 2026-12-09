package profiler

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestAliasSamplerSeededReproducibilityAndBounds(t *testing.T) {
	prof := DefaultAppleProfile()
	seedA := []byte("session-seed-alpha")
	seedB := []byte("session-seed-beta!")

	s1 := NewAliasSampler(prof.S2CBuckets, seedA, 0.15)
	s2 := NewAliasSampler(prof.S2CBuckets, seedA, 0.15)
	s3 := NewAliasSampler(prof.S2CBuckets, seedB, 0.15)

	diffAB := 0
	for i := 0; i < 1000; i++ {
		v1 := s1.Sample()
		v2 := s2.Sample()
		v3 := s3.Sample()
		if v1 != v2 {
			t.Fatalf("same seed diverged at step %d: %d vs %d", i, v1, v2)
		}
		if v1 < 23 || v1 > 16406 {
			t.Fatalf("out of TLS wire range: %d", v1)
		}
		if v1 != v3 {
			diffAB++
		}
	}
	if diffAB == 0 {
		t.Fatalf("expected different seeds to yield distinct sample trajectories")
	}

	for _, minLen := range []int{23, 120, 539, 8214, 16406} {
		got := s1.SampleAtLeast(minLen)
		if got < minLen || got > 16406 {
			t.Fatalf("SampleAtLeast(%d) returned %d", minLen, got)
		}
	}
}

func TestAliasSamplerSampleAtLeastOverlapWeighting(t *testing.T) {
	buckets := []RangeBucket{
		{Min: 100, Max: 1000, Weight: 0.90},
		{Min: 1001, Max: 2000, Weight: 0.10},
	}
	s := NewAliasSampler(buckets, []byte("overlap-seed"), 0)
	upperCount := 0
	const draws = 2000
	for i := 0; i < draws; i++ {
		if s.SampleAtLeast(990) > 1000 {
			upperCount++
		}
	}
	// True conditional mass above 990: 0.90*(11/901)=0.011 vs 0.10*1.0=0.10 => ~90% in [1001..2000].
	if upperCount < draws*75/100 {
		t.Fatalf("expected >=75%% draws in [1001..2000] via overlap weighting, got %d/%d", upperCount, draws)
	}
}

func TestAliasSamplerSampleRangeAndMaxVal(t *testing.T) {
	buckets := []RangeBucket{
		{Min: 31, Max: 31, Weight: 0.2},
		{Min: 300, Max: 500, Weight: 0.4},
		{Min: 1200, Max: 1391, Weight: 0.4},
	}
	s := NewAliasSampler(buckets, []byte("range-seed"), 0)
	if got := s.MaxVal(); got != 1391 {
		t.Fatalf("MaxVal() = %d, want 1391", got)
	}
	for i := 0; i < 500; i++ {
		v, ok := s.SampleRange(250, 1300)
		if !ok {
			t.Fatalf("expected SampleRange(250, 1300) to succeed")
		}
		if v < 250 || v > 1300 {
			t.Fatalf("SampleRange(250, 1300) returned out-of-range %d", v)
		}
	}
	if _, ok := s.SampleRange(600, 900); ok {
		t.Fatalf("expected SampleRange(600, 900) to return false when no bucket intersects")
	}
}

func TestProfileJSONRoundTrip(t *testing.T) {
	prof := DefaultAppleProfile()
	p := filepath.Join(t.TempDir(), "apple_profile.json")
	if err := prof.SaveJSON(p); err != nil {
		t.Fatalf("SaveJSON: %v", err)
	}
	loaded, err := LoadProfileJSON(p)
	if err != nil {
		t.Fatalf("LoadProfileJSON: %v", err)
	}
	if loaded.ServerName != prof.ServerName || loaded.ALPN != "h2" {
		t.Fatalf("loaded profile mismatch: %+v", loaded)
	}
}

func TestProbeAppleSNILive(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network test in -short mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	prof, err := ProbeSNI(ctx, "www.apple.com:443", "www.apple.com", 2)
	if err != nil {
		t.Fatalf("ProbeSNI failed: %v", err)
	}
	if prof.ALPN != "h2" {
		t.Fatalf("expected ALPN h2, got %q", prof.ALPN)
	}
	if len(prof.BootstrapC2S) == 0 || len(prof.BootstrapS2C) == 0 {
		t.Fatalf("empty bootstrap sequences: c2s=%v s2c=%v", prof.BootstrapC2S, prof.BootstrapS2C)
	}
	if len(prof.RawRefC2S) == 0 || len(prof.RawRefS2C) == 0 {
		t.Fatalf("empty raw records captured")
	}
	t.Logf("Probed www.apple.com: tickets=%v c2s=%d s2c=%d ttfb=%+v bootC2S=%v bootS2C=%v ctrl=%v hdr=%v",
		prof.PostHandshakeTickets, len(prof.RawRefC2S), len(prof.RawRefS2C), prof.TTFBMs, prof.BootstrapC2S, prof.BootstrapS2C, prof.ControlC2SSizes, prof.HeaderS2CSizes)
}
