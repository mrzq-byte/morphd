package eval

import (
	"math"
	"sort"

	"github.com/mrzq-byte/morphd/pkg/wiretap"
)

// KSDistance computes the two-sample Kolmogorov-Smirnov statistic sup_x |F_A(x) - F_B(x)| in [0, 1].
func KSDistance(sampleA, sampleB []int) float64 {
	if len(sampleA) == 0 || len(sampleB) == 0 {
		return 1.0
	}
	a := append([]int(nil), sampleA...)
	b := append([]int(nil), sampleB...)
	sort.Ints(a)
	sort.Ints(b)

	nA := float64(len(a))
	nB := float64(len(b))
	i, j := 0, 0
	maxDiff := 0.0

	for i < len(a) && j < len(b) {
		va := a[i]
		vb := b[j]
		val := va
		if vb < val {
			val = vb
		}
		for i < len(a) && a[i] == val {
			i++
		}
		for j < len(b) && b[j] == val {
			j++
		}
		diff := math.Abs(float64(i)/nA - float64(j)/nB)
		if diff > maxDiff {
			maxDiff = diff
		}
	}
	return maxDiff
}

// Wasserstein1 computes the exact 1D Earth Mover's Distance (W1) between two empirical
// integer sample distributions by integrating |F_A(x) - F_B(x)| over x.
func Wasserstein1(sampleA, sampleB []int) float64 {
	if len(sampleA) == 0 || len(sampleB) == 0 {
		return math.Inf(1)
	}
	a := append([]int(nil), sampleA...)
	b := append([]int(nil), sampleB...)
	sort.Ints(a)
	sort.Ints(b)

	nA := float64(len(a))
	nB := float64(len(b))
	i, j := 0, 0
	cdfA, cdfB := 0.0, 0.0

	prevX := a[0]
	if b[0] < prevX {
		prevX = b[0]
	}

	area := 0.0
	for i < len(a) || j < len(b) {
		nextX := math.MaxInt
		if i < len(a) && a[i] < nextX {
			nextX = a[i]
		}
		if j < len(b) && b[j] < nextX {
			nextX = b[j]
		}
		if nextX > prevX {
			area += math.Abs(cdfA-cdfB) * float64(nextX-prevX)
			prevX = nextX
		}
		for i < len(a) && a[i] == nextX {
			i++
		}
		for j < len(b) && b[j] == nextX {
			j++
		}
		cdfA = float64(i) / nA
		cdfB = float64(j) / nB
	}
	return area
}

// FirstFlightMAE computes the Mean Absolute Error between the first k record wire lengths
// of traceA and traceB. Missing entries are penalized by the other sequence's value.
func FirstFlightMAE(traceA, traceB []int, k int) float64 {
	if k <= 0 {
		return 0
	}
	sum := 0.0
	count := 0
	for i := 0; i < k; i++ {
		if i >= len(traceA) && i >= len(traceB) {
			break
		}
		var va, vb int
		if i < len(traceA) {
			va = traceA[i]
		}
		if i < len(traceB) {
			vb = traceB[i]
		}
		sum += math.Abs(float64(va - vb))
		count++
	}
	if count == 0 {
		return 0
	}
	return sum / float64(count)
}

// ExactLeakRate returns the fraction (0..1) of wireLens matching any value in forbiddenExactLens.
func ExactLeakRate(wireLens []int, forbiddenExactLens []int) float64 {
	if len(wireLens) == 0 || len(forbiddenExactLens) == 0 {
		return 0
	}
	forbid := make(map[int]bool, len(forbiddenExactLens))
	for _, f := range forbiddenExactLens {
		forbid[f] = true
	}
	hits := 0
	for _, w := range wireLens {
		if forbid[w] {
			hits++
		}
	}
	return float64(hits) / float64(len(wireLens))
}

// ObservedTTFBMs measures the milliseconds between the first post-handshake C2S request
// record (>= 100B if present, otherwise first C2S) and the first subsequent S2C record >= 100B
// (skipping up to skipTickets post-handshake TLS 1.3 NewSessionTicket records).
func ObservedTTFBMs(events []wiretap.RecordEvent, skipTickets int) float64 {
	filtered := filterAfterTickets(events, skipTickets)
	var reqAt int64
	var hasReq bool
	for _, ev := range filtered {
		if ev.Dir == wiretap.DirC2S && !hasReq && ev.WireLen >= 100 {
			reqAt = ev.RelNs
			hasReq = true
			continue
		}
		if hasReq && ev.Dir == wiretap.DirS2C && ev.WireLen >= 100 {
			return float64(ev.RelNs-reqAt) / 1e6
		}
	}
	// Fallback: any C2S to any S2C >= 100B
	hasReq = false
	for _, ev := range filtered {
		if ev.Dir == wiretap.DirC2S && !hasReq {
			reqAt = ev.RelNs
			hasReq = true
			continue
		}
		if hasReq && ev.Dir == wiretap.DirS2C && ev.WireLen >= 100 {
			return float64(ev.RelNs-reqAt) / 1e6
		}
	}
	return -1
}

// TurnAlternationRate computes the fraction of consecutive record pairs that switch
// direction (C2S <-> S2C). Raw 1:1 interactive tunnels exhibit ~0.95+ alternation,
// whereas real HTTPS/H2 flows exhibit burstier same-direction runs (~0.25-0.65).
func TurnAlternationRate(events []wiretap.RecordEvent) float64 {
	if len(events) < 2 {
		return 0
	}
	flips := 0
	for i := 1; i < len(events); i++ {
		if events[i].Dir != events[i-1].Dir {
			flips++
		}
	}
	return float64(flips) / float64(len(events)-1)
}

// MaxPostTTFBSilenceMs measures the largest S2C inter-record gap (ms) after the
// first S2C response record (>= 100B) arrives, catching two-stage "fake header then stall" gaps.
func MaxPostTTFBSilenceMs(events []wiretap.RecordEvent, skipTickets int) float64 {
	filtered := filterAfterTickets(events, skipTickets)
	var prevS2CNs int64
	started := false
	maxGapMs := 0.0
	for _, ev := range filtered {
		if ev.Dir != wiretap.DirS2C {
			continue
		}
		if !started {
			if ev.WireLen >= 100 {
				started = true
				prevS2CNs = ev.RelNs
			}
			continue
		}
		gapMs := float64(ev.RelNs-prevS2CNs) / 1e6
		if gapMs > maxGapMs {
			maxGapMs = gapMs
		}
		prevS2CNs = ev.RelNs
	}
	return maxGapMs
}

func filterAfterTickets(events []wiretap.RecordEvent, skipTickets int) []wiretap.RecordEvent {
	if skipTickets <= 0 {
		return events
	}
	skipped := 0
	var out []wiretap.RecordEvent
	for _, ev := range events {
		if ev.Dir == wiretap.DirS2C && skipped < skipTickets && len(out) == 0 {
			skipped++
			continue
		}
		out = append(out, ev)
	}
	return out
}

// SizeCorrelation computes the absolute Pearson correlation |r| in [0, 1] between
// paired inner write sizes and outer TLS wire lengths. Values near 1.0 indicate
// linear 1:1 length leakage; shaped traffic decorrelates this toward < 0.4.
func SizeCorrelation(xs, ys []int) float64 {
	n := len(xs)
	if len(ys) < n {
		n = len(ys)
	}
	if n < 3 {
		return 0
	}
	var sumX, sumY float64
	for i := 0; i < n; i++ {
		sumX += float64(xs[i])
		sumY += float64(ys[i])
	}
	meanX := sumX / float64(n)
	meanY := sumY / float64(n)
	var num, denX, denY float64
	for i := 0; i < n; i++ {
		dx := float64(xs[i]) - meanX
		dy := float64(ys[i]) - meanY
		num += dx * dy
		denX += dx * dx
		denY += dy * dy
	}
	if denX <= 0 || denY <= 0 {
		return 0
	}
	r := math.Abs(num / math.Sqrt(denX*denY))
	if r > 1 {
		return 1
	}
	return r
}

// OutOfEnvelopeRate returns the fraction (0..1) of wire lengths outside [minWire, maxWire].
func OutOfEnvelopeRate(samples []int, minWire, maxWire int) float64 {
	if len(samples) == 0 {
		return 0
	}
	outside := 0
	for _, s := range samples {
		if s < minWire || s > maxWire {
			outside++
		}
	}
	return float64(outside) / float64(len(samples))
}
