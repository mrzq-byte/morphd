package profiler

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
)

// RangeBucket represents an inclusive range [Min, Max] of outer TLS record wire lengths
// with an empirical sampling weight.
type RangeBucket struct {
	Min    int     `json:"min"`
	Max    int     `json:"max"`
	Weight float64 `json:"weight"`
}

// AliasSampler implements Vose's Alias Method for O(1) weighted bucket sampling,
// combined with HKDF-seeded weight jitter (inspired by obfs4's probdist.WeightedDist)
// so different deployments or sessions do not share an identical static distribution.
type AliasSampler struct {
	buckets     []RangeBucket
	weights     []float64
	totalWeight float64
	prob        []float64
	alias       []int
	rng         *rand.Rand
}

// NewAliasSampler constructs an O(1) alias sampler over buckets.
// Exact control-frame buckets (Min == Max <= 64, e.g. 31/35/39B) keep their exact boundaries,
// while data buckets receive slight seeded boundary micro-shifts and multiplicative weight jitter.
func NewAliasSampler(buckets []RangeBucket, seed []byte, jitter float64) *AliasSampler {
	if len(buckets) == 0 {
		buckets = []RangeBucket{{Min: 16406, Max: 16406, Weight: 1.0}}
	}
	rng := seededRNG(seed, "sni-morph-alias")

	adj := make([]RangeBucket, len(buckets))
	copy(adj, buckets)

	weights := make([]float64, len(adj))
	total := 0.0
	for i := range adj {
		w := adj[i].Weight
		if w <= 0 {
			w = 1e-6
		}
		if jitter > 0 {
			scale := 1.0 + jitter*(2.0*rng.Float64()-1.0)
			if scale < 0.1 {
				scale = 0.1
			}
			w *= scale
			// Micro-shift non-control bucket bounds slightly while preserving validity.
			if adj[i].Max > adj[i].Min && adj[i].Min > 64 {
				span := adj[i].Max - adj[i].Min
				shiftMax := span / 8
				if shiftMax > 16 {
					shiftMax = 16
				}
				if shiftMax > 0 {
					delta := rng.IntN(2*shiftMax+1) - shiftMax
					newMin := adj[i].Min + delta
					newMax := adj[i].Max + delta
					if newMin >= 23 && newMax <= 16406 && newMin <= newMax {
						adj[i].Min = newMin
						adj[i].Max = newMax
					}
				}
			}
		}
		weights[i] = w
		total += w
	}

	n := len(adj)
	prob := make([]float64, n)
	alias := make([]int, n)
	scaled := make([]float64, n)
	var small, large []int

	for i, w := range weights {
		scaled[i] = w * float64(n) / total
		if scaled[i] < 1.0 {
			small = append(small, i)
		} else {
			large = append(large, i)
		}
	}

	for len(small) > 0 && len(large) > 0 {
		l := small[len(small)-1]
		small = small[:len(small)-1]
		g := large[len(large)-1]
		large = large[:len(large)-1]

		prob[l] = scaled[l]
		alias[l] = g
		scaled[g] = (scaled[g] + scaled[l]) - 1.0
		if scaled[g] < 1.0 {
			small = append(small, g)
		} else {
			large = append(large, g)
		}
	}
	for _, g := range large {
		prob[g] = 1.0
	}
	for _, l := range small {
		prob[l] = 1.0
	}

	return &AliasSampler{
		buckets:     adj,
		weights:     weights,
		totalWeight: total,
		prob:        prob,
		alias:       alias,
		rng:         rng,
	}
}

// Sample returns an outer TLS record wire length sampled from the weighted buckets.
func (s *AliasSampler) Sample() int {
	b := s.sampleBucket()
	if b.Max <= b.Min {
		return b.Min
	}
	return b.Min + s.rng.IntN(b.Max-b.Min+1)
}

// MaxVal returns the largest upper bound across all sampler buckets, clamped to [23, 16406].
func (s *AliasSampler) MaxVal() int {
	maxV := 23
	for _, b := range s.buckets {
		if b.Max > maxV {
			maxV = b.Max
		}
	}
	if maxV > 16406 {
		maxV = 16406
	}
	return maxV
}

// BucketCount returns the number of buckets in the sampler.
func (s *AliasSampler) BucketCount() int {
	return len(s.buckets)
}

// BucketIndexFor returns the index of the bucket containing wireLen,
// or the nearest bucket by center distance if none strictly contains it.
func (s *AliasSampler) BucketIndexFor(wireLen int) int {
	if len(s.buckets) == 0 {
		return 0
	}
	for i, b := range s.buckets {
		if wireLen >= b.Min && wireLen <= b.Max {
			return i
		}
	}
	bestIdx := 0
	bestDist := 1 << 30
	for i, b := range s.buckets {
		center := (b.Min + b.Max) / 2
		d := center - wireLen
		if d < 0 {
			d = -d
		}
		if d < bestDist {
			bestDist = d
			bestIdx = i
		}
	}
	return bestIdx
}

// SampleRange samples a wire length within [minWireLen, maxWireLen] from qualifying buckets
// weighted by each bucket's empirical weight multiplied by its intersection overlap ratio.
// Returns (0, false) if no bucket intersects [minWireLen, maxWireLen].
func (s *AliasSampler) SampleRange(minWireLen, maxWireLen int) (int, bool) {
	v, _, ok := s.SampleRangeWithDeficit(minWireLen, maxWireLen, nil, 0)
	return v, ok
}

// SampleRangeWithDeficit samples within [minWireLen, maxWireLen] using overlap-weighted
// bucket probabilities modulated by each bucket's empirical CDF deficit (targetShare - actualShare)
// so short traces converge rapidly toward the target SNI's overall record distribution.
func (s *AliasSampler) SampleRangeWithDeficit(minWireLen, maxWireLen int, emittedCounts []int, totalEmitted int) (val int, bucketIdx int, ok bool) {
	if maxWireLen < minWireLen {
		return 0, 0, false
	}
	useDeficit := totalEmitted >= 4 && len(emittedCounts) == len(s.buckets) && s.totalWeight > 0

	type candidate struct {
		idx  int
		effW float64
		lo   int
		hi   int
	}
	var eligible []candidate
	total := 0.0
	for i, b := range s.buckets {
		if b.Max < minWireLen || b.Min > maxWireLen {
			continue
		}
		lo := b.Min
		if lo < minWireLen {
			lo = minWireLen
		}
		hi := b.Max
		if hi > maxWireLen {
			hi = maxWireLen
		}
		span := b.Max - b.Min + 1
		if span < 1 {
			span = 1
		}
		overlap := float64(hi-lo+1) / float64(span)
		w := b.Weight
		if i < len(s.weights) && s.weights[i] > 0 {
			w = s.weights[i]
		}
		w *= overlap
		if useDeficit {
			targetShare := s.weights[i] / s.totalWeight
			actualShare := float64(emittedCounts[i]) / float64(totalEmitted)
			mult := 1.0 + 2.5*(targetShare-actualShare)
			if mult < 0.15 {
				mult = 0.15
			} else if mult > 3.5 {
				mult = 3.5
			}
			w *= mult
		}
		if w <= 0 {
			w = 1e-9
		}
		eligible = append(eligible, candidate{idx: i, effW: w, lo: lo, hi: hi})
		total += w
	}
	if len(eligible) == 0 {
		return 0, 0, false
	}
	r := s.rng.Float64() * total
	acc := 0.0
	chosen := eligible[len(eligible)-1]
	for _, c := range eligible {
		acc += c.effW
		if acc >= r {
			chosen = c
			break
		}
	}
	if chosen.hi <= chosen.lo {
		return chosen.lo, chosen.idx, true
	}
	return chosen.lo + s.rng.IntN(chosen.hi-chosen.lo+1), chosen.idx, true
}

// SampleAtLeast samples a wire length >= minWireLen from qualifying buckets weighted
// by each bucket's empirical weight multiplied by its valid overlap ratio above minWireLen
// (preventing artificial pileup at clipped bucket edges).
func (s *AliasSampler) SampleAtLeast(minWireLen int) int {
	if minWireLen > 16406 {
		return 16406
	}
	if v, ok := s.SampleRange(minWireLen, 16406); ok {
		return v
	}
	return minWireLen
}

func (s *AliasSampler) sampleBucket() RangeBucket {
	n := len(s.buckets)
	col := s.rng.IntN(n)
	if s.rng.Float64() < s.prob[col] {
		return s.buckets[col]
	}
	return s.buckets[s.alias[col]]
}

// seededRNG derives a deterministic ChaCha8 PRNG from seed and domain separation info.
func seededRNG(seed []byte, info string) *rand.Rand {
	if len(seed) == 0 {
		seed = []byte("default-sni-morph-seed-material!")
	}
	okm, err := hkdf.Key(sha256.New, seed, nil, info, 32)
	if err != nil {
		// Fallback to SHA-256 hash if HKDF errors (cannot happen with 32 bytes).
		h := sha256.Sum256(append(append([]byte{}, seed...), info...))
		return rand.New(rand.NewChaCha8(h))
	}
	var key [32]byte
	copy(key[:], okm)
	_ = binary.BigEndian
	return rand.New(rand.NewChaCha8(key))
}
