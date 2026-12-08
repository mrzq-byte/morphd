package profiler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	utls "github.com/xtls/utls"

	"github.com/mrzq-byte/morphd/pkg/wiretap"
)

var assetOrLinkRe = regexp.MustCompile(`(?:href|src)="(/[^"#? ]{1,120})"`)

// ProbeSNI connects to dest using uTLS (HelloChrome_Auto) with the given SNI,
// captures real TLS 1.3 outer record lengths and timing, and synthesizes a live SNIProfile.
func ProbeSNI(ctx context.Context, dest, sni string, rounds int) (*SNIProfile, error) {
	if rounds <= 0 {
		rounds = 3
	}
	if sni == "" {
		host, _, err := net.SplitHostPort(dest)
		if err != nil {
			sni = dest
		} else {
			sni = host
		}
	}

	tickets, alpn, cipherSuite, err := probeTickets(ctx, dest, sni)
	if err != nil {
		return nil, fmt.Errorf("profiler: ticket probe failed: %w", err)
	}

	var (
		allC2S      []int
		allS2C      []int
		ttfbSamples []float64
		burstGaps   []float64
		firstC2SFlt []int
		firstS2CFlt []int
		slowStart   []int
		s2cDataCnt  int
		c2sCtrlCnt  int
		turnFlips   int
		turnPairs   int
	)

	for r := 0; r < rounds; r++ {
		roundC2S, roundS2C, roundEvents, roundALPN, roundCS, err := runSingleBrowseRound(ctx, dest, sni, len(tickets))
		if err != nil {
			if r == 0 && len(allS2C) == 0 {
				return nil, fmt.Errorf("profiler: browse round %d failed: %w", r, err)
			}
			continue
		}
		if roundALPN != "" {
			alpn = roundALPN
		}
		if roundCS != 0 {
			cipherSuite = roundCS
		}
		allC2S = append(allC2S, roundC2S...)
		allS2C = append(allS2C, roundS2C...)

		if len(firstC2SFlt) == 0 && len(roundC2S) > 0 {
			limit := 5
			if len(roundC2S) < limit {
				limit = len(roundC2S)
			}
			firstC2SFlt = append(firstC2SFlt, roundC2S[:limit]...)
		}
		if len(firstS2CFlt) == 0 && len(roundS2C) > 0 {
			limit := 5
			if len(roundS2C) < limit {
				limit = len(roundS2C)
			}
			firstS2CFlt = append(firstS2CFlt, roundS2C[:limit]...)
		}
		if len(slowStart) == 0 {
			slowStart = extractSlowStart(roundS2C)
		}

		// Measure TTFB (time from first meaningful C2S request record to first S2C response record > 100B,
		// or first S2C record if none > 100B).
		var reqAt time.Time
		var respAt time.Time
		for _, ev := range roundEvents {
			if ev.Dir == wiretap.DirC2S && ev.WireLen >= 100 && reqAt.IsZero() {
				reqAt = ev.At
			}
			if !reqAt.IsZero() && ev.Dir == wiretap.DirS2C && ev.WireLen >= 100 {
				respAt = ev.At
				break
			}
		}
		if !reqAt.IsZero() && !respAt.IsZero() && respAt.After(reqAt) {
			ttfbSamples = append(ttfbSamples, float64(respAt.Sub(reqAt).Microseconds())/1000.0)
		}

		// Intra-burst S2C IAT, turn alternation, and down/up control ratio
		var prevS2C time.Time
		for i, ev := range roundEvents {
			if i > 0 {
				turnPairs++
				if ev.Dir != roundEvents[i-1].Dir {
					turnFlips++
				}
			}
			if ev.Dir == wiretap.DirS2C {
				if !prevS2C.IsZero() {
					dtMs := float64(ev.At.Sub(prevS2C).Microseconds()) / 1000.0
					if dtMs >= 0.01 && dtMs < 80.0 {
						burstGaps = append(burstGaps, dtMs)
					}
				}
				prevS2C = ev.At
				if ev.WireLen > 100 {
					s2cDataCnt++
				}
			} else if ev.WireLen <= 64 {
				c2sCtrlCnt++
			}
		}
	}

	if len(allC2S) == 0 || len(allS2C) == 0 {
		return nil, errors.New("profiler: no application data records captured")
	}

	prof := DefaultHTTPSProfile(sni, dest)
	if alpn != "" {
		prof.ALPN = alpn
	}
	if cipherSuite != 0 {
		prof.CipherSuite = cipherSuite
	}
	prof.ProbedAt = time.Now().UTC()
	prof.PostHandshakeTickets = tickets
	if len(firstC2SFlt) > 0 {
		prof.BootstrapC2S = firstC2SFlt
	}
	if len(firstS2CFlt) > 0 {
		prof.BootstrapS2C = firstS2CFlt
	}
	if len(slowStart) >= 2 {
		prof.SlowStartS2C = slowStart
	}
	prof.C2SBuckets = buildBuckets(allC2S)
	prof.S2CBuckets = buildBuckets(allS2C)
	if ctrl := extractSizesInRange(allC2S, 23, 64); len(ctrl) > 0 {
		prof.ControlC2SSizes = ctrl
	}
	if hdrs := extractSizesInRange(allS2C, 120, 700); len(hdrs) > 0 {
		prof.HeaderS2CSizes = hdrs
	}
	if len(ttfbSamples) > 0 {
		prof.TTFBMs = computeQuantiles(ttfbSamples)
	}
	if len(burstGaps) > 0 {
		prof.BurstGapMs = computeQuantiles(burstGaps)
	}
	if c2sCtrlCnt > 0 && s2cDataCnt > 0 {
		ratio := float64(s2cDataCnt) / float64(c2sCtrlCnt)
		if ratio < 2.0 {
			ratio = 2.0
		}
		if ratio > 24.0 {
			ratio = 24.0
		}
		prof.DownUpRatio = math.Round(ratio*10) / 10
	}
	prof.RawRefC2S = allC2S
	prof.RawRefS2C = allS2C
	if turnPairs > 0 {
		prof.RefTurnAlternation = math.Round((float64(turnFlips)/float64(turnPairs))*1000) / 1000
	}
	return prof, nil
}

func probeTickets(ctx context.Context, dest, sni string) ([]int, string, uint16, error) {
	dialer := &net.Dialer{Timeout: 18 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", dest)
	if err != nil {
		return nil, "", 0, err
	}
	defer raw.Close()

	rec := wiretap.NewRecorder()
	tap := wiretap.NewClientTapConn(raw, rec)
	uConn := utls.UClient(tap, &utls.Config{
		ServerName: sni,
		NextProtos: []string{"h2", "http/1.1"},
	}, utls.HelloChrome_Auto)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, "", 0, err
	}
	rec.MarkAppStart()

	_ = uConn.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
	buf := make([]byte, 2048)
	_, _ = uConn.Read(buf)

	state := uConn.ConnectionState()
	tickets := rec.AppDataWireLengths(wiretap.DirS2C)
	return tickets, state.NegotiatedProtocol, state.CipherSuite, nil
}

func runSingleBrowseRound(ctx context.Context, dest, sni string, skipTickets int) (c2s, s2c []int, events []wiretap.RecordEvent, alpn string, cs uint16, err error) {
	dialer := &net.Dialer{Timeout: 18 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", dest)
	if err != nil {
		return nil, nil, nil, "", 0, err
	}
	defer raw.Close()

	rec := wiretap.NewRecorder()
	tap := wiretap.NewClientTapConn(raw, rec)
	uConn := utls.UClient(tap, &utls.Config{
		ServerName:                  sni,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
	}, utls.HelloChrome_Auto)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, nil, nil, "", 0, err
	}
	rec.MarkAppStart()
	state := uConn.ConnectionState()
	alpn = state.NegotiatedProtocol
	cs = state.CipherSuite

	if alpn == "h2" {
		if err := runChromeH2Session(ctx, uConn, sni); err != nil {
			return nil, nil, nil, alpn, cs, err
		}
		events = rec.AppDataEventsSkipTickets(skipTickets)
		for _, ev := range events {
			if ev.Dir == wiretap.DirC2S {
				c2s = append(c2s, ev.WireLen)
			} else {
				s2c = append(s2c, ev.WireLen)
			}
		}
		return c2s, s2c, events, alpn, cs, nil
	}

	var once sync.Once
	rt := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var picked net.Conn
			once.Do(func() { picked = uConn })
			if picked == nil {
				return nil, errors.New("single conn exhausted")
			}
			return picked, nil
		},
	}

	client := &http.Client{
		Transport: rt,
		Timeout:   8 * time.Second,
	}

	paths := []string{"/"}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+sni+"/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, nil, alpn, cs, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	resp.Body.Close()

	// Discover up to 3 additional same-origin paths to drive realistic HTTP/1.1 bursts.
	seen := map[string]bool{"/": true}
	for _, m := range assetOrLinkRe.FindAllSubmatch(body, -1) {
		p := string(m[1])
		if !seen[p] && !strings.HasPrefix(p, "//") {
			seen[p] = true
			paths = append(paths, p)
			if len(paths) >= 4 {
				break
			}
		}
	}
	for _, fallback := range []string{"/favicon.ico", "/robots.txt"} {
		if len(paths) >= 3 {
			break
		}
		if !seen[fallback] {
			seen[fallback] = true
			paths = append(paths, fallback)
		}
	}

	for _, p := range paths[1:] {
		r2, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+sni+p, nil)
		if err != nil {
			continue
		}
		r2.Header.Set("User-Agent", req.Header.Get("User-Agent"))
		r2.Header.Set("Referer", "https://"+sni+"/")
		rsp, err := client.Do(r2)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(rsp.Body, 512*1024))
		rsp.Body.Close()
	}
	time.Sleep(50 * time.Millisecond)

	events = rec.AppDataEventsSkipTickets(skipTickets)
	for _, ev := range events {
		if ev.Dir == wiretap.DirC2S {
			c2s = append(c2s, ev.WireLen)
		} else {
			s2c = append(s2c, ev.WireLen)
		}
	}
	return c2s, s2c, events, alpn, cs, nil
}

func extractSlowStart(s2c []int) []int {
	var ramp []int
	last := 0
	for _, l := range s2c {
		if l < 300 {
			continue
		}
		if l >= last {
			ramp = append(ramp, l)
			last = l
			if len(ramp) >= 6 || l >= 16000 {
				break
			}
		}
	}
	return ramp
}

// buildBuckets constructs data-driven empirical buckets for any target SNI:
//  1. Discrete modes occurring >= 2 times and >= 4% of traffic get exact singleton buckets
//     (e.g., 31B, 35B, 39B, 92B, 16406B).
//  2. Remaining samples are partitioned into up to 8 quantile-balanced range buckets.
func buildBuckets(samples []int) []RangeBucket {
	if len(samples) == 0 {
		return []RangeBucket{{Min: 16406, Max: 16406, Weight: 1.0}}
	}
	total := float64(len(samples))
	freq := make(map[int]int)
	for _, v := range samples {
		freq[v]++
	}

	peaks := make(map[int]bool)
	var buckets []RangeBucket
	for v, cnt := range freq {
		if cnt >= 2 && float64(cnt)/total >= 0.04 {
			peaks[v] = true
			buckets = append(buckets, RangeBucket{
				Min:    v,
				Max:    v,
				Weight: float64(cnt) / total,
			})
		}
	}

	var rest []int
	for _, v := range samples {
		if !peaks[v] {
			rest = append(rest, v)
		}
	}
	sort.Ints(rest)

	if len(rest) > 0 {
		numBins := 8
		if len(rest) < numBins {
			numBins = len(rest)
		}
		for b := 0; b < numBins; b++ {
			loIdx := b * len(rest) / numBins
			hiIdx := (b+1)*len(rest)/numBins - 1
			if hiIdx < loIdx {
				continue
			}
			cnt := hiIdx - loIdx + 1
			buckets = append(buckets, RangeBucket{
				Min:    rest[loIdx],
				Max:    rest[hiIdx],
				Weight: float64(cnt) / total,
			})
		}
	}

	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].Min == buckets[j].Min {
			return buckets[i].Max < buckets[j].Max
		}
		return buckets[i].Min < buckets[j].Min
	})
	return buckets
}

func extractSizesInRange(samples []int, minLen, maxLen int) []int {
	var out []int
	for _, v := range samples {
		if v >= minLen && v <= maxLen {
			out = append(out, v)
		}
	}
	return out
}

func computeQuantiles(vals []float64) QuantilesMS {
	cp := make([]float64, len(vals))
	copy(cp, vals)
	sort.Float64s(cp)
	pct := func(p float64) float64 {
		if len(cp) == 1 {
			return cp[0]
		}
		idx := p * float64(len(cp)-1)
		lo := int(math.Floor(idx))
		hi := int(math.Ceil(idx))
		if lo == hi {
			return cp[lo]
		}
		frac := idx - float64(lo)
		return cp[lo]*(1-frac) + cp[hi]*frac
	}
	return QuantilesMS{
		Min: math.Round(cp[0]*100) / 100,
		P50: math.Round(pct(0.50)*100) / 100,
		P90: math.Round(pct(0.90)*100) / 100,
	}
}
