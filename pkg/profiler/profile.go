package profiler

import (
	"encoding/json"
	"net"
	"os"
	"time"
)

// QuantilesMS summarizes a timing metric in milliseconds.
type QuantilesMS struct {
	Min float64 `json:"min"`
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
}

// ControlFrames stores exact outer TLS 1.3 wire lengths matching HTTP/2 control frames
// (5B TLS hdr + 9B H2 frame + body + 1B inner CT + 16B AEAD tag).
type ControlFrames struct {
	SettingsAckWire  int `json:"settings_ack_wire"`  // 31B (0B payload)
	WindowUpdateWire int `json:"window_update_wire"` // 35B (4B payload)
	PingWire         int `json:"ping_wire"`          // 39B (8B payload)
}

// SNIProfile captures the observable outer TLS 1.3 record-level traffic shape of
// a target SNI destination accessed via uTLS Chrome.
type SNIProfile struct {
	ServerName           string        `json:"server_name"`
	Dest                 string        `json:"dest"`
	ALPN                 string        `json:"alpn"`
	CipherSuite          uint16        `json:"cipher_suite"`
	ProbedAt             time.Time     `json:"probed_at"`
	PostHandshakeTickets []int         `json:"post_handshake_tickets"`
	BootstrapC2S         []int         `json:"bootstrap_c2s"`
	BootstrapS2C         []int         `json:"bootstrap_s2c"`
	SlowStartS2C         []int         `json:"slow_start_s2c"`
	ControlC2SSizes      []int         `json:"control_c2s_sizes,omitempty"`
	HeaderS2CSizes       []int         `json:"header_s2c_sizes,omitempty"`
	C2SBuckets           []RangeBucket `json:"c2s_buckets"`
	S2CBuckets           []RangeBucket `json:"s2c_buckets"`
	ControlFrames        ControlFrames `json:"control_frames"`
	TTFBMs               QuantilesMS   `json:"ttfb_ms"`
	BurstGapMs           QuantilesMS   `json:"burst_gap_ms"`
	DownUpRatio          float64       `json:"down_up_ratio"`
	IdlePingMinMs        int           `json:"idle_ping_min_ms"`
	IdlePingMaxMs        int           `json:"idle_ping_max_ms"`
	MaxConnBytesMin      int64         `json:"max_conn_bytes_min"`
	MaxConnBytesMax      int64         `json:"max_conn_bytes_max"`
	MaxConnAgeMinSec     int           `json:"max_conn_age_min_sec"`
	MaxConnAgeMaxSec     int           `json:"max_conn_age_max_sec"`
	RawRefC2S            []int         `json:"raw_ref_c2s,omitempty"`
	RawRefS2C            []int         `json:"raw_ref_s2c,omitempty"`
	RefTurnAlternation   float64       `json:"ref_turn_alternation,omitempty"`
}

// DefaultHTTPSProfile returns a generic Chrome HTTP/2-over-TLS-1.3 fallback profile
// parameterized for any target sni and dest.
func DefaultHTTPSProfile(sni, dest string) *SNIProfile {
	if sni == "" && dest != "" {
		if h, _, err := net.SplitHostPort(dest); err == nil && h != "" {
			sni = h
		} else {
			sni = dest
		}
	}
	if sni == "" {
		sni = "example.com"
	}
	if dest == "" {
		dest = net.JoinHostPort(sni, "443")
	}
	return &SNIProfile{
		ServerName:           sni,
		Dest:                 dest,
		ALPN:                 "h2",
		CipherSuite:          0x1301, // TLS_AES_128_GCM_SHA256
		PostHandshakeTickets: []int{254},
		BootstrapC2S: []int{
			92,  // Chrome H2 Preface + SETTINGS + WINDOW_UPDATE coalesced
			280, // Initial Chrome H2 HEADERS GET /
			31,  // Chrome H2 SETTINGS ACK
		},
		BootstrapS2C: []int{
			49,   // Server H2 SETTINGS
			35,   // Server H2 WINDOW_UPDATE
			31,   // Server H2 SETTINGS ACK
			390,  // Initial H2 response HEADERS
			1392, // Slow-start first response DATA
		},
		SlowStartS2C:    []int{1392, 2762, 4132, 5502, 8242, 16406},
		ControlC2SSizes: []int{31, 35, 39},
		HeaderS2CSizes:  []int{240, 340, 460},
		C2SBuckets: []RangeBucket{
			{Min: 31, Max: 31, Weight: 0.16},
			{Min: 35, Max: 35, Weight: 0.28},
			{Min: 39, Max: 39, Weight: 0.06},
			{Min: 64, Max: 180, Weight: 0.18},
			{Min: 220, Max: 680, Weight: 0.22},
			{Min: 700, Max: 1450, Weight: 0.07},
			{Min: 4000, Max: 16406, Weight: 0.03},
		},
		S2CBuckets: []RangeBucket{
			{Min: 31, Max: 31, Weight: 0.04},
			{Min: 35, Max: 35, Weight: 0.04},
			{Min: 120, Max: 520, Weight: 0.12},
			{Min: 900, Max: 2800, Weight: 0.16},
			{Min: 3500, Max: 8500, Weight: 0.16},
			{Min: 16406, Max: 16406, Weight: 0.48},
		},
		ControlFrames: ControlFrames{
			SettingsAckWire:  31,
			WindowUpdateWire: 35,
			PingWire:         39,
		},
		TTFBMs: QuantilesMS{
			Min: 14.0,
			P50: 28.0,
			P90: 55.0,
		},
		BurstGapMs: QuantilesMS{
			Min: 0.2,
			P50: 1.5,
			P90: 4.5,
		},
		DownUpRatio:      6.0,
		IdlePingMinMs:    15000,
		IdlePingMaxMs:    45000,
		MaxConnBytesMin:  8 * 1024 * 1024,
		MaxConnBytesMax:  24 * 1024 * 1024,
		MaxConnAgeMinSec: 90,
		MaxConnAgeMaxSec: 300,
	}
}

// DefaultAppleProfile returns DefaultHTTPSProfile calibrated for www.apple.com:443.
func DefaultAppleProfile() *SNIProfile {
	return DefaultHTTPSProfile("www.apple.com", "www.apple.com:443")
}

// SaveJSON writes the SNIProfile to path formatted as JSON.
func (p *SNIProfile) SaveJSON(path string) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// LoadProfileJSON reads an SNIProfile from a JSON file.
func LoadProfileJSON(path string) (*SNIProfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p SNIProfile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
