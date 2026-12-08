package mux

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

const (
	authVersion    = 0x01
	authBodyLen    = 34
	authMaxSkewSec = 120
	replayPruneLen = 4096
	replayHardCap  = 32768
)

// ReplayFilter tracks recently seen FrameAUTH tokens to reject session replays.
type ReplayFilter struct {
	mu   sync.Mutex
	seen map[[16]byte]int64
}

// NewReplayFilter creates an empty anti-replay filter.
func NewReplayFilter() *ReplayFilter {
	return &ReplayFilter{
		seen: make(map[[16]byte]int64),
	}
}

// CheckAndRecord validates timestamp freshness and records id until its expiry.
// Returns false if the timestamp is outside +/-authMaxSkewSec or id was already seen.
func (rf *ReplayFilter) CheckAndRecord(id [16]byte, tsUnix int64, now time.Time) bool {
	nowSec := now.Unix()
	diff := nowSec - tsUnix
	if diff < 0 {
		diff = -diff
	}
	if diff > authMaxSkewSec {
		return false
	}

	rf.mu.Lock()
	defer rf.mu.Unlock()
	if rf.seen == nil {
		rf.seen = make(map[[16]byte]int64)
	}

	if exp, exists := rf.seen[id]; exists && exp >= nowSec {
		return false
	}

	if len(rf.seen) >= replayPruneLen {
		for k, exp := range rf.seen {
			if exp < nowSec {
				delete(rf.seen, k)
			}
		}
		if len(rf.seen) >= replayHardCap {
			rf.seen = make(map[[16]byte]int64)
		}
	}

	rf.seen[id] = nowSec + authMaxSkewSec
	return true
}

// BuildAuthBody creates a signed 34-byte FrameAUTH payload for inner session verification.
// Layout: [1B version][1B flags][8B unixSec][8B nonce][16B HMAC-SHA256 tag].
func BuildAuthBody(secret []byte, now time.Time) ([]byte, error) {
	if len(secret) == 0 {
		return nil, fmt.Errorf("mux: empty auth secret")
	}
	body := make([]byte, authBodyLen)
	body[0] = authVersion
	body[1] = 0x01 // flow-control v1 capability flag
	binary.BigEndian.PutUint64(body[2:10], uint64(now.Unix()))
	if _, err := rand.Read(body[10:18]); err != nil {
		return nil, err
	}
	tag := computeAuthTag(secret, body[0:18])
	copy(body[18:34], tag[:16])
	return body, nil
}

// VerifyAuthBody validates a FrameAUTH payload against secret, clock skew, and ReplayFilter.
func VerifyAuthBody(secret []byte, body []byte, now time.Time, rf *ReplayFilter) bool {
	if len(secret) == 0 || len(body) != authBodyLen || body[0] != authVersion {
		return false
	}
	expected := computeAuthTag(secret, body[0:18])
	if !hmac.Equal(body[18:34], expected[:16]) {
		return false
	}
	tsUnix := int64(binary.BigEndian.Uint64(body[2:10]))
	nowSec := now.Unix()
	diff := nowSec - tsUnix
	if diff < 0 {
		diff = -diff
	}
	if diff > authMaxSkewSec {
		return false
	}
	if rf != nil {
		var id [16]byte
		copy(id[:], body[2:18])
		if !rf.CheckAndRecord(id, tsUnix, now) {
			return false
		}
	}
	return true
}

func computeAuthTag(secret, msg []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("sni-morph-v1-c2s-auth"))
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}
