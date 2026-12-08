package framing

import (
	"bytes"
	"crypto/sha256"
	"math/rand"
	"testing"
)

func TestPackExactRecordAllWireLengths(t *testing.T) {
	for target := MinTLSWireLen; target <= MaxTLSWireLen; target++ {
		plain := PackExactRecord(target, nil)
		if got := len(plain) + TLSRecordOverhead; got != target {
			t.Fatalf("target=%d: got wire len %d (plain=%d)", target, got, len(plain))
		}
		var dec StreamDecoder
		frames, err := dec.Feed(plain)
		if err != nil {
			t.Fatalf("target=%d: decode error: %v", target, err)
		}
		if len(frames) != 0 {
			t.Fatalf("target=%d: expected 0 non-pad frames, got %d", target, len(frames))
		}
	}
}

func TestPackAndDecodeWithMixedFramesAndSplitting(t *testing.T) {
	var q OutboundQueue
	synBody, err := EncodeSYNBody("www.example.com", 443)
	if err != nil {
		t.Fatalf("EncodeSYNBody: %v", err)
	}
	q.EnqueueControl(Frame{Type: FrameSYN, StreamID: 7, Body: synBody})

	payload := make([]byte, 50000)
	for i := range payload {
		payload[i] = byte(i*131 + 17)
	}
	q.EnqueueData(7, payload)
	q.EnqueueControl(Frame{Type: FrameFIN, StreamID: 7})

	// Test varied target wire lengths including tiny (23..39), medium, and max (16406).
	targets := []int{23, 27, 31, 35, 39, 128, 539, 1400, 4096, 16406}
	rng := rand.New(rand.NewSource(42))

	var wireStream []byte
	for q.PendingBytes() > 0 {
		target := targets[rng.Intn(len(targets))]
		// Note: if target is <= 27 (plain <= 5), a 5B FrameSYN + body wouldn't fit,
		// so once we see no progress on tiny target, pull with larger target.
		plain := PackExactRecord(target, func(maxBytes int) []byte {
			return q.Pull(maxBytes)
		})
		if len(plain)+TLSRecordOverhead != target {
			t.Fatalf("PackExactRecord mismatch: got %d want %d", len(plain)+TLSRecordOverhead, target)
		}
		wireStream = append(wireStream, plain...)
	}

	// Feed to decoder in arbitrary TCP-like fragmented slices.
	var dec StreamDecoder
	var gotFrames []Frame
	pos := 0
	for pos < len(wireStream) {
		step := 1 + rng.Intn(73)
		if pos+step > len(wireStream) {
			step = len(wireStream) - pos
		}
		fs, err := dec.Feed(wireStream[pos : pos+step])
		if err != nil {
			t.Fatalf("StreamDecoder.Feed error at pos %d: %v", pos, err)
		}
		gotFrames = append(gotFrames, fs...)
		pos += step
	}

	var gotData bytes.Buffer
	var sawSYN, sawFIN bool
	for _, f := range gotFrames {
		switch f.Type {
		case FrameSYN:
			h, p, err := DecodeSYNBody(f.Body)
			if err != nil || h != "www.example.com" || p != 443 || f.StreamID != 7 {
				t.Fatalf("bad SYN: %+v err=%v", f, err)
			}
			sawSYN = true
		case FrameDATA:
			if f.StreamID != 7 {
				t.Fatalf("unexpected streamID %d", f.StreamID)
			}
			gotData.Write(f.Body)
		case FrameFIN:
			if f.StreamID != 7 {
				t.Fatalf("unexpected FIN streamID %d", f.StreamID)
			}
			sawFIN = true
		default:
			t.Fatalf("unexpected frame type %v", f.Type)
		}
	}

	if !sawSYN || !sawFIN {
		t.Fatalf("missing SYN=%v or FIN=%v", sawSYN, sawFIN)
	}
	wantHash := sha256.Sum256(payload)
	gotHash := sha256.Sum256(gotData.Bytes())
	if wantHash != gotHash {
		t.Fatalf("payload sha256 mismatch: got len %d want %d", gotData.Len(), len(payload))
	}
}

func TestACKBodyAndFragmentedUDPDatagrams(t *testing.T) {
	ackBytes := EncodeACKBody(131072)
	delta, err := DecodeACKBody(ackBytes)
	if err != nil || delta != 131072 {
		t.Fatalf("DecodeACKBody got (%d, %v), want (131072, nil)", delta, err)
	}
	if _, err := DecodeACKBody([]byte{1, 2, 3}); err == nil {
		t.Fatalf("expected truncated ACK body error")
	}

	var buf bytes.Buffer
	samples := []struct {
		host    string
		port    uint16
		payload []byte
	}{
		{"dns.google", 53, []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01}},
		{"1.1.1.1", 443, bytes.Repeat([]byte{0xAB}, 1400)},
		{"[2606:4700:4700::1111]", 5353, []byte{}},
	}
	for _, s := range samples {
		if err := WriteUDPDatagram(&buf, s.host, s.port, s.payload); err != nil {
			t.Fatalf("WriteUDPDatagram(%s): %v", s.host, err)
		}
	}

	// Read back through a tiny 3-byte-at-a-time chunked reader to prove arbitrary split safety.
	r := &chunkedReader{data: buf.Bytes(), step: 3}
	for i, s := range samples {
		h, p, pl, err := ReadUDPDatagram(r)
		if err != nil {
			t.Fatalf("ReadUDPDatagram[%d]: %v", i, err)
		}
		if h != s.host || p != s.port || !bytes.Equal(pl, s.payload) {
			t.Fatalf("datagram[%d] mismatch: got (%q,%d,len=%d) want (%q,%d,len=%d)",
				i, h, p, len(pl), s.host, s.port, len(s.payload))
		}
	}
}

type chunkedReader struct {
	data []byte
	pos  int
	step int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, bytes.ErrTooLarge
	}
	n := c.step
	if n > len(p) {
		n = len(p)
	}
	if c.pos+n > len(c.data) {
		n = len(c.data) - c.pos
	}
	copy(p, c.data[c.pos:c.pos+n])
	c.pos += n
	return n, nil
}
