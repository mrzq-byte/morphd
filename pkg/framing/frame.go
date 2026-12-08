package framing

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	// TLSRecordOverhead is 5B TLS record header + 1B TLS 1.3 ContentType (0x17) + 16B AEAD tag.
	TLSRecordOverhead = 22
	MaxTLSPlaintext   = 16384
	MaxTLSWireLen     = MaxTLSPlaintext + TLSRecordOverhead // 16406
	MinTLSWireLen     = 1 + TLSRecordOverhead               // 23
	FrameHeaderLen    = 5
)

// FrameType defines the wire frame types inside TLS ApplicationData plaintext.
type FrameType uint8

const (
	FramePAD    FrameType = 0x00
	FrameSYN    FrameType = 0x01
	FrameDATA   FrameType = 0x02
	FrameFIN    FrameType = 0x03
	FrameRST    FrameType = 0x04
	FrameACK    FrameType = 0x05
	FramePING   FrameType = 0x06
	FrameAUTH   FrameType = 0x07 // session authentication frame on StreamID 0
	FrameSYNUDP FrameType = 0x08 // opens a multiplexed UDP relay stream
	FrameNOP    FrameType = 0xFF // 1-byte padding frame
)

// Frame represents a single decoded or outbound transport frame.
type Frame struct {
	Type     FrameType
	StreamID uint16
	Body     []byte
}

// EncodeSYNBody encodes a target host:port into FrameSYN payload.
// An empty host produces a 1-byte zero header (raw single-stream mode).
func EncodeSYNBody(host string, port uint16) ([]byte, error) {
	if len(host) > 255 {
		return nil, fmt.Errorf("framing: host too long (%d)", len(host))
	}
	if host == "" {
		return []byte{0}, nil
	}
	b := make([]byte, 1+len(host)+2)
	b[0] = byte(len(host))
	copy(b[1:], host)
	binary.BigEndian.PutUint16(b[1+len(host):], port)
	return b, nil
}

// DecodeSYNBody decodes a FrameSYN payload back to host and port.
func DecodeSYNBody(body []byte) (host string, port uint16, err error) {
	if len(body) == 0 {
		return "", 0, fmt.Errorf("framing: empty SYN body")
	}
	addrLen := int(body[0])
	if addrLen == 0 {
		return "", 0, nil
	}
	if len(body) < 1+addrLen+2 {
		return "", 0, fmt.Errorf("framing: truncated SYN body (need %d, have %d)", 1+addrLen+2, len(body))
	}
	host = string(body[1 : 1+addrLen])
	port = binary.BigEndian.Uint16(body[1+addrLen : 1+addrLen+2])
	return host, port, nil
}

// EncodeACKBody encodes a 4-byte big-endian flow-control window credit delta.
func EncodeACKBody(delta uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], delta)
	return b[:]
}

// DecodeACKBody decodes a 4-byte big-endian flow-control window credit delta.
func DecodeACKBody(b []byte) (uint32, error) {
	if len(b) < 4 {
		return 0, fmt.Errorf("framing: truncated ACK body (%d bytes)", len(b))
	}
	return binary.BigEndian.Uint32(b[:4]), nil
}

// WriteUDPDatagram writes a length-delimited UDP datagram onto a FrameSYNUDP byte stream.
// Wire layout: [1B hostLen][host][2B big-endian port][2B big-endian payloadLen][payload].
func WriteUDPDatagram(w io.Writer, host string, port uint16, payload []byte) error {
	if len(host) == 0 || len(host) > 255 {
		return fmt.Errorf("framing: invalid UDP host length (%d)", len(host))
	}
	if len(payload) > 65535 {
		return fmt.Errorf("framing: UDP payload too large (%d)", len(payload))
	}
	hdr := make([]byte, 1+len(host)+4+len(payload))
	hdr[0] = byte(len(host))
	copy(hdr[1:], host)
	binary.BigEndian.PutUint16(hdr[1+len(host):], port)
	binary.BigEndian.PutUint16(hdr[1+len(host)+2:], uint16(len(payload)))
	copy(hdr[1+len(host)+4:], payload)
	_, err := w.Write(hdr)
	return err
}

// ReadUDPDatagram reads a length-delimited UDP datagram from a FrameSYNUDP byte stream.
func ReadUDPDatagram(r io.Reader) (host string, port uint16, payload []byte, err error) {
	var hlen [1]byte
	if _, err = io.ReadFull(r, hlen[:]); err != nil {
		return "", 0, nil, err
	}
	if hlen[0] == 0 {
		return "", 0, nil, fmt.Errorf("framing: empty UDP host in datagram header")
	}
	meta := make([]byte, int(hlen[0])+4)
	if _, err = io.ReadFull(r, meta); err != nil {
		return "", 0, nil, err
	}
	host = string(meta[:hlen[0]])
	port = binary.BigEndian.Uint16(meta[hlen[0] : hlen[0]+2])
	plen := int(binary.BigEndian.Uint16(meta[hlen[0]+2 : hlen[0]+4]))
	payload = make([]byte, plen)
	if plen > 0 {
		if _, err = io.ReadFull(r, payload); err != nil {
			return "", 0, nil, err
		}
	}
	return host, port, payload, nil
}

// AppendFrame serializes f onto dst and returns the extended slice.
func AppendFrame(dst []byte, f Frame) []byte {
	if f.Type == FrameNOP {
		return append(dst, byte(FrameNOP))
	}
	if len(f.Body) > MaxTLSPlaintext-FrameHeaderLen {
		panic(fmt.Sprintf("framing: body too large (%d)", len(f.Body)))
	}
	var hdr [FrameHeaderLen]byte
	hdr[0] = byte(f.Type)
	binary.BigEndian.PutUint16(hdr[1:3], f.StreamID)
	binary.BigEndian.PutUint16(hdr[3:5], uint16(len(f.Body)))
	dst = append(dst, hdr[:]...)
	if len(f.Body) > 0 {
		dst = append(dst, f.Body...)
	}
	return dst
}

// EncodeFrame returns the serialized bytes of f.
func EncodeFrame(f Frame) []byte {
	return AppendFrame(nil, f)
}

// ClampWireLen clamps an outer TLS wire length into [MinTLSWireLen, MaxTLSWireLen].
func ClampWireLen(targetWireLen int) int {
	if targetWireLen < MinTLSWireLen {
		return MinTLSWireLen
	}
	if targetWireLen > MaxTLSWireLen {
		return MaxTLSWireLen
	}
	return targetWireLen
}

// PackExactRecord produces a plaintext buffer whose length is exactly
// ClampWireLen(targetWireLen) - TLSRecordOverhead.
// pullFrames(maxBytes) should return serialized frames totaling at most maxBytes.
func PackExactRecord(targetWireLen int, pullFrames func(maxBytes int) []byte) []byte {
	targetWireLen = ClampWireLen(targetWireLen)
	targetPlainLen := targetWireLen - TLSRecordOverhead

	out := make([]byte, 0, targetPlainLen)
	if pullFrames != nil && targetPlainLen > 0 {
		pulled := pullFrames(targetPlainLen)
		if len(pulled) > targetPlainLen {
			pulled = pulled[:targetPlainLen]
		}
		out = append(out, pulled...)
	}

	rem := targetPlainLen - len(out)
	if rem >= FrameHeaderLen {
		padBodyLen := rem - FrameHeaderLen
		var hdr [FrameHeaderLen]byte
		hdr[0] = byte(FramePAD)
		binary.BigEndian.PutUint16(hdr[1:3], 0)
		binary.BigEndian.PutUint16(hdr[3:5], uint16(padBodyLen))
		out = append(out, hdr[:]...)
		if padBodyLen > 0 {
			oldLen := len(out)
			out = out[:oldLen+padBodyLen]
			// New slice elements up to cap are zero-initialized by make([]byte, 0, targetPlainLen).
		}
	} else if rem > 0 {
		for i := 0; i < rem; i++ {
			out = append(out, byte(FrameNOP))
		}
	}
	return out
}

// OutboundQueue buffers control and data frames and splits FrameDATA cleanly across
// arbitrary record payload budgets.
type OutboundQueue struct {
	mu      sync.Mutex
	ctrl    []Frame
	data    []Frame
	pending int // total serialized bytes across ctrl + data (minimum frame sizes)
}

// EnqueueControl pushes a control frame (SYN, SYNUDP, AUTH, FIN, RST, ACK, PING).
// FrameFIN is appended to the data queue so it strictly follows any queued FrameDATA.
func (q *OutboundQueue) EnqueueControl(f Frame) {
	if f.Type == FrameNOP || f.Type == FramePAD || f.Type == FrameDATA {
		panic("framing: EnqueueControl called with non-control frame")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if f.Type == FrameFIN {
		q.data = append(q.data, f)
	} else {
		q.ctrl = append(q.ctrl, f)
	}
	q.pending += FrameHeaderLen + len(f.Body)
}

// EnqueueData pushes application data for streamID, splitting oversized chunks to <= MaxTLSPlaintext-FrameHeaderLen.
func (q *OutboundQueue) EnqueueData(streamID uint16, payload []byte) {
	if len(payload) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	const maxChunk = MaxTLSPlaintext - FrameHeaderLen
	for len(payload) > 0 {
		n := len(payload)
		if n > maxChunk {
			n = maxChunk
		}
		cp := make([]byte, n)
		copy(cp, payload[:n])
		q.data = append(q.data, Frame{
			Type:     FrameDATA,
			StreamID: streamID,
			Body:     cp,
		})
		q.pending += FrameHeaderLen + n
		payload = payload[n:]
	}
}

// PendingBytes returns the approximate number of serialized plaintext bytes waiting in the queue.
func (q *OutboundQueue) PendingBytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.pending
}

// HasControl returns true if there is at least one control frame queued.
func (q *OutboundQueue) HasControl() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ctrl) > 0
}

// HeadMinPlain returns the minimum plaintext bytes needed to make progress on the
// next queued frame (full size of the head control frame, or FrameHeaderLen+1 for data).
func (q *OutboundQueue) HeadMinPlain() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.ctrl) > 0 {
		return FrameHeaderLen + len(q.ctrl[0].Body)
	}
	if len(q.data) > 0 {
		if q.data[0].Type != FrameDATA {
			return FrameHeaderLen + len(q.data[0].Body)
		}
		return FrameHeaderLen + 1
	}
	return 0
}

// Pull packs as many queued frames as fit into maxBytes, splitting FrameDATA if needed.
func (q *OutboundQueue) Pull(maxBytes int) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()

	if maxBytes <= 0 || (len(q.ctrl) == 0 && len(q.data) == 0) {
		return nil
	}

	out := make([]byte, 0, maxBytes)
	rem := maxBytes

	// 1. Drain control frames first.
	for len(q.ctrl) > 0 {
		f := q.ctrl[0]
		need := FrameHeaderLen + len(f.Body)
		if need > rem {
			break
		}
		out = AppendFrame(out, f)
		rem -= need
		q.pending -= need
		q.ctrl = q.ctrl[1:]
	}
	if len(q.ctrl) == 0 {
		q.ctrl = nil
	}

	// 2. Drain data frames (and ordered FrameFIN), splitting FrameDATA if partially fitting into rem.
	for len(q.data) > 0 && rem >= FrameHeaderLen {
		f := &q.data[0]
		if f.Type != FrameDATA {
			need := FrameHeaderLen + len(f.Body)
			if need > rem {
				break
			}
			out = AppendFrame(out, *f)
			rem -= need
			q.pending -= need
			q.data = q.data[1:]
			continue
		}
		if rem == FrameHeaderLen {
			break
		}
		avail := rem - FrameHeaderLen
		if len(f.Body) <= avail {
			need := FrameHeaderLen + len(f.Body)
			out = AppendFrame(out, *f)
			rem -= need
			q.pending -= need
			q.data = q.data[1:]
		} else {
			chunk := Frame{
				Type:     FrameDATA,
				StreamID: f.StreamID,
				Body:     f.Body[:avail],
			}
			out = AppendFrame(out, chunk)
			f.Body = f.Body[avail:]
			rem -= FrameHeaderLen + avail
			// Original frame still has FrameHeaderLen overhead for the remaining tail, so subtract avail only.
			q.pending -= avail
			break
		}
	}
	if len(q.data) == 0 {
		q.data = nil
	}
	return out
}

// StreamDecoder incrementally decodes binary frames from arbitrary decrypted TLS plaintext chunks.
type StreamDecoder struct {
	buf []byte
}

// Feed appends decrypted TLS plaintext and returns all complete non-padding frames.
func (d *StreamDecoder) Feed(chunk []byte) ([]Frame, error) {
	if len(chunk) > 0 {
		d.buf = append(d.buf, chunk...)
	}
	var frames []Frame
	offset := 0
	for offset < len(d.buf) {
		ft := FrameType(d.buf[offset])
		if ft == FrameNOP {
			offset++
			continue
		}
		if len(d.buf)-offset < FrameHeaderLen {
			break
		}
		streamID := binary.BigEndian.Uint16(d.buf[offset+1 : offset+3])
		bodyLen := int(binary.BigEndian.Uint16(d.buf[offset+3 : offset+5]))
		if bodyLen > MaxTLSPlaintext {
			return frames, fmt.Errorf("framing: invalid frame body len %d", bodyLen)
		}
		totalLen := FrameHeaderLen + bodyLen
		if len(d.buf)-offset < totalLen {
			break
		}
		if ft != FramePAD {
			var body []byte
			if bodyLen > 0 {
				body = make([]byte, bodyLen)
				copy(body, d.buf[offset+FrameHeaderLen:offset+totalLen])
			}
			frames = append(frames, Frame{
				Type:     ft,
				StreamID: streamID,
				Body:     body,
			})
		}
		offset += totalLen
	}
	if offset > 0 {
		rem := len(d.buf) - offset
		if rem == 0 {
			d.buf = d.buf[:0]
		} else {
			copy(d.buf[:rem], d.buf[offset:])
			d.buf = d.buf[:rem]
		}
	}
	return frames, nil
}
