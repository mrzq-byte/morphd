package wiretap

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func makeFakeTLSRecord(ct uint8, payloadLen int) []byte {
	rec := make([]byte, 5+payloadLen)
	rec[0] = ct
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(payloadLen))
	for i := 5; i < len(rec); i++ {
		rec[i] = byte(i)
	}
	return rec
}

func TestTapConnPartialAndCoalescedRecords(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	rec := NewRecorder()
	tap := NewClientTapConn(c1, rec)

	c2sRec1 := makeFakeTLSRecord(0x16, 120)
	c2sRec2 := makeFakeTLSRecord(0x17, 35)
	c2sRec3 := makeFakeTLSRecord(0x17, 512)

	s2cRec1 := makeFakeTLSRecord(0x17, 16401) // wire = 16406
	s2cRec2 := makeFakeTLSRecord(0x17, 26)    // wire = 31

	done := make(chan error, 1)
	go func() {
		defer c2.Close()
		// Read all C2S bytes from c2
		var got bytes.Buffer
		expectedLen := len(c2sRec1) + len(c2sRec2) + len(c2sRec3)
		buf := make([]byte, 64)
		for got.Len() < expectedLen {
			n, err := c2.Read(buf)
			if n > 0 {
				got.Write(buf[:n])
			}
			if err != nil {
				done <- err
				return
			}
		}
		want := append(append([]byte{}, c2sRec1...), c2sRec2...)
		want = append(want, c2sRec3...)
		if !bytes.Equal(got.Bytes(), want) {
			done <- io.ErrUnexpectedEOF
			return
		}

		// Write S2C fragmented across odd chunk sizes
		s2cAll := append([]byte{}, s2cRec1...)
		s2cAll = append(s2cAll, s2cRec2...)
		for i := 0; i < len(s2cAll); i += 17 {
			end := i + 17
			if end > len(s2cAll) {
				end = len(s2cAll)
			}
			if _, err := c2.Write(s2cAll[i:end]); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	// Write C2S: first record in 2 pieces (splitting header!), then two coalesced
	if _, err := tap.Write(c2sRec1[:3]); err != nil {
		t.Fatalf("write part 1: %v", err)
	}
	if _, err := tap.Write(c2sRec1[3:]); err != nil {
		t.Fatalf("write part 2: %v", err)
	}
	rec.MarkAppStart()
	coalesced := append(append([]byte{}, c2sRec2...), c2sRec3...)
	if _, err := tap.Write(coalesced); err != nil {
		t.Fatalf("write coalesced: %v", err)
	}

	// Read all S2C via tap
	readAll, err := io.ReadAll(tap)
	if err != nil {
		t.Fatalf("readAll: %v", err)
	}
	if len(readAll) != len(s2cRec1)+len(s2cRec2) {
		t.Fatalf("read len mismatch: got %d want %d", len(readAll), len(s2cRec1)+len(s2cRec2))
	}
	if err := <-done; err != nil {
		t.Fatalf("peer goroutine error: %v", err)
	}

	c2sLens := rec.WireLengths(DirC2S)
	wantC2S := []int{125, 40, 517}
	if len(c2sLens) != len(wantC2S) {
		t.Fatalf("C2S count=%d want=%d (%v)", len(c2sLens), len(wantC2S), c2sLens)
	}
	for i := range wantC2S {
		if c2sLens[i] != wantC2S[i] {
			t.Fatalf("C2S[%d]=%d want=%d", i, c2sLens[i], wantC2S[i])
		}
	}

	s2cApp := rec.AppDataWireLengths(DirS2C)
	wantS2C := []int{16406, 31}
	if len(s2cApp) != len(wantS2C) {
		t.Fatalf("S2C app count=%d want=%d (%v)", len(s2cApp), len(wantS2C), s2cApp)
	}
	for i := range wantS2C {
		if s2cApp[i] != wantS2C[i] {
			t.Fatalf("S2C[%d]=%d want=%d", i, s2cApp[i], wantS2C[i])
		}
	}

	ff := rec.FirstFlight(3)
	if len(ff) != 3 {
		t.Fatalf("FirstFlight len=%d want 3", len(ff))
	}
}

func TestCorkConnCoalescesFlightIntoSingleWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	rec := NewRecorder()
	tap := NewClientTapConn(c1, rec)
	cork := NewCorkConn(tap)

	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 512)
		n, _ := c2.Read(buf) // single Read on net.Pipe proves single Write syscall!
		done <- append([]byte(nil), buf[:n]...)
	}()

	cork.Cork()
	r1 := makeFakeTLSRecord(0x17, 70)
	r2 := makeFakeTLSRecord(0x17, 260)
	r3 := makeFakeTLSRecord(0x17, 9)
	_, _ = cork.Write(r1)
	_, _ = cork.Write(r2)
	_, _ = cork.Write(r3)
	if err := cork.UncorkFlush(); err != nil {
		t.Fatalf("UncorkFlush: %v", err)
	}

	got := <-done
	wantLen := len(r1) + len(r2) + len(r3)
	if len(got) != wantLen {
		t.Fatalf("single Read got %d bytes, want coalesced %d bytes", len(got), wantLen)
	}
	if avg := rec.AvgRecordsPerWrite(); avg != 3.0 {
		t.Fatalf("expected AvgRecordsPerWrite=3.0, got %.2f", avg)
	}
}
