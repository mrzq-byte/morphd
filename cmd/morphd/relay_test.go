package main

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayBiDirIdleTimeout(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer b2.Close()

	done := make(chan struct{})
	go func() {
		relayBiDirTimeout(a2, b1, 300*time.Millisecond, 100*time.Millisecond)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("relayBiDirTimeout did not return within 1s on idle connection")
	}
}

func TestRelayBiDirHalfCloseTimeout(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer b2.Close()

	done := make(chan struct{})
	go func() {
		relayBiDirTimeout(a2, b1, 10*time.Second, 100*time.Millisecond)
		close(done)
	}()

	_ = a1.Close()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("relayBiDirTimeout did not return within 1s after half-close")
	}
}

func TestRelayBiDirActiveStaysAliveThenTimesOut(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer b2.Close()

	go func() {
		_, _ = io.Copy(io.Discard, b2)
	}()

	done := make(chan struct{})
	go func() {
		relayBiDirTimeout(a2, b1, 200*time.Millisecond, 100*time.Millisecond)
		close(done)
	}()

	end := time.Now().Add(700 * time.Millisecond)
	for time.Now().Before(end) {
		select {
		case <-done:
			t.Fatalf("relayBiDirTimeout returned prematurely while traffic was active")
		default:
		}
		if _, err := a1.Write([]byte("x")); err != nil {
			t.Fatalf("write failed while relay should be alive: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("relayBiDirTimeout did not return within 1s after traffic stopped")
	}
}
