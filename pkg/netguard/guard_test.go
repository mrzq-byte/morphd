package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestIsSameEndpoint(t *testing.T) {
	cases := []struct {
		target string
		server string
		want   bool
	}{
		{"203.0.113.10:23234", "203.0.113.10:23234", true},
		{"[::ffff:203.0.113.10]:23234", "203.0.113.10:23234", true},
		{"EXAMPLE.COM:443", "example.com:443", true},
		{"203.0.113.10:443", "203.0.113.10:23234", false},
		{"203.0.113.11:23234", "203.0.113.10:23234", false},
		{"invalid", "203.0.113.10:23234", false},
	}
	for _, tc := range cases {
		if got := IsSameEndpoint(tc.target, tc.server); got != tc.want {
			t.Errorf("IsSameEndpoint(%q, %q) = %v, want %v", tc.target, tc.server, got, tc.want)
		}
	}
}

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fc00::1",
		"::ffff:127.0.0.1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"203.0.113.10",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if IsBlockedIP(ip) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestDialSafeTCPBlocksPrivateUnlessAllowed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx := context.Background()
	if _, err := DialSafeTCP(ctx, ln.Addr().String(), 2*time.Second, false); !errors.Is(err, ErrPrivateAddressBlocked) {
		t.Fatalf("expected ErrPrivateAddressBlocked for %s, got %v", ln.Addr(), err)
	}

	c, err := DialSafeTCP(ctx, ln.Addr().String(), 2*time.Second, true)
	if err != nil {
		t.Fatalf("expected DialSafeTCP with allowPrivate=true to succeed, got %v", err)
	}
	_ = c.Close()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	for i := 0; i < len(portStr); i++ {
		port = port*10 + uint16(portStr[i]-'0')
	}
	if _, err := ResolveSafeUDPAddr(ctx, "127.0.0.1", port, false); !errors.Is(err, ErrPrivateAddressBlocked) {
		t.Fatalf("expected ErrPrivateAddressBlocked for ResolveSafeUDPAddr(127.0.0.1), got %v", err)
	}
}
