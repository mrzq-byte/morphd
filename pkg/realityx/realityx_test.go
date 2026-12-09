package realityx

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	utls "github.com/xtls/utls"

	"github.com/mrzq-byte/morphd/pkg/wiretap"
)

func TestParseFingerprint(t *testing.T) {
	cases := []struct {
		in   string
		want utls.ClientHelloID
	}{
		{"", utls.HelloChrome_Auto},
		{"chrome", utls.HelloChrome_Auto},
		{"CHROME", utls.HelloChrome_Auto},
		{"firefox", utls.HelloFirefox_Auto},
		{"safari", utls.HelloSafari_Auto},
		{"ios", utls.HelloIOS_Auto},
		{"edge", utls.HelloEdge_Auto},
		{"randomized", utls.HelloRandomized},
		{"unknown-fp", utls.HelloChrome_Auto},
	}
	for _, tc := range cases {
		if got := ParseFingerprint(tc.in); got.Client != tc.want.Client || got.Version != tc.want.Version {
			t.Errorf("ParseFingerprint(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestREALITYHandshakeAndFallbackAgainstApple(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network test in -short mode")
	}
	privHex, pubHex, sidHex, err := GenerateKeys()
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}

	cfg := &Config{
		Dest:       "www.apple.com:443",
		ServerName: "www.apple.com",
		PrivateKey: privHex,
		PublicKey:  pubHex,
		ShortId:    sidHex,
		Show:       false,
	}

	rCfg, err := WarmupServerConfig(cfg)
	if err != nil {
		t.Fatalf("WarmupServerConfig: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	serverErrCh := make(chan error, 4)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Accept 2 connections: 1 authenticated REALITY client, 1 unauthenticated standard TLS probe.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(raw net.Conn) {
				defer wg.Done()
				defer raw.Close()
				rc, err := AcceptREALITY(ctx, raw, rCfg)
				if err != nil {
					// Expected for the unauthenticated probe after fallback forwarding finishes.
					serverErrCh <- err
					return
				}
				buf := make([]byte, 64)
				n, err := rc.Read(buf)
				if err != nil {
					serverErrCh <- err
					return
				}
				if _, err := rc.Write(append([]byte("pong:"), buf[:n]...)); err != nil {
					serverErrCh <- err
					return
				}
			}(c)
		}
	}()

	// 1. Authenticated client test with wiretap verifying DynamicRecordSizingDisabled.
	rawClient, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial server: %v", err)
	}
	rec := wiretap.NewRecorder()
	tap := wiretap.NewClientTapConn(rawClient, rec)
	uConn, authKey, err := DialREALITY(ctx, tap, cfg)
	if err != nil {
		rawClient.Close()
		var srvErr error
		select {
		case srvErr = <-serverErrCh:
		case <-time.After(1 * time.Second):
		}
		t.Fatalf("DialREALITY failed: %v (serverErr=%v)", err, srvErr)
	}
	if len(authKey) != 32 {
		t.Fatalf("expected 32-byte authKey, got %d", len(authKey))
	}
	rec.MarkAppStart()

	msg := bytes.Repeat([]byte("A"), 5000)
	if _, err := uConn.Write(msg); err != nil {
		t.Fatalf("uConn.Write: %v", err)
	}
	// Verify DynamicRecordSizingDisabled=true emitted a single 5022-byte TLS record (5000+22),
	// NOT split into 1369-byte Go progressive chunks.
	c2sLens := rec.AppDataWireLengths(wiretap.DirC2S)
	if len(c2sLens) != 1 || c2sLens[0] != 5022 {
		t.Fatalf("expected single 5022B TLS record with DynamicRecordSizingDisabled=true, got %v", c2sLens)
	}

	reply := make([]byte, 128)
	n, err := uConn.Read(reply)
	if err != nil && err != io.EOF {
		t.Fatalf("uConn.Read: %v", err)
	}
	if !bytes.HasPrefix(reply[:n], []byte("pong:AAAA")) {
		t.Fatalf("unexpected reply: %q", reply[:n])
	}
	uConn.Close()

	// 2. Unauthenticated standard TLS client probe should receive real www.apple.com certificate!
	probeRaw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial probe: %v", err)
	}
	probeTLS := tls.Client(probeRaw, &tls.Config{
		ServerName: "www.apple.com",
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := probeTLS.HandshakeContext(ctx); err != nil {
		probeTLS.Close()
		t.Fatalf("Unauthenticated probe TLS handshake failed (expected valid www.apple.com fallback): %v", err)
	}
	peerCerts := probeTLS.ConnectionState().PeerCertificates
	if len(peerCerts) == 0 || peerCerts[0].VerifyHostname("www.apple.com") != nil {
		probeTLS.Close()
		t.Fatalf("fallback probe did not receive valid www.apple.com certificate")
	}
	probeTLS.Close()

	wg.Wait()
}
