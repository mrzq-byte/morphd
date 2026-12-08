package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/mrzq-byte/morphd/pkg/profiler"
	"github.com/mrzq-byte/morphd/pkg/realityx"
	"github.com/mrzq-byte/morphd/pkg/shaper"
	"github.com/mrzq-byte/morphd/pkg/xrayadapter"
)

// startLocalDummyHTTPS starts a minimal TLS 1.3 X25519 ALPN=h2 fallback server on 127.0.0.1:0
// so socks5_test runs completely offline in CI without hitting external sites.
func startLocalDummyHTTPS(t *testing.T, sni string) (string, func()) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestSOCKS5EndToEndTCPUDPAndLoopGuard(t *testing.T) {
	const sni = "fallback.local"
	destAddr, closeDest := startLocalDummyHTTPS(t, sni)
	defer closeDest()

	priv, pub, sid, err := realityx.GenerateKeys()
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	var seed [16]byte
	_, _ = rand.Read(seed[:])
	morphSeed := hex.EncodeToString(seed[:])

	prof := profiler.DefaultHTTPSProfile(sni, destAddr)
	srvOpts := xrayadapter.Options{
		REALITY: realityx.Config{
			Dest:       destAddr,
			ServerName: sni,
			PrivateKey: priv,
			ShortId:    sid,
			MorphSeed:  morphSeed,
		},
		Profile:     prof,
		Mode:        shaper.ModePassthru,
		RequireAuth: true,
	}

	srvLn, err := xrayadapter.Listen("127.0.0.1:0", srvOpts)
	if err != nil {
		t.Fatalf("xrayadapter.Listen: %v", err)
	}
	defer srvLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		for {
			sess, err := srvLn.AcceptSession(ctx)
			if err != nil {
				return
			}
			go handleServerSession(ctx, sess, true)
		}
	}()

	cliOpts := xrayadapter.Options{
		REALITY: realityx.Config{
			Dest:       destAddr,
			ServerName: sni,
			PublicKey:  pub,
			ShortId:    sid,
			MorphSeed:  morphSeed,
		},
		Profile:  prof,
		Mode:     shaper.ModePassthru,
		MaxConns: 1,
	}
	dialer, err := xrayadapter.NewDialer(srvLn.Addr().String(), cliOpts)
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer dialer.Close()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen SOCKS5: %v", err)
	}
	defer socksLn.Close()
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5(ctx, c, dialer)
		}
	}()

	// Local TCP echo target
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen TCP echo: %v", err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, err := tcpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Local UDP echo target
	udpEchoConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket UDP echo: %v", err)
	}
	defer udpEchoConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpEchoConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEchoConn.WriteTo(buf[:n], addr)
		}
	}()

	// 1. Test SOCKS5 TCP CONNECT
	c1, err := net.DialTimeout("tcp", socksLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial SOCKS5 TCP: %v", err)
	}
	socksGreetingAndRequest(t, c1, 0x01, tcpEchoLn.Addr().String(), 0x00)
	msg := []byte("hello-morphd-tcp-relay")
	if _, err := c1.Write(msg); err != nil {
		t.Fatalf("TCP write: %v", err)
	}
	gotTCP := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, gotTCP); err != nil {
		t.Fatalf("TCP read: %v", err)
	}
	if !bytes.Equal(gotTCP, msg) {
		t.Fatalf("TCP echo mismatch: got %q want %q", gotTCP, msg)
	}
	_ = c1.Close()

	// 2. Test Loop Guard: target == morphd server endpoint must fail with SOCKS5 REP 0x02
	c2, err := net.DialTimeout("tcp", socksLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial SOCKS5 loop check: %v", err)
	}
	socksGreetingAndRequest(t, c2, 0x01, srvLn.Addr().String(), 0x02)
	_ = c2.Close()

	// 3. Test SOCKS5 UDP ASSOCIATE end-to-end
	c3, err := net.DialTimeout("tcp", socksLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("Dial SOCKS5 UDP control: %v", err)
	}
	defer c3.Close()
	udpRelayAddr := socksGreetingAndRequest(t, c3, 0x03, "0.0.0.0:0", 0x00)

	localUDP, err := net.DialUDP("udp", nil, udpRelayAddr)
	if err != nil {
		t.Fatalf("DialUDP relay %s: %v", udpRelayAddr, err)
	}
	defer localUDP.Close()

	echoHost, echoPortStr, _ := net.SplitHostPort(udpEchoConn.LocalAddr().String())
	var echoPort uint16
	for i := 0; i < len(echoPortStr); i++ {
		echoPort = echoPort*10 + uint16(echoPortStr[i]-'0')
	}

	udpPayload := []byte("hello-morphd-udp-datagram")
	pkt, err := EncodeSOCKS5UDPPacket(echoHost, echoPort, udpPayload)
	if err != nil {
		t.Fatalf("EncodeSOCKS5UDPPacket: %v", err)
	}
	if _, err := localUDP.Write(pkt); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	_ = localUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	respBuf := make([]byte, 4096)
	n, err := localUDP.Read(respBuf)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	gotHost, gotPort, gotPayload, err := DecodeSOCKS5UDPPacket(respBuf[:n])
	if err != nil {
		t.Fatalf("DecodeSOCKS5UDPPacket: %v", err)
	}
	if gotPort != echoPort || !bytes.Equal(gotPayload, udpPayload) {
		t.Fatalf("UDP echo mismatch: got (%s:%d, %q) want (%s:%d, %q)", gotHost, gotPort, gotPayload, echoHost, echoPort, udpPayload)
	}
}

func socksGreetingAndRequest(t *testing.T, c net.Conn, cmd byte, target string, wantRep byte) *net.UDPAddr {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write SOCKS5 greeting: %v", err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("bad SOCKS5 greeting reply: %v err=%v", greet, err)
	}

	h, pStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort(%s): %v", target, err)
	}
	var port uint16
	for i := 0; i < len(pStr); i++ {
		port = port*10 + uint16(pStr[i]-'0')
	}

	var req []byte
	if ip := net.ParseIP(h).To4(); ip != nil {
		req = make([]byte, 10)
		req[0], req[1], req[2], req[3] = 0x05, cmd, 0x00, 0x01
		copy(req[4:8], ip)
		binary.BigEndian.PutUint16(req[8:10], port)
	} else {
		req = make([]byte, 4+1+len(h)+2)
		req[0], req[1], req[2], req[3] = 0x05, cmd, 0x00, 0x03
		req[4] = byte(len(h))
		copy(req[5:], h)
		binary.BigEndian.PutUint16(req[5+len(h):], port)
	}
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write SOCKS5 req: %v", err)
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(c, repHdr[:]); err != nil {
		t.Fatalf("read SOCKS5 reply hdr: %v", err)
	}
	if repHdr[1] != wantRep {
		t.Fatalf("SOCKS5 reply code = 0x%02x, want 0x%02x", repHdr[1], wantRep)
	}
	bHost, bPort, err := readSOCKS5Addr(c, repHdr[3])
	if err != nil {
		t.Fatalf("readSOCKS5Addr: %v", err)
	}
	return &net.UDPAddr{IP: net.ParseIP(bHost), Port: int(bPort)}
}
