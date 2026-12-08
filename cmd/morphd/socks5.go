package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/mrzq-byte/morphd/pkg/framing"
	"github.com/mrzq-byte/morphd/pkg/mux"
	"github.com/mrzq-byte/morphd/pkg/netguard"
	"github.com/mrzq-byte/morphd/pkg/xrayadapter"
)

func handleSOCKS5(ctx context.Context, client net.Conn, dialer *xrayadapter.Dialer) {
	defer client.Close()

	// 1. Version + Methods greeting
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request header
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != 0x05 {
		return
	}

	host, port, err := readSOCKS5Addr(client, req[3])
	if err != nil {
		if err == errUnsupportedATYP {
			writeSOCKS5Reply(client, 0x08, nil)
		}
		return
	}

	switch req[1] {
	case 0x01: // CONNECT
		target := net.JoinHostPort(host, strconv.Itoa(int(port)))
		st, err := dialer.DialStream(ctx, target)
		if err != nil {
			if errors.Is(err, netguard.ErrLoopDetected) {
				log.Printf("loop guard: rejected CONNECT to %s (matches morphd server)", target)
				writeSOCKS5Reply(client, 0x02, nil)
			} else {
				writeSOCKS5Reply(client, 0x04, nil)
			}
			return
		}
		defer st.Close()

		if err := writeSOCKS5Reply(client, 0x00, nil); err != nil {
			return
		}
		relayBiDir(client, st)

	case 0x03: // UDP ASSOCIATE
		handleSOCKS5UDPAssociate(ctx, client, dialer)

	default:
		writeSOCKS5Reply(client, 0x07, nil)
	}
}

var errUnsupportedATYP = errors.New("unsupported SOCKS5 ATYP")

func readSOCKS5Addr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, errUnsupportedATYP
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), nil
}

func writeSOCKS5Reply(w io.Writer, rep byte, bindAddr *net.UDPAddr) error {
	if bindAddr == nil {
		_, err := w.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return err
	}
	var pkt []byte
	if ip4 := bindAddr.IP.To4(); ip4 != nil {
		pkt = make([]byte, 10)
		pkt[0] = 0x05
		pkt[1] = rep
		pkt[2] = 0x00
		pkt[3] = 0x01
		copy(pkt[4:8], ip4)
		binary.BigEndian.PutUint16(pkt[8:10], uint16(bindAddr.Port))
	} else {
		ip16 := bindAddr.IP.To16()
		if ip16 == nil {
			ip16 = net.IPv4zero.To16()
		}
		pkt = make([]byte, 22)
		pkt[0] = 0x05
		pkt[1] = rep
		pkt[2] = 0x00
		pkt[3] = 0x04
		copy(pkt[4:20], ip16)
		binary.BigEndian.PutUint16(pkt[20:22], uint16(bindAddr.Port))
	}
	_, err := w.Write(pkt)
	return err
}

func handleSOCKS5UDPAssociate(ctx context.Context, client net.Conn, dialer *xrayadapter.Dialer) {
	bindIP := net.IPv4(127, 0, 0, 1)
	if la, ok := client.LocalAddr().(*net.TCPAddr); ok && la.IP != nil && !la.IP.IsUnspecified() {
		bindIP = la.IP
	}
	var clientIP net.IP
	if ra, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = ra.IP
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(client, 0x01, nil)
		return
	}
	defer udpConn.Close()

	st, err := dialer.DialUDPStream(ctx)
	if err != nil {
		_ = writeSOCKS5Reply(client, 0x04, nil)
		return
	}
	defer st.Close()

	boundAddr := udpConn.LocalAddr().(*net.UDPAddr)
	if err := writeSOCKS5Reply(client, 0x00, boundAddr); err != nil {
		return
	}

	var (
		peerMu    sync.Mutex
		peerAddr  *net.UDPAddr
		closeOnce sync.Once
	)
	shutdown := func() {
		closeOnce.Do(func() {
			_ = udpConn.Close()
			_ = st.Close()
			_ = client.Close()
		})
	}
	defer shutdown()

	// Tie UDP association lifetime to the TCP control connection per RFC 1928.
	go func() {
		var discard [64]byte
		for {
			if _, err := client.Read(discard[:]); err != nil {
				shutdown()
				return
			}
		}
	}()

	// Server -> SOCKS5 client UDP datagrams
	go func() {
		defer shutdown()
		for {
			srcHost, srcPort, payload, err := framing.ReadUDPDatagram(st)
			if err != nil {
				return
			}
			peerMu.Lock()
			dst := peerAddr
			peerMu.Unlock()
			if dst == nil {
				continue
			}
			pkt, err := EncodeSOCKS5UDPPacket(srcHost, srcPort, payload)
			if err != nil {
				continue
			}
			_, _ = udpConn.WriteToUDP(pkt, dst)
		}
	}()

	// SOCKS5 client -> Tunnel UDP datagrams
	buf := make([]byte, 64*1024)
	for {
		n, src, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if clientIP != nil && src.IP != nil && !clientIP.Equal(src.IP) {
			continue
		}
		dstHost, dstPort, payload, err := DecodeSOCKS5UDPPacket(buf[:n])
		if err != nil {
			continue
		}
		dstEndpoint := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))
		if netguard.IsSameEndpoint(dstEndpoint, dialer.ServerAddr()) {
			log.Printf("loop guard: dropped UDP packet targeting %s", dstEndpoint)
			continue
		}

		peerMu.Lock()
		peerAddr = src
		peerMu.Unlock()

		if err := framing.WriteUDPDatagram(st, dstHost, dstPort, payload); err != nil {
			return
		}
	}
}

// DecodeSOCKS5UDPPacket parses an RFC 1928 UDP relay header + payload.
func DecodeSOCKS5UDPPacket(pkt []byte) (host string, port uint16, payload []byte, err error) {
	if len(pkt) < 4 {
		return "", 0, nil, fmt.Errorf("socks5 udp packet too short (%d)", len(pkt))
	}
	if pkt[2] != 0x00 {
		return "", 0, nil, fmt.Errorf("socks5 udp fragmentation not supported (frag=%d)", pkt[2])
	}
	off := 4
	switch pkt[3] {
	case 0x01: // IPv4
		if len(pkt) < off+4+2 {
			return "", 0, nil, io.ErrUnexpectedEOF
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case 0x03: // Domain
		if len(pkt) < off+1 {
			return "", 0, nil, io.ErrUnexpectedEOF
		}
		dlen := int(pkt[off])
		off++
		if dlen == 0 || len(pkt) < off+dlen+2 {
			return "", 0, nil, io.ErrUnexpectedEOF
		}
		host = string(pkt[off : off+dlen])
		off += dlen
	case 0x04: // IPv6
		if len(pkt) < off+16+2 {
			return "", 0, nil, io.ErrUnexpectedEOF
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	default:
		return "", 0, nil, errUnsupportedATYP
	}
	port = binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return host, port, pkt[off:], nil
}

// EncodeSOCKS5UDPPacket serializes an RFC 1928 UDP relay header + payload.
func EncodeSOCKS5UDPPacket(host string, port uint16, payload []byte) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		u := ip.Unmap()
		if u.Is4() {
			a4 := u.As4()
			pkt := make([]byte, 4+4+2+len(payload))
			pkt[3] = 0x01
			copy(pkt[4:8], a4[:])
			binary.BigEndian.PutUint16(pkt[8:10], port)
			copy(pkt[10:], payload)
			return pkt, nil
		}
		a16 := u.As16()
		pkt := make([]byte, 4+16+2+len(payload))
		pkt[3] = 0x04
		copy(pkt[4:20], a16[:])
		binary.BigEndian.PutUint16(pkt[20:22], port)
		copy(pkt[22:], payload)
		return pkt, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("socks5 invalid UDP host %q", host)
	}
	pkt := make([]byte, 4+1+len(host)+2+len(payload))
	pkt[3] = 0x03
	pkt[4] = byte(len(host))
	copy(pkt[5:], host)
	binary.BigEndian.PutUint16(pkt[5+len(host):], port)
	copy(pkt[5+len(host)+2:], payload)
	return pkt, nil
}

const udpIdleTimeout = 90 * time.Second

func handleServerUDPStream(ctx context.Context, stream *mux.Stream, allowPrivate bool) {
	defer stream.Close()
	udpConn, err := net.ListenPacket("udp", "")
	if err != nil {
		return
	}
	defer udpConn.Close()

	// Reverse path: remote UDP peers -> multiplexed tunnel stream
	go func() {
		defer stream.Close()
		buf := make([]byte, 64*1024)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			ua, ok := addr.(*net.UDPAddr)
			if !ok {
				continue
			}
			host := ua.IP.String()
			if ip, err := netip.ParseAddr(host); err == nil {
				host = ip.Unmap().String()
			}
			if err := framing.WriteUDPDatagram(stream, host, uint16(ua.Port), buf[:n]); err != nil {
				return
			}
		}
	}()

	// Forward path: multiplexed tunnel stream -> remote UDP targets
	for {
		host, port, payload, err := framing.ReadUDPDatagram(stream)
		if err != nil {
			return
		}
		dst, err := netguard.ResolveSafeUDPAddr(ctx, host, port, allowPrivate)
		if err != nil {
			continue
		}
		_ = udpConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		if _, err := udpConn.WriteTo(payload, dst); err != nil {
			return
		}
	}
}
