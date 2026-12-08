package eval

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// WorkloadSignatureSizes lists the exact raw outer TLS wire lengths (+22B overhead)
// of the adversarial workloads' inner messages.
var WorkloadSignatureSizes = []int{
	36 + 22,   // 58: SSH 36B keystroke
	52 + 22,   // 74: SSH 52B packet
	68 + 22,   // 90: SSH 68B packet
	517 + 22,  // 539: TLS-in-TLS inner ClientHello
	8192 + 22, // 8214: Go 8 KiB chunk spike
}

// HighEntropySignatureSizes lists distinctive non-coincidental inner payload
// signatures (TLS-in-TLS 517B ClientHello and Go 8192B chunk).
var HighEntropySignatureSizes = []int{
	517 + 22,  // 539
	8192 + 22, // 8214
}

// startMockUpstreams starts three local TCP mock servers corresponding to the
// three side-channel workloads, returning their addresses and a cleanup function.
type mockUpstreams struct {
	sshAddr  string
	tlsAddr  string
	bulkAddr string
	bulkHash [32]byte
	bulkLen  int
	closeFn  func()
}

func startMockUpstreams() (*mockUpstreams, error) {
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		sshLn.Close()
		return nil, err
	}
	bulkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		sshLn.Close()
		tlsLn.Close()
		return nil, err
	}

	bulkPayload := make([]byte, 256*1024)
	for i := range bulkPayload {
		bulkPayload[i] = byte((i*73 + 19) & 0xFF)
	}
	bulkHash := sha256.Sum256(bulkPayload)

	var wg sync.WaitGroup

	// 1. SSH-Interactive mock: echoes each small frame after a 25ms server RTT.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := sshLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						time.Sleep(15 * time.Millisecond)
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// 2. TLS-in-TLS + 180ms slow upstream mock:
	// Reads 517B inner ClientHello -> sleeps 180ms -> writes 4280B inner ServerHello+Cert -> reads 120B inner GET -> writes 24 KiB response.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				ch := make([]byte, 517)
				if _, err := io.ReadFull(conn, ch); err != nil {
					return
				}
				time.Sleep(180 * time.Millisecond)
				sh := make([]byte, 4280)
				for i := range sh {
					sh[i] = byte(i ^ 0x5A)
				}
				if _, err := conn.Write(sh); err != nil {
					return
				}
				req := make([]byte, 120)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				resp := make([]byte, 24*1024)
				for i := range resp {
					resp[i] = byte(i + 3)
				}
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	// 3. Bulk-8K-Copy mock: reads 16B trigger, then writes 256 KiB in strict 8192B chunks (testing 8K spike).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := bulkLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var req [16]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				for off := 0; off < len(bulkPayload); off += 8192 {
					end := off + 8192
					if end > len(bulkPayload) {
						end = len(bulkPayload)
					}
					if _, err := conn.Write(bulkPayload[off:end]); err != nil {
						return
					}
					time.Sleep(1 * time.Millisecond)
				}
			}(c)
		}
	}()

	return &mockUpstreams{
		sshAddr:  sshLn.Addr().String(),
		tlsAddr:  tlsLn.Addr().String(),
		bulkAddr: bulkLn.Addr().String(),
		bulkHash: bulkHash,
		bulkLen:  len(bulkPayload),
		closeFn: func() {
			_ = sshLn.Close()
			_ = tlsLn.Close()
			_ = bulkLn.Close()
			wg.Wait()
		},
	}, nil
}

func runSSHWorkload(dialStream func(addr string) (net.Conn, error), addr string, rounds int) error {
	c, err := dialStream(addr)
	if err != nil {
		return err
	}
	defer c.Close()

	sizes := []int{36, 52, 68}
	buf := make([]byte, 256)
	for i := 0; i < rounds; i++ {
		sz := sizes[i%len(sizes)]
		pkt := make([]byte, sz)
		binary.BigEndian.PutUint32(pkt[:4], uint32(i+1))
		for j := 4; j < sz; j++ {
			pkt[j] = byte(i + j)
		}
		if _, err := c.Write(pkt); err != nil {
			return fmt.Errorf("ssh write %d: %w", i, err)
		}
		if _, err := io.ReadFull(c, buf[:sz]); err != nil {
			return fmt.Errorf("ssh read %d: %w", i, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

func runTLSInTLSWorkload(dialStream func(addr string) (net.Conn, error), addr string) error {
	c, err := dialStream(addr)
	if err != nil {
		return err
	}
	defer c.Close()

	ch := make([]byte, 517)
	for i := range ch {
		ch[i] = byte(i + 1)
	}
	if _, err := c.Write(ch); err != nil {
		return fmt.Errorf("tls-in-tls write ClientHello: %w", err)
	}
	sh := make([]byte, 4280)
	if _, err := io.ReadFull(c, sh); err != nil {
		return fmt.Errorf("tls-in-tls read ServerHello: %w", err)
	}
	req := make([]byte, 120)
	if _, err := c.Write(req); err != nil {
		return fmt.Errorf("tls-in-tls write req: %w", err)
	}
	resp := make([]byte, 24*1024)
	if _, err := io.ReadFull(c, resp); err != nil {
		return fmt.Errorf("tls-in-tls read resp: %w", err)
	}
	return nil
}

func runBulk8KWorkload(dialStream func(addr string) (net.Conn, error), addr string, expectedLen int, expectedHash [32]byte) error {
	c, err := dialStream(addr)
	if err != nil {
		return err
	}
	defer c.Close()

	if _, err := c.Write([]byte("GET_BULK_256K_8K")); err != nil {
		return fmt.Errorf("bulk write trigger: %w", err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		return fmt.Errorf("bulk readAll: %w", err)
	}
	if len(got) != expectedLen {
		return fmt.Errorf("bulk len mismatch: got %d want %d", len(got), expectedLen)
	}
	if sha256.Sum256(got) != expectedHash {
		return fmt.Errorf("bulk sha256 mismatch")
	}
	return nil
}
