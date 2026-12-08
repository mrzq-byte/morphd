package wiretap

import (
	"net"
	"sync"
)

const defaultCorkFlushMSS = 1400

// CorkConn wraps a net.Conn to coalesce consecutive TLS record writes within a
// flight (e.g., H2 preface + SETTINGS + WINDOW_UPDATE, or SETTINGS ACK + HEADERS)
// into a single TCP segment write, mimicking BoringSSL/Chrome BIO buffering.
// Outside explicit Cork()/UncorkFlush() brackets, all writes pass straight through
// (so TLS handshakes remain completely unbuffered).
type CorkConn struct {
	net.Conn
	mu     sync.Mutex
	corked bool
	buf    []byte
	mss    int
}

// NewCorkConn wraps conn with a default 1400-byte MSS coalescing threshold.
func NewCorkConn(conn net.Conn) *CorkConn {
	return &CorkConn{
		Conn: conn,
		mss:  defaultCorkFlushMSS,
	}
}

// Cork enables write coalescing until UncorkFlush is called.
func (c *CorkConn) Cork() {
	c.mu.Lock()
	c.corked = true
	c.mu.Unlock()
}

// UncorkFlush disables corking and flushes all buffered TLS records in one Write syscall.
func (c *CorkConn) UncorkFlush() error {
	c.mu.Lock()
	c.corked = false
	if len(c.buf) == 0 {
		c.mu.Unlock()
		return nil
	}
	payload := append([]byte(nil), c.buf...)
	c.buf = c.buf[:0]
	c.mu.Unlock()

	_, err := c.Conn.Write(payload)
	return err
}

func (c *CorkConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if !c.corked {
		// If anything remained buffered, flush before direct write to preserve order.
		var pre []byte
		if len(c.buf) > 0 {
			pre = append([]byte(nil), c.buf...)
			c.buf = c.buf[:0]
		}
		c.mu.Unlock()
		if len(pre) > 0 {
			if _, err := c.Conn.Write(pre); err != nil {
				return 0, err
			}
		}
		return c.Conn.Write(b)
	}

	c.buf = append(c.buf, b...)
	if len(c.buf) < c.mss {
		c.mu.Unlock()
		return len(b), nil
	}
	payload := append([]byte(nil), c.buf...)
	c.buf = c.buf[:0]
	c.mu.Unlock()

	if _, err := c.Conn.Write(payload); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *CorkConn) Close() error {
	_ = c.UncorkFlush()
	return c.Conn.Close()
}

// CloseWrite delegates to the underlying CloseWrite if supported (required by REALITY).
func (c *CorkConn) CloseWrite() error {
	_ = c.UncorkFlush()
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
