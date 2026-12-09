package realityx

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/xtls/reality"
	utls "github.com/xtls/utls"
)

// Config holds parameters for REALITY client and server setup.
type Config struct {
	Dest       string
	ServerName string
	PrivateKey string // 32-byte X25519 key in hex
	PublicKey  string // 32-byte X25519 key in hex
	ShortId     string // up to 8 bytes in hex (16 hex chars)
	MorphSeed   string // optional hex seed for shaper perturbation
	Fingerprint string // uTLS fingerprint: chrome | firefox | safari | ios | edge | randomized
	Show        bool
}

// ParseFingerprint maps a user-friendly fingerprint name to a uTLS ClientHelloID.
func ParseFingerprint(name string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "chrome", "auto":
		return utls.HelloChrome_Auto
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "randomized", "random":
		return utls.HelloRandomized
	default:
		return utls.HelloChrome_Auto
	}
}

// GenerateKeys creates a fresh X25519 keypair and 8-byte ShortId encoded as hex strings.
func GenerateKeys() (privHex, pubHex, shortIdHex string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	var sid [8]byte
	if _, err := io.ReadFull(rand.Reader, sid[:]); err != nil {
		return "", "", "", err
	}
	return hex.EncodeToString(priv.Bytes()),
		hex.EncodeToString(priv.PublicKey().Bytes()),
		hex.EncodeToString(sid[:]),
		nil
}

// ParsePrivateKey decodes a hex-encoded X25519 private key.
func ParsePrivateKey(hexKey string) (*ecdh.PrivateKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil {
		return nil, fmt.Errorf("realityx: invalid private key hex: %w", err)
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

// ParsePublicKey decodes a hex-encoded X25519 public key.
func ParsePublicKey(hexKey string) (*ecdh.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil {
		return nil, fmt.Errorf("realityx: invalid public key hex: %w", err)
	}
	return ecdh.X25519().NewPublicKey(raw)
}

// ParseShortId decodes a hex-encoded ShortId (up to 8 bytes, zero-padded on the right).
func ParseShortId(hexID string) ([8]byte, error) {
	var sid [8]byte
	cleaned := strings.TrimSpace(hexID)
	if cleaned == "" {
		return sid, nil
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return sid, fmt.Errorf("realityx: invalid shortId hex: %w", err)
	}
	if len(raw) > 8 {
		return sid, fmt.Errorf("realityx: shortId too long (%d bytes > 8)", len(raw))
	}
	copy(sid[:], raw)
	return sid, nil
}

// WarmupServerConfig builds a *reality.Config with DynamicRecordSizingDisabled=true
// and pre-probes dest post-handshake record lengths so AcceptREALITY does not stall.
func WarmupServerConfig(cfg *Config) (*reality.Config, error) {
	priv, err := ParsePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	sid, err := ParseShortId(cfg.ShortId)
	if err != nil {
		return nil, err
	}
	sni := cfg.ServerName
	if sni == "" {
		host, _, err := net.SplitHostPort(cfg.Dest)
		if err != nil {
			sni = cfg.Dest
		} else {
			sni = host
		}
	}
	dialer := &net.Dialer{Timeout: 18 * time.Second}
	rCfg := &reality.Config{
		DialContext:                 dialer.DialContext,
		Show:                        cfg.Show,
		Type:                        "tcp",
		Dest:                        cfg.Dest,
		ServerNames:                 map[string]bool{sni: true},
		PrivateKey:                  priv,
		MaxTimeDiff:                 120 * time.Second,
		ShortIds:                    map[[8]byte]bool{sid: true},
		NextProtos:                  nil,
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
	}

	reality.DetectPostHandshakeRecordsLens(rCfg)

	// Wait briefly for target post-handshake record detection (key format: dest + " " + sni + " 2").
	probeKey := cfg.Dest + " " + sni + " 2"
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if val, ok := reality.GlobalPostHandshakeRecordsLens.Load(probeKey); ok {
			if _, ready := val.([]int); ready {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return rCfg, nil
}

// AcceptREALITY runs the REALITY server handshake on rawConn.
// Unauthenticated connections are transparently forwarded to Dest by reality.Server
// and return an error here.
func AcceptREALITY(ctx context.Context, rawConn net.Conn, rCfg *reality.Config) (*reality.Conn, error) {
	return reality.Server(ctx, rawConn, rCfg)
}

// DialREALITY performs the REALITY client handshake over rawConn using the configured uTLS
// fingerprint (defaulting to HelloChrome_Auto) with DynamicRecordSizingDisabled=true,
// returning the authenticated *utls.UConn and AuthKey.
func DialREALITY(ctx context.Context, rawConn net.Conn, cfg *Config) (*utls.UConn, []byte, error) {
	pub, err := ParsePublicKey(cfg.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	sid, err := ParseShortId(cfg.ShortId)
	if err != nil {
		return nil, nil, err
	}
	sni := cfg.ServerName
	if sni == "" {
		host, _, err := net.SplitHostPort(cfg.Dest)
		if err != nil {
			sni = cfg.Dest
		} else {
			sni = host
		}
	}

	var (
		authKey  []byte
		verified bool
	)

	utlsCfg := &utls.Config{
		ServerName:                  sni,
		InsecureSkipVerify:          true,
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("realityx: empty peer certificate chain")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			if edPub, ok := cert.PublicKey.(ed25519.PublicKey); ok && len(authKey) == 32 {
				h := hmac.New(sha512.New, authKey)
				h.Write(edPub)
				if hmac.Equal(h.Sum(nil), cert.Signature) {
					verified = true
					return nil
				}
			}
			opts := x509.VerifyOptions{
				DNSName:       sni,
				Intermediates: x509.NewCertPool(),
			}
			for _, raw := range rawCerts[1:] {
				if ic, err := x509.ParseCertificate(raw); err == nil {
					opts.Intermediates.AddCert(ic)
				}
			}
			if _, err := cert.Verify(opts); err != nil {
				return err
			}
			return nil
		},
	}

	uConn := utls.UClient(rawConn, utlsCfg, ParseFingerprint(cfg.Fingerprint))
	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, nil, fmt.Errorf("realityx: BuildHandshakeState failed: %w", err)
	}

	hello := uConn.HandshakeState.Hello
	if len(hello.Raw) < 39+32 {
		return nil, nil, fmt.Errorf("realityx: unexpected ClientHello.Raw length %d", len(hello.Raw))
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // AAD must have zeroed SessionId (matches server)
	hello.SessionId[0] = 1
	hello.SessionId[1] = 0
	hello.SessionId[2] = 0
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], sid[:])

	ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, nil, errors.New("realityx: client fingerprint lacks TLS 1.3 ECDHE keyshare")
	}
	sharedKey, err := ecdhe.ECDH(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("realityx: ECDH failed: %w", err)
	}
	authKey, err = hkdf.Key(sha256.New, sharedKey, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, nil, fmt.Errorf("realityx: HKDF failed: %w", err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:32], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, nil, err
	}
	if !verified {
		// Briefly mimic a normal client drain before closing when a real cert was returned (MITM/probe).
		go func() {
			_ = uConn.SetReadDeadline(time.Now().Add(4 * time.Second))
			_, _ = io.Copy(io.Discard, io.LimitReader(uConn, 1024))
			_ = uConn.Close()
		}()
		return nil, nil, errors.New("realityx: received real certificate instead of REALITY auth (potential MITM or wrong key)")
	}
	return uConn, authKey, nil
}
