package xrayadapter

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"time"

	"github.com/xtls/reality"

	"github.com/mrzq-byte/morphd/pkg/mux"
	"github.com/mrzq-byte/morphd/pkg/netguard"
	"github.com/mrzq-byte/morphd/pkg/profiler"
	"github.com/mrzq-byte/morphd/pkg/realityx"
	"github.com/mrzq-byte/morphd/pkg/shaper"
	"github.com/mrzq-byte/morphd/pkg/wiretap"
)

const (
	clientKeepaliveProbe  = 20 * time.Second
	clientReadIdleTimeout = 90 * time.Second
	serverReadIdleTimeout = 180 * time.Second
)

// Options configures the SNI-Morph + REALITY transport adapter for Xray-core integration
// or standalone tunnel execution.
type Options struct {
	REALITY     realityx.Config
	Profile     *profiler.SNIProfile
	Mode        shaper.Mode
	MaxConns    int
	RequireAuth bool
	Recorder    *wiretap.Recorder // optional passive wire observer
}

// DeriveSessionSeed mixes REALITY AuthKey with optional user-configured MorphSeed.
func DeriveSessionSeed(authKey []byte, morphSeedHex string) []byte {
	userSeed, _ := hex.DecodeString(morphSeedHex)
	ikm := append(append([]byte{}, authKey...), userSeed...)
	seed, err := hkdf.Key(sha256.New, ikm, nil, "sni-morph-xray-session", 32)
	if err != nil {
		return ikm
	}
	return seed
}

// WrapClientConn wraps an established REALITY client connection with SNI-Morph.
func WrapClientConn(tlsConn net.Conn, authKey []byte, opts Options) *shaper.ShapedConn {
	return WrapClientConnWithCork(tlsConn, authKey, opts, nil)
}

// WrapClientConnWithCork wraps an established REALITY client connection with SNI-Morph and optional TCP corking.
func WrapClientConnWithCork(tlsConn net.Conn, authKey []byte, opts Options, corker shaper.Corker) *shaper.ShapedConn {
	prof := opts.Profile
	if prof == nil {
		prof = profiler.DefaultHTTPSProfile(opts.REALITY.ServerName, opts.REALITY.Dest)
	}
	return shaper.NewShapedConn(tlsConn, shaper.Config{
		Mode:            opts.Mode,
		Profile:         prof,
		IsServer:        false,
		Seed:            DeriveSessionSeed(authKey, opts.REALITY.MorphSeed),
		Corker:          corker,
		KeepaliveProbe:  clientKeepaliveProbe,
		ReadIdleTimeout: clientReadIdleTimeout,
	})
}

// WrapServerConn wraps an established REALITY server connection with SNI-Morph.
func WrapServerConn(rConn *reality.Conn, opts Options) *shaper.ShapedConn {
	return WrapServerConnWithCork(rConn, opts, nil)
}

// WrapServerConnWithCork wraps an established REALITY server connection with SNI-Morph and optional TCP corking.
func WrapServerConnWithCork(rConn *reality.Conn, opts Options, corker shaper.Corker) *shaper.ShapedConn {
	prof := opts.Profile
	if prof == nil {
		prof = profiler.DefaultHTTPSProfile(opts.REALITY.ServerName, opts.REALITY.Dest)
	}
	return shaper.NewShapedConn(rConn, shaper.Config{
		Mode:            opts.Mode,
		Profile:         prof,
		IsServer:        true,
		Seed:            DeriveSessionSeed(rConn.AuthKey, opts.REALITY.MorphSeed),
		Corker:          corker,
		DisableIdlePing: true,
		ReadIdleTimeout: serverReadIdleTimeout,
	})
}

// Dialer dials REALITY + SNI-Morph sessions and multiplexes outbound streams via mux.Pool.
type Dialer struct {
	serverAddr string
	opts       Options
	pool       *mux.Pool
}

// NewDialer constructs a pooled REALITY + SNI-Morph dialer targeting serverAddr.
func NewDialer(serverAddr string, opts Options) (*Dialer, error) {
	if opts.Profile == nil {
		opts.Profile = profiler.DefaultHTTPSProfile(opts.REALITY.ServerName, opts.REALITY.Dest)
	}
	if opts.Mode == "" {
		opts.Mode = shaper.ModeSNIAdaptive
	}
	d := &Dialer{
		serverAddr: serverAddr,
		opts:       opts,
	}
	pool, err := mux.NewPool(mux.PoolConfig{
		MaxConns:        opts.MaxConns,
		MaxConnBytesMin: opts.Profile.MaxConnBytesMin,
		MaxConnBytesMax: opts.Profile.MaxConnBytesMax,
		MaxConnAgeMin:   time.Duration(opts.Profile.MaxConnAgeMinSec) * time.Second,
		MaxConnAgeMax:   time.Duration(opts.Profile.MaxConnAgeMaxSec) * time.Second,
		DialSession:     d.dialSession,
	})
	if err != nil {
		return nil, err
	}
	d.pool = pool
	return d, nil
}

func (d *Dialer) dialSession(ctx context.Context) (*mux.Session, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", d.serverAddr)
	if err != nil {
		return nil, err
	}
	var underlying net.Conn = raw
	if d.opts.Recorder != nil {
		underlying = wiretap.NewClientTapConn(raw, d.opts.Recorder)
	}
	cork := wiretap.NewCorkConn(underlying)
	uConn, authKey, err := realityx.DialREALITY(ctx, cork, &d.opts.REALITY)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if d.opts.Recorder != nil {
		d.opts.Recorder.MarkAppStart()
	}
	sc := WrapClientConnWithCork(uConn, authKey, d.opts, cork)
	seed := DeriveSessionSeed(authKey, d.opts.REALITY.MorphSeed)
	return mux.NewSessionWithConfig(sc, mux.SessionConfig{
		IsServer:   false,
		AuthSecret: seed,
	}), nil
}

// DialStream opens a multiplexed tunnel TCP stream to targetAddr ("host:port"),
// rejecting targets that match the tunnel server endpoint to prevent routing loops.
func (d *Dialer) DialStream(ctx context.Context, targetAddr string) (*mux.Stream, error) {
	if netguard.IsSameEndpoint(targetAddr, d.serverAddr) {
		return nil, netguard.ErrLoopDetected
	}
	return d.pool.OpenStream(ctx, targetAddr)
}

// DialUDPStream opens a multiplexed tunnel UDP relay stream.
func (d *Dialer) DialUDPStream(ctx context.Context) (*mux.Stream, error) {
	return d.pool.OpenUDPStream(ctx)
}

// ServerAddr returns the configured remote morphd server host:port.
func (d *Dialer) ServerAddr() string {
	return d.serverAddr
}

// Pool exposes the underlying mux.Pool for metrics or inspection.
func (d *Dialer) Pool() *mux.Pool {
	return d.pool
}

// Close closes all pooled sessions.
func (d *Dialer) Close() error {
	return d.pool.Close()
}

// Listener accepts REALITY connections, wraps them with SNI-Morph, and yields mux.Sessions.
type Listener struct {
	ln       net.Listener
	rCfg     *reality.Config
	opts     Options
	replay   *mux.ReplayFilter
	acceptCh chan *mux.Session
	stopCh   chan struct{}
}

// Listen starts a REALITY + SNI-Morph listener on listenAddr.
func Listen(listenAddr string, opts Options) (*Listener, error) {
	if opts.Profile == nil {
		opts.Profile = profiler.DefaultHTTPSProfile(opts.REALITY.ServerName, opts.REALITY.Dest)
	}
	if opts.Mode == "" {
		opts.Mode = shaper.ModeSNIAdaptive
	}
	rCfg, err := realityx.WarmupServerConfig(&opts.REALITY)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		ln:       ln,
		rCfg:     rCfg,
		opts:     opts,
		replay:   mux.NewReplayFilter(),
		acceptCh: make(chan *mux.Session, 32),
		stopCh:   make(chan struct{}),
	}
	go l.acceptLoop()
	return l, nil
}

func (l *Listener) Addr() net.Addr {
	return l.ln.Addr()
}

func (l *Listener) Close() error {
	select {
	case <-l.stopCh:
	default:
		close(l.stopCh)
	}
	return l.ln.Close()
}

func (l *Listener) acceptLoop() {
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			var underlying net.Conn = c
			if l.opts.Recorder != nil {
				underlying = wiretap.NewServerTapConn(c, l.opts.Recorder)
			}
			cork := wiretap.NewCorkConn(underlying)
			// Intentionally do not set a deadline on c here: reality.Server() handles
			// unauthenticated probes by proxying the full fallback lifecycle to Dest
			// (where Dest enforces its own idle timeout). A hard deadline here would
			// prematurely sever legitimate fallback connections and create an active-probe
			// fingerprint. Authenticated session liveness is handled post-handshake
			// by ShapedConn.ReadIdleTimeout.
			rConn, err := realityx.AcceptREALITY(context.Background(), cork, l.rCfg)
			if err != nil {
				_ = c.Close()
				return
			}
			sc := WrapServerConnWithCork(rConn, l.opts, cork)
			seed := DeriveSessionSeed(rConn.AuthKey, l.opts.REALITY.MorphSeed)
			sess := mux.NewSessionWithConfig(sc, mux.SessionConfig{
				IsServer:     true,
				AuthSecret:   seed,
				RequireAuth:  l.opts.RequireAuth,
				ReplayFilter: l.replay,
			})
			select {
			case l.acceptCh <- sess:
			case <-l.stopCh:
				_ = sess.Close()
			}
		}(raw)
	}
}

// AcceptSession blocks until an authenticated REALITY client connects and returns
// its multiplexed Session (unauthenticated probes are transparently forwarded to Dest concurrently).
func (l *Listener) AcceptSession(ctx context.Context) (*mux.Session, error) {
	select {
	case sess := <-l.acceptCh:
		return sess, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.stopCh:
		return nil, net.ErrClosed
	}
}
