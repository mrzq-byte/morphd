package mux

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"
)

const (
	extraDialTimeout = 15 * time.Second
	extraDialBackoff = 5 * time.Second
)

// PoolConfig configures N-to-M connection pooling and automatic lifecycle rotation.
type PoolConfig struct {
	MaxConns        int
	MaxConnBytesMin int64
	MaxConnBytesMax int64
	MaxConnAgeMin   time.Duration
	MaxConnAgeMax   time.Duration
	ReapInterval    time.Duration
	DialSession     func(ctx context.Context) (*Session, error)
}

func (c *PoolConfig) normalize() {
	if c.MaxConns <= 0 {
		c.MaxConns = 2
	}
	if c.MaxConnBytesMin <= 0 {
		c.MaxConnBytesMin = 8 * 1024 * 1024
	}
	if c.MaxConnBytesMax < c.MaxConnBytesMin {
		c.MaxConnBytesMax = c.MaxConnBytesMin * 2
	}
	if c.MaxConnAgeMin <= 0 {
		c.MaxConnAgeMin = 90 * time.Second
	}
	if c.MaxConnAgeMax < c.MaxConnAgeMin {
		c.MaxConnAgeMax = 300 * time.Second
	}
	if c.ReapInterval <= 0 {
		c.ReapInterval = 15 * time.Second
	}
}

type pooledSession struct {
	sess     *Session
	maxBytes int64
	maxAge   time.Duration
}

// Pool maintains up to MaxConns active REALITY+Shaper sessions and transparently
// rotates sessions whose transferred bytes or age exceed randomized SNI thresholds.
type Pool struct {
	cfg PoolConfig

	mu             sync.Mutex
	active         []*pooledSession
	rrIndex        int
	closed         bool
	rotates        int
	dialing        int
	dialDone       chan struct{}
	lastBgDialFail time.Time
	stopCh         chan struct{}
	stopOnce       sync.Once
}

// NewPool creates a new connection Pool.
func NewPool(cfg PoolConfig) (*Pool, error) {
	if cfg.DialSession == nil {
		return nil, errors.New("mux: PoolConfig.DialSession is required")
	}
	cfg.normalize()
	p := &Pool{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
	go p.reapLoop()
	return p, nil
}

// OpenStream opens a multiplexed TCP stream to targetAddr across an active session,
// dialing or rotating sessions automatically as needed.
func (p *Pool) OpenStream(ctx context.Context, targetAddr string) (*Stream, error) {
	return p.openWith(ctx, func(sess *Session) (*Stream, error) {
		return sess.OpenStream(targetAddr)
	})
}

// OpenUDPStream opens a multiplexed UDP relay stream across an active session.
func (p *Pool) OpenUDPStream(ctx context.Context) (*Stream, error) {
	return p.openWith(ctx, func(sess *Session) (*Stream, error) {
		return sess.OpenUDPStream()
	})
}

func (p *Pool) openWith(ctx context.Context, openFn func(*Session) (*Stream, error)) (*Stream, error) {
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := p.pickOrDial(ctx)
		if err != nil {
			return nil, err
		}
		st, err := openFn(sess)
		if err == nil {
			return st, nil
		}
		// Session died concurrently; retire and retry once.
		p.retireSession(sess)
	}
	return nil, ErrSessionClosed
}

// RotateCount returns the number of session rotations triggered by byte/age limits.
func (p *Pool) RotateCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rotates
}

// ActiveSessionCount returns the number of currently active non-draining sessions.
func (p *Pool) ActiveSessionCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.active)
}

// Close closes all active sessions in the pool.
func (p *Pool) Close() error {
	p.stopOnce.Do(func() { close(p.stopCh) })
	p.mu.Lock()
	p.closed = true
	if p.dialDone != nil {
		close(p.dialDone)
		p.dialDone = nil
	}
	list := append([]*pooledSession(nil), p.active...)
	p.active = nil
	p.mu.Unlock()

	var firstErr error
	for _, ps := range list {
		if err := ps.sess.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *Pool) pickOrDial(ctx context.Context) (*Session, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, ErrSessionClosed
		}

		// Prune dead or limit-exceeded sessions.
		p.pruneLocked()

		needExtraDial := false
		if len(p.active) > 0 && len(p.active)+p.dialing < p.cfg.MaxConns {
			totalStreams := 0
			for _, ps := range p.active {
				totalStreams += ps.sess.ActiveStreams()
			}
			if totalStreams >= len(p.active)*2 {
				needExtraDial = true
			}
		}

		if len(p.active) > 0 {
			if needExtraDial && time.Since(p.lastBgDialFail) >= extraDialBackoff {
				p.beginDialLocked()
				go p.backgroundDial()
			}
			ps := p.active[p.rrIndex%len(p.active)]
			p.rrIndex++
			p.mu.Unlock()
			return ps.sess, nil
		}

		// Singleflight: if a dial is already in flight and we have no active session yet, wait for it.
		if len(p.active) == 0 && p.dialing > 0 {
			waitCh := p.dialDone
			p.mu.Unlock()
			if waitCh == nil {
				continue
			}
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		// Claim a dial slot.
		p.beginDialLocked()
		p.mu.Unlock()

		sess, err := p.cfg.DialSession(ctx)

		p.mu.Lock()
		p.endDialLocked()
		if err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if p.closed {
			p.mu.Unlock()
			_ = sess.Close()
			return nil, ErrSessionClosed
		}
		p.active = append(p.active, p.newPooled(sess))
		p.mu.Unlock()
		return sess, nil
	}
}

func (p *Pool) beginDialLocked() {
	p.dialing++
	if p.dialDone == nil {
		p.dialDone = make(chan struct{})
	}
}

func (p *Pool) endDialLocked() {
	p.dialing--
	if p.dialDone != nil {
		close(p.dialDone)
		if p.dialing > 0 && !p.closed {
			p.dialDone = make(chan struct{})
		} else {
			p.dialDone = nil
		}
	}
}

func (p *Pool) newPooled(sess *Session) *pooledSession {
	maxB := p.cfg.MaxConnBytesMin
	if span := p.cfg.MaxConnBytesMax - p.cfg.MaxConnBytesMin; span > 0 {
		maxB += rand.Int64N(span + 1)
	}
	maxA := p.cfg.MaxConnAgeMin
	if span := p.cfg.MaxConnAgeMax - p.cfg.MaxConnAgeMin; span > 0 {
		maxA += time.Duration(rand.Int64N(int64(span) + 1))
	}
	return &pooledSession{
		sess:     sess,
		maxBytes: maxB,
		maxAge:   maxA,
	}
}

func (p *Pool) backgroundDial() {
	ctx, cancel := context.WithTimeout(context.Background(), extraDialTimeout)
	defer cancel()
	sess, err := p.cfg.DialSession(ctx)
	p.mu.Lock()
	p.endDialLocked()
	if err != nil {
		p.lastBgDialFail = time.Now()
		p.mu.Unlock()
		return
	}
	if p.closed || len(p.active) >= p.cfg.MaxConns {
		p.mu.Unlock()
		_ = sess.Close()
		return
	}
	p.active = append(p.active, p.newPooled(sess))
	p.mu.Unlock()
}

func (p *Pool) pruneLocked() {
	kept := p.active[:0]
	for _, ps := range p.active {
		if ps.sess.IsClosed() {
			continue
		}
		overBytes := ps.sess.BytesTransferred() >= ps.maxBytes
		overAge := time.Since(ps.sess.CreatedAt()) >= ps.maxAge
		if overBytes || overAge {
			p.rotates++
			ps.sess.DrainAndCloseWhenIdle()
			continue
		}
		kept = append(kept, ps)
	}
	p.active = kept
}

func (p *Pool) reapLoop() {
	ticker := time.NewTicker(p.cfg.ReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.mu.Lock()
			if !p.closed {
				p.pruneLocked()
			}
			p.mu.Unlock()
		}
	}
}

func (p *Pool) retireSession(sess *Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, ps := range p.active {
		if ps.sess == sess {
			p.active = append(p.active[:i], p.active[i+1:]...)
			ps.sess.DrainAndCloseWhenIdle()
			return
		}
	}
}
