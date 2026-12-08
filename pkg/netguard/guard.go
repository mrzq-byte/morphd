package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	// ErrLoopDetected is returned when a tunnel target resolves to the tunnel server's own endpoint.
	ErrLoopDetected = errors.New("netguard: target matches tunnel server endpoint (routing loop)")
	// ErrPrivateAddressBlocked is returned when a server blocks access to loopback, link-local, or private/CGNAT IPs.
	ErrPrivateAddressBlocked = errors.New("netguard: private/loopback target blocked")
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsSameEndpoint reports whether targetAddr and serverAddr refer to the same host:port,
// unmapping IPv4-in-IPv6 forms (e.g., [::ffff:1.2.3.4]:443 vs 1.2.3.4:443).
func IsSameEndpoint(targetAddr, serverAddr string) bool {
	th, tp, err1 := net.SplitHostPort(strings.TrimSpace(targetAddr))
	sh, sp, err2 := net.SplitHostPort(strings.TrimSpace(serverAddr))
	if err1 != nil || err2 != nil || tp == "" || tp != sp {
		return false
	}
	if strings.EqualFold(th, sh) {
		return true
	}
	ta, errA := netip.ParseAddr(th)
	sa, errB := netip.ParseAddr(sh)
	if errA == nil && errB == nil {
		return ta.Unmap() == sa.Unmap()
	}
	return false
}

// IsBlockedIP reports whether ip is non-public (loopback, RFC1918 private, link-local,
// multicast, unspecified, or CGNAT 100.64.0.0/10).
func IsBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if cgnatPrefix.Contains(ip) {
		return true
	}
	return false
}

// DialSafeTCP dials addr over TCP, optionally blocking loopback/private/CGNAT destinations
// using upfront resolution + direct IP dialing to prevent DNS-rebinding TOCTOU.
func DialSafeTCP(ctx context.Context, addr string, timeout time.Duration, allowPrivate bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("netguard: invalid address %q: %w", addr, err)
	}
	if allowPrivate {
		d := &net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, "tcp", addr)
	}

	ips, err := resolveCheckedIPs(ctx, host, timeout, false)
	if err != nil {
		return nil, err
	}

	d := &net.Dialer{Timeout: timeout}
	var lastErr error
	for _, ip := range ips {
		dialTarget := net.JoinHostPort(ip.String(), portStr)
		conn, err := d.DialContext(ctx, "tcp", dialTarget)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("netguard: no reachable IP for %q", addr)
	}
	return nil, lastErr
}

// ResolveSafeUDPAddr resolves host:port to a *net.UDPAddr, enforcing public-IP checks
// unless allowPrivate is true.
func ResolveSafeUDPAddr(ctx context.Context, host string, port uint16, allowPrivate bool) (*net.UDPAddr, error) {
	if allowPrivate {
		if ip, err := netip.ParseAddr(host); err == nil {
			return &net.UDPAddr{IP: net.IP(ip.Unmap().AsSlice()), Port: int(port)}, nil
		}
		ips, err := resolveCheckedIPs(ctx, host, 5*time.Second, true)
		if err != nil {
			return nil, err
		}
		return &net.UDPAddr{IP: net.IP(ips[0].AsSlice()), Port: int(port)}, nil
	}

	ips, err := resolveCheckedIPs(ctx, host, 5*time.Second, false)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: net.IP(ips[0].AsSlice()), Port: int(port)}, nil
}

func resolveCheckedIPs(ctx context.Context, host string, timeout time.Duration, allowPrivate bool) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		u := ip.Unmap()
		if !allowPrivate && IsBlockedIP(u) {
			return nil, fmt.Errorf("%w: %s", ErrPrivateAddressBlocked, u)
		}
		return []netip.Addr{u}, nil
	}

	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rawIPs, err := net.DefaultResolver.LookupNetIP(rCtx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(rawIPs) == 0 {
		return nil, fmt.Errorf("netguard: no IP records for %q", host)
	}
	out := make([]netip.Addr, 0, len(rawIPs))
	for _, raw := range rawIPs {
		u := raw.Unmap()
		if !allowPrivate && IsBlockedIP(u) {
			return nil, fmt.Errorf("%w: %s -> %s", ErrPrivateAddressBlocked, host, u)
		}
		out = append(out, u)
	}
	return out, nil
}
