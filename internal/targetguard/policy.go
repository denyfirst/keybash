// Package targetguard binds outbound TCP dials to approved IP/port pairs.
// NamedTarget also binds DNS results to an independently approved pin set.
// Credential ownership and protocol authentication are separate boundaries.
package targetguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/denyfirst/keybash/internal/addresses"
)

var (
	ErrInvalidPolicy = errors.New("invalid target policy")
	ErrDenied        = errors.New("target denied")
	ErrUnavailable   = errors.New("target unavailable")
)

// Policy is an immutable snapshot. Use a new policy when approvals change.
// The zero value and a nil policy deny every dial.
type Policy struct {
	approved  map[netip.AddrPort]struct{}
	protected []netip.Prefix
	dial      func(context.Context, string, string) (net.Conn, error)
}

// New copies its inputs and refuses invalid or forbidden approvals.
// protected must name deployment-specific database/control networks. The
// built-in exclusions alone do not know the installation's internal layout.
func New(approved []netip.AddrPort, protected []netip.Prefix) (*Policy, error) {
	p := &Policy{
		approved: make(map[netip.AddrPort]struct{}, len(approved)),
	}
	for _, prefix := range protected {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			return nil, ErrInvalidPolicy
		}
		p.protected = append(p.protected, prefix.Masked())
	}
	for _, endpoint := range approved {
		canonical, ok := canonicalEndpoint(endpoint)
		if !ok || p.isProtected(canonical.Addr()) {
			return nil, ErrInvalidPolicy
		}
		p.approved[canonical] = struct{}{}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	p.dial = dialer.DialContext
	return p, nil
}

// DialContext checks the exact address at the point of connection and dials
// a literal IP, never a hostname that can resolve again after approval.
// Returned errors do not include the target address or dialer's diagnostics.
func (p *Policy) DialContext(ctx context.Context, endpoint netip.AddrPort) (net.Conn, error) {
	canonical, ok := p.permitted(endpoint)
	if !ok || ctx == nil || p.dial == nil {
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := p.dial(ctx, "tcp", canonical.String())
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		if cancelErr := ctx.Err(); cancelErr != nil {
			return nil, cancelErr
		}
		return nil, ErrUnavailable
	}
	if conn == nil {
		return nil, ErrUnavailable
	}
	if cancelErr := ctx.Err(); cancelErr != nil {
		_ = conn.Close()
		return nil, cancelErr
	}
	endSilence(conn)
	return conn, nil
}

func (p *Policy) permitted(endpoint netip.AddrPort) (netip.AddrPort, bool) {
	if p == nil {
		return netip.AddrPort{}, false
	}
	canonical, ok := canonicalEndpoint(endpoint)
	if !ok || p.isProtected(canonical.Addr()) {
		return netip.AddrPort{}, false
	}
	if _, approved := p.approved[canonical]; !approved {
		return netip.AddrPort{}, false
	}
	return canonical, true
}

func (p *Policy) isProtected(addr netip.Addr) bool {
	for _, prefix := range p.protected {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// canonicalEndpoint writes an address one way, and refuses what no approval can
// make a server (addresses.Server). A private one it takes.
func canonicalEndpoint(endpoint netip.AddrPort) (netip.AddrPort, bool) {
	if !endpoint.IsValid() || endpoint.Port() == 0 || !addresses.Server(endpoint.Addr()) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port()), true
}
