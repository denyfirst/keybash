package targetguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const maxTargetAddresses = 16

// dialTime bounds one attempt, over every address.
const dialTime = 5 * time.Second

// NamedTarget is an immutable hostname/port/pin snapshot. The name is for the
// server's identity and for people: it is never looked up (ADR 0002). Pins must
// come from independently trusted configuration. A nil or zero target denies
// access. Recreate the target when approvals change.
type NamedTarget struct {
	policy *Policy
	host   string
	port   uint16
	// pins are its approved addresses, each once, in the order they were given.
	pins    []netip.Addr
	literal bool // set only by NewAddressTarget: the host is the address
}

// NewAddressTarget approves one literal address and port for a server that has
// no DNS name, which is common on a small office network. The policy still
// decides at the dial. Hostname returns the canonical address, a label only: the
// connection's identity remains its approved host key or exact certificate.
func NewAddressTarget(policy *Policy, address netip.Addr, port uint16) (*NamedTarget, error) {
	if port == 0 || !address.IsValid() || address.Zone() != "" {
		return nil, ErrInvalidPolicy
	}
	endpoint, allowed := policy.permitted(netip.AddrPortFrom(address, port))
	if !allowed {
		return nil, ErrInvalidPolicy
	}
	return &NamedTarget{policy: policy, host: endpoint.Addr().String(), port: port,
		pins: []netip.Addr{endpoint.Addr()}, literal: true}, nil
}

// Literal reports whether the target is a bare address with no DNS name, so no
// identity check may rely on a name.
func (t *NamedTarget) Literal() bool { return t != nil && t.literal }

// NewNamedTarget validates every pin against the installation policy and copies
// the pin set. host is an ASCII DNS name (IDNA A-labels may be supplied), not a
// URL, host:port, or IP literal. An optional root dot is normalized away.
func NewNamedTarget(policy *Policy, host string, port uint16, pins []netip.Addr) (*NamedTarget, error) {
	host, ok := canonicalHostname(host)
	if !ok || port == 0 || len(pins) == 0 || len(pins) > maxTargetAddresses {
		return nil, ErrInvalidPolicy
	}
	target := &NamedTarget{policy: policy, host: host, port: port}
	for _, addr := range pins {
		endpoint, allowed := policy.permitted(netip.AddrPortFrom(addr, port))
		if !allowed {
			return nil, ErrInvalidPolicy
		}
		if !slices.Contains(target.pins, endpoint.Addr()) {
			target.pins = append(target.pins, endpoint.Addr())
		}
	}
	return target, nil
}

// Hostname returns the canonical logical identity for later SSH/TLS verification.
// Dialing a pinned IP does not authenticate the server behind that address.
func (t *NamedTarget) Hostname() string {
	if t == nil {
		return ""
	}
	return t.host
}

// Snapshot describes configured approval, never a DNS observation. Addresses
// are canonical, sorted and copied; callers cannot change dialing authority.
type Snapshot struct {
	Hostname  string   `json:"hostname"`
	Port      uint16   `json:"port"`
	Addresses []string `json:"addresses"`
}

func (t *NamedTarget) Snapshot() Snapshot {
	if t == nil {
		return Snapshot{}
	}
	result := Snapshot{Hostname: t.host, Port: t.port, Addresses: make([]string, 0, len(t.pins))}
	for _, address := range t.pins {
		result.Addresses = append(result.Addresses, address.String())
	}
	slices.Sort(result.Addresses)
	return result
}

// DialContext connects to the first of the target's own addresses that
// answers, in the order they were approved, each as a literal through the
// policy. Nothing is looked up, so no name server decides where a session goes,
// and the gateway needs none: what answers must still prove the server's
// identity. All of them share dialTime; one that does not answer leaves its
// part of it to the next.
func (t *NamedTarget) DialContext(ctx context.Context) (net.Conn, error) {
	if t == nil || t.policy == nil || len(t.pins) == 0 || ctx == nil {
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTime)
	defer cancel()
	var conn net.Conn
	var err error
	for i, addr := range t.pins {
		until, _ := ctx.Deadline()
		one, stop := context.WithTimeout(ctx, time.Until(until)/time.Duration(len(t.pins)-i))
		conn, err = t.policy.DialContext(one, netip.AddrPortFrom(addr, t.port))
		stop()
		// Only silence and a refusal by the server are left behind: an address
		// the policy refuses is a mistake, not a server that is away.
		if err == nil || errors.Is(err, ErrDenied) {
			break
		}
	}
	return conn, err
}

func canonicalHostname(host string) (string, bool) {
	// Bound before copying/lowercasing caller-controlled input.
	if len(host) == 0 || len(host) > 254 {
		return "", false
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	return strings.ToLower(host), true
}

// CanonicalHostname reports whether host is a DNS name exactly as a target
// stores it: lowercase, without a root dot, never an address literal.
func CanonicalHostname(host string) bool {
	canonical, ok := canonicalHostname(host)
	return ok && canonical == host
}
