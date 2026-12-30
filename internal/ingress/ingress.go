// Package ingress admits TCP connections to a non-loopback listener: only from
// networks the operator listed, and only a bounded number at once per source
// and in total. A refused connection is closed before any TLS or HTTP byte is
// read. It is not a firewall and does not replace one. It also reads who a
// request is from when the operator named a gate that says so.
package ingress

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

var ErrIngress = errors.New("ingress refused")

const (
	// MaxSources bounds the operator's network list.
	MaxSources = 16
	// PerSource leaves room for several tabs, each with a terminal or desktop
	// socket, from one machine (or one IPv6 /64).
	PerSource = 64
	// PerGate is what the gate an operator names holds instead, for everybody
	// behind it: a dozen people at PerSource each. A quarter of Total is left
	// to whoever does not come through it.
	PerGate = 768
	Total   = 1024
)

// loopback is IPv4's; IPv6 has the one address.
var loopback = netip.PrefixFrom(netip.AddrFrom4([4]byte{127}), 8)

// ParseSources reads a comma-separated list of networks such as
// "192.168.1.0/24,fd00:1::/64". Each must be written canonically (host bits
// zero), may not hold loopback or the unspecified address (so never the whole
// address space), and may not repeat. One that held loopback would open to the
// gateway what its unit keeps from it: a resolver there, and the address its
// start is checked with.
func ParseSources(list string) ([]netip.Prefix, error) {
	if list == "" || len(list) > 1024 {
		return nil, ErrIngress
	}
	var sources []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		prefix, e := netip.ParsePrefix(item)
		if e != nil || prefix.Masked() != prefix || prefix.String() != item || prefix.Addr().Is4In6() ||
			prefix.Overlaps(loopback) || prefix.Addr().IsLoopback() || prefix.Addr().IsUnspecified() || slices.Contains(sources, prefix) || len(sources) >= MaxSources {
			return nil, ErrIngress
		}
		sources = append(sources, prefix)
	}
	return sources, nil
}

// Allowed reports whether a client address is inside one of the networks.
func Allowed(sources []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	for _, prefix := range sources {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Source is the unit limits count by: an IPv4 address, or an IPv6 /64, since
// one IPv6 host can use any address in its subnet.
func Source(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr
}

// Forwarded reads who a request is from out of the X-Forwarded-For headers it
// came with. Only the gate an operator named may be believed about that. It
// says exactly one ordinary address, without a port: a list also holds what
// the device wrote itself, and a gate that says nothing leaves nobody to count.
func Forwarded(said []string) (netip.Addr, bool) {
	if len(said) != 1 {
		return netip.Addr{}, false
	}
	addr, e := netip.ParseAddr(said[0])
	if e != nil || addr.Zone() != "" || !addr.Unmap().IsGlobalUnicast() {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// unit is what a limit counts by: a Source, or the gate, which is told from
// the other addresses of its own IPv6 /64.
type unit struct {
	addr netip.Addr
	gate bool
}

// room counts what each unit holds open, and all of them together.
type room struct {
	total int
	mu    sync.Mutex
	open  map[unit]int
	count int
}

func newRoom(total int) *room { return &room{total: total, open: make(map[unit]int)} }

func (r *room) enter(who unit, limit int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count >= r.total || r.open[who] >= limit {
		return false
	}
	r.count++
	r.open[who]++
	return true
}

func (r *room) leave(who unit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.count--
	if r.open[who]--; r.open[who] == 0 {
		delete(r.open, who)
	}
}

// People counts the requests each person behind a gate has open at once, a
// terminal's or a desktop's socket among them. Without a gate each of these is
// a connection of their own, which the Listener counts.
type People struct{ room *room }

func NewPeople() *People { return &People{newRoom(Total)} }

// Enter lets one more request of addr's in, unless PerSource are open. The
// caller calls leave once, when the request is over.
func (p *People) Enter(addr netip.Addr) (leave func(), ok bool) {
	who := unit{addr: Source(addr)}
	if !p.room.enter(who, PerSource) {
		return nil, false
	}
	return func() { p.room.leave(who) }, true
}

// Limits are how many connections a Listener holds at once: from one Source,
// from the gate, and in all.
type Limits struct{ Source, Gate, All int }

// Listener wraps an accepted-connection stream with Allowed and the limits.
type Listener struct {
	net.Listener
	sources []netip.Prefix
	gate    netip.Addr // the zero address: none
	limits  Limits
	room    *room
}

func Wrap(inner net.Listener, sources []netip.Prefix, gate netip.Addr, limits Limits) (*Listener, error) {
	if inner == nil || len(sources) == 0 || len(sources) > MaxSources || gate.IsValid() && !Allowed(sources, gate) ||
		limits.Source < 1 || limits.Gate < limits.Source || limits.All < limits.Gate {
		return nil, ErrIngress
	}
	return &Listener{Listener: inner, sources: slices.Clone(sources), gate: gate, limits: limits, room: newRoom(limits.All)}, nil
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		if who, ok := l.admit(c.RemoteAddr()); ok {
			return &conn{Conn: c, release: func() { l.room.leave(who) }}, nil
		}
		_ = c.Close()
	}
}

func (l *Listener) admit(remote net.Addr) (unit, bool) {
	tcp, ok := remote.(*net.TCPAddr)
	if !ok {
		return unit{}, false
	}
	addr, ok := netip.AddrFromSlice(tcp.IP)
	if !ok || tcp.Zone != "" || !Allowed(l.sources, addr) {
		return unit{}, false
	}
	who, limit := unit{addr: Source(addr)}, l.limits.Source
	if addr.Unmap() == l.gate {
		who, limit = unit{addr: l.gate, gate: true}, l.limits.Gate
	}
	return who, l.room.enter(who, limit)
}

type conn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *conn) Close() error {
	e := c.Conn.Close()
	c.once.Do(c.release)
	return e
}

// Name reports whether host is a server name browsers may use for an exposed
// gateway: canonical lowercase LDH labels, not localhost, and with a last
// label that is not all digits ("10.1" is an IPv4 address to a browser).
func Name(host string) bool {
	if len(host) == 0 || len(host) > 253 || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// port reports whether text is a port written the one canonical way.
func port(text string) bool {
	number, e := strconv.ParseUint(text, 10, 16)
	return e == nil && number != 0 && strconv.FormatUint(number, 10) == text
}

// origin writes an https origin as a browser does. A browser leaves port 443
// out of an address, and so out of the Host and Origin it sends.
func origin(host, port string) string {
	if port != "443" {
		return "https://" + net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host
}

// OriginHost returns the host of an https origin written exactly as a browser
// writes it, so each address has one text: a written ":443", another case, a
// path or anything else beside the host and the port is refused. Whether the
// host is one Keybash may have is for the caller to check.
func OriginHost(text string) (string, bool) {
	u, e := url.Parse(text)
	if e != nil || u.Hostname() == "" {
		return "", false
	}
	host, number := u.Hostname(), u.Port()
	if number == "" {
		number = "443"
	}
	return host, port(number) && origin(host, number) == text
}

// Settings are how a gateway is reached, in the operator's words.
type Settings struct{ Listen, AllowFrom, ServerName, BrowserPort, Gate string }

// Exposed is what they come to: the origin browsers use, and for a listener
// that is not loopback the networks it admits and the gate it believes about
// who asks, if one is named.
type Exposed struct {
	Origin  string
	Sources []netip.Prefix
	Gate    netip.Addr
}

// Exposure checks a gateway's listener. A loopback one takes no networks,
// name, browser port or gate. Any other must be a specific global-unicast
// address (so never all interfaces) with the networks it admits; its origin is
// the server name, if given, or the address, with the port people open: the
// listener's, unless a gate in front of it takes another and BrowserPort says
// which. Gate is that gate's own address, one of those admitted, when it says
// itself who each request is from (Forwarded).
func Exposure(s Settings) (Exposed, error) {
	host, opened, e := net.SplitHostPort(s.Listen)
	ip, pe := netip.ParseAddr(host)
	if e != nil || pe != nil || !port(opened) || ip.Zone() != "" || ip.String() != host || ip.Is4In6() {
		return Exposed{}, ErrIngress
	}
	if ip.IsLoopback() {
		if s.AllowFrom != "" || s.ServerName != "" || s.BrowserPort != "" || s.Gate != "" {
			return Exposed{}, ErrIngress
		}
		return Exposed{Origin: origin(host, opened)}, nil
	}
	sources, e := ParseSources(s.AllowFrom)
	if e != nil || !ip.IsGlobalUnicast() || s.ServerName != "" && !Name(s.ServerName) || s.BrowserPort != "" && !port(s.BrowserPort) {
		return Exposed{}, ErrIngress
	}
	var gate netip.Addr
	if s.Gate != "" {
		gate, e = netip.ParseAddr(s.Gate)
		if e != nil || gate.String() != s.Gate || gate.Is4In6() || !gate.IsGlobalUnicast() || !Allowed(sources, gate) {
			return Exposed{}, ErrIngress
		}
	}
	if s.ServerName != "" {
		host = s.ServerName
	}
	if s.BrowserPort != "" {
		opened = s.BrowserPort
	}
	return Exposed{Origin: origin(host, opened), Sources: sources, Gate: gate}, nil
}
