package alerts

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/denyfirst/keybash/internal/addresses"
)

// errNotPublic refuses a connection before it is made.
var errNotPublic = errors.New("alerts: not a public address on the channel's port")

// dialPublic connects to host on port only at a public address, by the
// update checker's rule (addresses.Public). The address judged is the one
// really dialled, after the name was resolved, so a name that leads to a
// private address is refused whatever DNS said. The kernel refuses the same
// ranges to the sender's unit (servicepolicy.CheckerDeny).
func dialPublic(ctx context.Context, host string, port int) (net.Conn, error) {
	if port != 443 && port != 465 && port != 587 {
		return nil, errNotPublic
	}
	d := net.Dialer{Timeout: 10 * time.Second, Control: publicOn(port)}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// publicOn judges each address before the connection to it is made.
func publicOn(port int) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || int(ap.Port()) != port || !addresses.Public(ap.Addr()) {
			return errNotPublic
		}
		return nil
	}
}

// maxFromServer bounds everything one delivery reads from the service, its TLS
// handshake included. Telegram and a mail server send a few kilobytes for one
// message (ADR 0034).
const maxFromServer = 256 << 10

// errTooMuch ends a delivery whose service never stops sending.
var errTooMuch = errors.New("alerts: the service sent more than one delivery needs")

// connect dials host:port and bounds what comes back.
func (s *sender) connect(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := s.dial(ctx, host, port)
	if err != nil {
		return nil, err
	}
	return &boundedConn{Conn: conn, left: maxFromServer}, nil
}

// boundedConn reads at most left more bytes. It wraps the connection itself,
// under TLS, so it holds before TLS, during its handshake and after it. Like
// the TLS and SMTP clients above it, it is read by one at a time.
type boundedConn struct {
	net.Conn
	left int
}

func (c *boundedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooMuch
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

// connectStatus says how a failed connection or TLS handshake ended, in
// statuses only: the error itself, which may hold an address or, for
// Telegram, the token, goes nowhere.
func connectStatus(err error) Status {
	var dns *net.DNSError
	var verify *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errNotPublic):
		return NotPublic
	case errors.As(err, &dns) && dns.IsNotFound:
		return NoName
	case errors.As(err, &verify):
		return Untrusted
	}
	return Unreachable
}

// tlsConfig is the one TLS setting both channels use: TLS 1.2 or newer, the
// certificate verified for the name against s.roots.
func (s *sender) tlsConfig(host string) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: s.roots, MinVersion: tls.VersionTLS12}
}
