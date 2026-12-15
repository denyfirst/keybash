package provider

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/denyfirst/keybash/internal/updates"
)

// errNotPublic refuses a connection before it is made.
var errNotPublic = errors.New("provider: not a public address on the asked port")

// dialPublic connects to host on port only at a public address, by the
// update checker's rule (updates.Public). The address judged is the one
// really dialled, after the name was resolved, so a name that leads to a
// private address is refused whatever DNS said. The kernel refuses the same
// ranges to the helper's unit (servicepolicy.CheckerDeny).
func dialPublic(ctx context.Context, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, errNotPublic
	}
	d := net.Dialer{Timeout: 10 * time.Second, Control: publicOn(port)}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// publicOn judges each address before the connection to it is made.
func publicOn(port int) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || int(ap.Port()) != port || !updates.Public(ap.Addr()) {
			return errNotPublic
		}
		return nil
	}
}

// connectStatus says how a failed connection or TLS handshake ended, in
// statuses only: the error itself, which may hold an address, goes nowhere.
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
