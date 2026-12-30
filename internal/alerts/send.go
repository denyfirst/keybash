package alerts

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"github.com/denyfirst/keybash/internal/updates"
)

// Socket is where keybash-alerts.socket listens. The gateway's group may
// connect; nobody else but root.
const Socket = "/run/keybash-alerts/send.sock"

const (
	// deliverTimeout bounds one send inside the sender, up to the end of the
	// message; systemd stops it after 100 seconds whatever it is doing.
	deliverTimeout = 25 * time.Second
	// answerTimeout is how long the sender then waits for a mail server to say
	// that it took the message. Some look at it for a while first, and one
	// given up on too soon delivers it all the same, and gets it again.
	answerTimeout = 60 * time.Second
	// readTimeout bounds how long the sender waits for the request.
	readTimeout = 5 * time.Second
	// sendTimeout bounds a whole send from the gateway's side.
	sendTimeout = 110 * time.Second
)

// ErrUnavailable: the sender is not installed, refused the gateway, or
// ended without an answer.
var ErrUnavailable = errors.New("alerts: the sender did not answer")

// Send has the sender deliver r, and returns how that ended. An error means
// no status came back: the sender could not be asked, or answered in
// another shape.
func Send(ctx context.Context, socket string, r Request) (Status, error) {
	if r.Check() != nil {
		return Invalid, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return 0, ErrUnavailable
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return 0, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if WriteRequest(conn, r) != nil {
		return 0, ErrUnavailable
	}
	if u, ok := conn.(*net.UnixConn); !ok || u.CloseWrite() != nil {
		return 0, ErrUnavailable
	}
	return ReadAnswer(conn)
}

// Activated is the listening socket systemd started the sender with, and
// only that: exactly one, passed to this process.
func Activated() (net.Listener, error) {
	return updates.ActivatedBy("keybash-alerts.socket")
}

// Serve answers one waiting request and returns; systemd starts the sender
// again for the next. A request that fails its checks is answered Invalid
// and never sent. origin is this copy of Keybash's address, as root gave it
// (Origin): what a message is named by and links to.
func Serve(ctx context.Context, l net.Listener, origin string) error {
	return serve(ctx, l, &sender{origin: origin, dial: dialPublic})
}

func serve(ctx context.Context, l net.Listener, s *sender) error {
	if u, ok := l.(*net.UnixListener); ok {
		if err := u.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
	}
	conn, err := l.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(readTimeout)); err != nil {
		return err
	}
	req, err := ReadRequest(conn)
	status := Invalid
	if err == nil {
		if err := conn.SetDeadline(time.Now().Add(deliverTimeout + answerTimeout + 2*time.Second)); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, deliverTimeout+answerTimeout)
		defer cancel()
		status = s.deliver(ctx, req)
	}
	return WriteAnswer(conn, status)
}

// sender delivers one checked request. Its fields are set here and, for
// tests, inside this package only: production always dials public addresses
// with the system's authorities.
type sender struct {
	origin string
	// dial connects to host:port, judging every address the name resolves
	// to before connecting.
	dial func(ctx context.Context, host string, port int) (net.Conn, error)
	// roots verifies certificates; nil is the system's.
	roots *x509.CertPool
	// within bounds a mail up to its last byte; zero is deliverTimeout.
	within time.Duration
}

func (s *sender) deliver(ctx context.Context, r Request) Status {
	if r.Check() != nil || !Origin(s.origin) {
		return Invalid
	}
	subject, words := r.Message.Words(s.origin)
	if !text(subject, MaxSubject, false) || !text(words, MaxText, true) {
		return Invalid
	}
	switch r.Channel {
	case Telegram:
		return s.telegram(ctx, r, words)
	case Mail:
		return s.mail(ctx, r, subject, words)
	}
	return Invalid
}
