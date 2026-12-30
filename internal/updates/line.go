package updates

import (
	"context"
	"errors"
	"net"
	"time"
)

// A Line is the gateway's way to a helper that systemd starts on a socket: the
// update checker or the alert sender. The helper answers one connection and
// ends. systemd then closes what still waits behind it (FlushPending=, see
// internal/servicepolicy): a connection nobody takes would start a helper that
// cannot start again and again, until its socket fails and stays down.
// So the gateway asks one thing at a time, and once more where it was too
// early.
type Line struct {
	socket string
	turn   chan struct{}
	// early is how long after it was made a connection may end without a word
	// and still count as one that no helper took; pause, how long until the
	// next.
	early, pause time.Duration
}

// NewLine is the one line to socket. All who ask share it.
func NewLine(socket string) *Line {
	return &Line{socket: socket, turn: make(chan struct{}, 1), early: 3 * time.Second, pause: time.Second}
}

// Exchange waits for its turn, connects, and lets talk ask and read the answer
// within limit. It connects once more, a moment later, when the connection
// ended at once without a word: it came between the answer before it and the
// end of the helper that gave it, or the helper could not start.
func (l *Line) Exchange(ctx context.Context, limit time.Duration, talk func(net.Conn) error) error {
	select {
	case l.turn <- struct{}{}:
		defer func() { <-l.turn }()
	case <-ctx.Done():
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	taken, err := l.once(ctx, talk)
	if taken || err == nil {
		return err
	}
	select {
	case <-time.After(l.pause):
	case <-ctx.Done():
		return err
	}
	_, err = l.once(ctx, talk)
	return err
}

// once is one connection. taken says that asking again is of no use: there is
// no socket, or a helper had the connection.
func (l *Line) once(ctx context.Context, talk func(net.Conn) error) (taken bool, err error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", l.socket)
	if err != nil {
		return true, ErrUnavailable
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return true, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	began := time.Now()
	err = talk(conn)
	return !errors.Is(err, ErrUnavailable) || ctx.Err() != nil || time.Since(began) > l.early, err
}
