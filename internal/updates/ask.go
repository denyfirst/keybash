package updates

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"time"
)

// Socket is where keybash-updates.socket listens. The gateway's group may
// connect; nobody else but root.
const Socket = "/run/keybash-updates/check.sock"

// askTimeout bounds a whole check from the gateway's side: the checker's own
// fetch gives up after fetchTimeout, and systemd stops it after 30 seconds.
const askTimeout = 40 * time.Second

// Ask has the checker fetch the latest release's list and returns the
// version it names, once its signature verifies with the release key.
func Ask(ctx context.Context, socket string) (string, error) {
	return ask(ctx, socket, Read)
}

// ask is Ask with the reading given; only tests give another key.
func ask(ctx context.Context, socket string, read func(sums, sig []byte) (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return "", ErrUnavailable
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return "", ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	sums, sig, err := ReadAnswer(conn)
	if err != nil {
		return "", err
	}
	return read(sums, sig)
}

// Activated is the listening socket systemd started this process with, and
// only that: exactly one, passed to this process.
func Activated() (net.Listener, error) {
	return ActivatedBy("keybash-updates.socket")
}

// ActivatedBy is Activated for any helper systemd starts on a socket of
// Keybash's: the alert sender's too (ADR 0024). The name only labels the
// file.
func ActivatedBy(socket string) (net.Listener, error) {
	pid, fds := os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS")
	_ = os.Unsetenv("LISTEN_PID")
	_ = os.Unsetenv("LISTEN_FDS")
	_ = os.Unsetenv("LISTEN_FDNAMES")
	if !activatedHere(pid, fds, os.Getpid()) {
		return nil, errNotActivated
	}
	file := os.NewFile(3, socket)
	if file == nil {
		return nil, errNotActivated
	}
	defer file.Close()
	l, err := net.FileListener(file)
	if err != nil {
		return nil, errNotActivated
	}
	if _, ok := l.(*net.UnixListener); !ok {
		l.Close()
		return nil, errNotActivated
	}
	return l, nil
}

var errNotActivated = errors.New("updates: not started by its systemd socket")

// activatedHere reports whether systemd's variables pass exactly one socket
// to this process: LISTEN_PID is this process's ID, written plainly, and
// LISTEN_FDS is 1. Anything else, inherited from a parent or written by
// hand, is not a socket to take.
func activatedHere(pid, fds string, self int) bool {
	return self > 0 && pid == strconv.Itoa(self) && fds == "1"
}

// Answer serves one waiting connection: it fetches the list and writes the
// answer. systemd starts the checker again for the next.
func Answer(ctx context.Context, l net.Listener, f *Fetcher) error {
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
	if err := conn.SetDeadline(time.Now().Add(askTimeout)); err != nil {
		return err
	}
	status, sums, sig := f.Fetch(ctx)
	return WriteAnswer(conn, status, sums, sig)
}
