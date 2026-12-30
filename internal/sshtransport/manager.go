package sshtransport

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
	"github.com/denyfirst/keybash/internal/workerstart"
)

// ManagerConfig is local administrator configuration. It is never accepted
// from the browser or sent by ManagerWorker. Only Linux/amd64 is supported.
type ManagerConfig struct {
	SocketPath             string
	Worker                 ProcessWorker
	GatewayUID, GatewayGID uint32
	MaxSessions            int // zero selects the legacy default; never unlimited
	// Journal takes one line for each session whose sandbox did not start:
	// the words of the sandbox's own tools, never the worker's. It takes
	// lines from several sessions at once.
	Journal io.Writer
}

const managerSlots = sessionlimits.DefaultTotal

func managerCapacity(value int) (int, bool) {
	if value == 0 {
		value = managerSlots
	}
	return value, value >= 1 && value <= sessionlimits.MaxTotal
}

// ManagerWorker uses a separate privileged launcher. The gateway remains an
// unprivileged process and retains all target/owner/credential authorization.
type ManagerWorker struct{ SocketPath string }

func (w ManagerWorker) OpenSSH(ctx context.Context, target *targetguard.NamedTarget, pin []byte, user string, auth sshkey.Credential) (terminalweb.Stream, error) {
	if target == nil || target.Hostname() == "" {
		return nil, ErrProcess
	}
	return w.open(ctx, target.Hostname(), target.DialContext, pin, user, auth)
}

// OpenFiles opens a Files session (ADR 0011): the same admission, pin and
// credential as a terminal, but the worker asks the server for SFTP only and
// allows only what mode says.
func (w ManagerWorker) OpenFiles(ctx context.Context, target *targetguard.NamedTarget, pin []byte, user string, auth sshkey.Credential, mode terminalweb.FilesMode) (terminalweb.FilesStream, error) {
	if target == nil || target.Hostname() == "" || !terminalweb.ValidFilesMode(mode) {
		return nil, ErrProcess
	}
	s, err := w.openKind(ctx, target.Hostname(), target.DialContext, pin, user, auth, workerKind{files: true, mode: mode})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Only _test.go callers substitute the guarded TCP dial for synthetic peers.
func (w ManagerWorker) open(ctx context.Context, host string, dial func(context.Context) (net.Conn, error), pin []byte, user string, auth sshkey.Credential) (terminalweb.Stream, error) {
	s, err := w.openKind(ctx, host, dial, pin, user, auth, workerKind{})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// openKind opens a worker for a terminal or a Files session.
func (w ManagerWorker) openKind(ctx context.Context, host string, dial func(context.Context) (net.Conn, error), pin []byte, user string, auth sshkey.Credential, session workerKind) (*processStream, error) {
	if ctx == nil || ctx.Err() != nil || dial == nil {
		return nil, ErrProcess
	}
	validated, method, secret, err := sessionHandoff(auth, user, pin)
	if err != nil {
		return nil, ErrProcess
	}
	defer clear(secret)
	setup, stop := context.WithTimeout(ctx, terminalweb.StartLimit)
	defer stop()
	s, err := connectSSHManager(ctx, setup, w.SocketPath, host, dial, validated, user, method, secret, session)
	if err != nil || s == nil {
		if s != nil {
			_ = s.Close()
		}
		if errors.Is(err, ErrRefused) {
			return nil, refusedReason(method)
		}
		if errors.Is(err, ErrHostKey) {
			return nil, terminalweb.ReasonIdentityChanged
		}
		// A setup that ran out of time may have spent it waiting for the
		// server, so only one that had time left is Keybash's own.
		if errors.Is(err, ErrWorker) && setup.Err() == nil {
			return nil, terminalweb.ReasonNotStarted
		}
		return nil, ErrProcess
	}
	return s, nil
}

// CheckStart asks the manager for one session's worker, waits until the worker
// says from inside its sandbox that the sandbox stands, and ends it. It is a
// session's own way up to where a credential would be sent: no server is
// contacted, as the worker's connection is this program's own.
func (w ManagerWorker) CheckStart(ctx context.Context) error {
	if ctx == nil {
		return ErrWorker
	}
	setup, stop := context.WithTimeout(ctx, terminalweb.StartLimit)
	defer stop()
	near, closeFar, err := workerstart.Loopback(setup)
	if err != nil {
		return ErrWorker
	}
	defer closeFar()
	s, err := startManagedWorker(ctx, setup, w.SocketPath, func(context.Context) (net.Conn, error) { return near, nil })
	if err != nil {
		_ = near.Close()
		return ErrWorker
	}
	err = awaitWorkerHello(s, setup)
	if s.Close() != nil || err != nil {
		return ErrWorker
	}
	return nil
}

// refusedReason is the one word the page gets when the server refused the
// account's credential: which kind it was, never the server's own text.
func refusedReason(method string) terminalweb.Reason {
	if method == methodPassword {
		return terminalweb.ReasonCredentials
	}
	return terminalweb.ReasonKey
}
