// Package workerstart holds what the SSH and the RDP manager share when a
// session's worker starts: what its sandbox's own tools say when it does not,
// the worker's silence from then on, and the connection a start is only
// checked with.
package workerstart

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

var errStart = errors.New("worker start refused")

// ManagerWait is how long a manager waits for a gateway it has greeted to hand
// it the connection for one session.
const ManagerWait = 5 * time.Second

// Late says whether reaching the server, begun at from, took so long that the
// manager may have stopped waiting. A start that fails then is told as a
// server that was slow to answer, not as Keybash's own fault.
func Late(from time.Time) bool { return time.Since(from) > ManagerWait-time.Second }

// maxWords is how much of the sandbox's standard error is kept.
const maxWords = 512

// Words keeps the first bytes a sandbox writes to its standard error, and
// takes the rest without keeping it. Only Bubblewrap and setpriv write there:
// the worker leaves it as its first act (Quiet), before it reads anything of
// a session.
type Words struct {
	mu   sync.Mutex
	kept []byte
}

func (w *Words) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.kept = append(w.kept, p[:min(len(p), maxWords-len(w.kept))]...)
	return len(p), nil
}

// Tell writes one line to the manager's journal: which session's sandbox, and
// what it said, quoted, so no byte of it can end the line or draw on a
// terminal. A sandbox that said nothing, as every session's that started, is
// no line.
func (w *Words) Tell(journal io.Writer, session string) {
	w.mu.Lock()
	said := strings.TrimSpace(string(w.kept))
	w.mu.Unlock()
	if said != "" {
		Tell(journal, session, fmt.Sprintf("its sandbox said %+q", said))
	}
}

// Tell writes one whole line about a session that did not start; journal must
// take lines from several sessions at once, as standard error does.
func Tell(journal io.Writer, session, why string) {
	if journal != nil {
		_, _ = io.WriteString(journal, session+" did not start: "+why+"\n")
	}
}

// Loopback is a connection for a start that is only checked, as a manager
// gives a worker nothing but a TCP connection: both ends are this program's
// own, and nothing is sent on it. The function closes the far end.
func Loopback(ctx context.Context) (net.Conn, func(), error) {
	var listen net.ListenConfig
	listener, err := listen.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, errStart
	}
	defer listener.Close()
	near, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return nil, nil, errStart
	}
	// Another program of this machine may have connected first.
	for {
		far, err := listener.Accept()
		if err != nil {
			_ = near.Close()
			return nil, nil, errStart
		}
		if far.RemoteAddr().String() == near.LocalAddr().String() {
			return near, func() { _ = far.Close() }, nil
		}
		_ = far.Close()
	}
}
