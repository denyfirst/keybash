package targetguard

import (
	"errors"
	"net"
	"syscall"
	"time"
)

// silentFor is how long a server may leave unanswered what was sent to it: a
// keystroke, or the probe that goes every quarter of a minute on a quiet
// connection. Go's own limit for the probes is the same length. Without this one
// the kernel goes on sending an unanswered keystroke for a quarter of an hour,
// while the screen stands still.
const silentFor = 150 * time.Second

// Unanswered says whether a connection ended because the other side stopped
// answering, or the way to it is gone, and not because it closed it. err is what
// a read or write ended with; conn is still open.
func Unanswered(conn net.Conn, err error) bool {
	for _, gone := range []syscall.Errno{syscall.ETIMEDOUT, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN, syscall.ENETDOWN} {
		if errors.Is(err, gone) {
			return true
		}
	}
	// The kernel tells one reader or writer why, and the others that it is
	// over. The connection itself still says when it was last answered.
	return quietFor(conn) >= silentFor-30*time.Second
}
