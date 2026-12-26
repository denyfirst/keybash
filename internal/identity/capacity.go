package identity

import (
	"errors"
	"net/http"
)

var errRemoteCapacity = errors.New("connection capacity reached")

func markRemoteCapacity(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	w.Header().Set("X-Keybash-Capacity", "full")
}

func remoteCapacityError(w http.ResponseWriter) {
	markRemoteCapacity(w)
	refuse(w, http.StatusServiceUnavailable)
}

// leaseWaitingLocked reports whether this session was given a one-use lease it
// has not used yet. A socket opens only then: its request carries the cookie
// alone, which other programs on the same host have too (ADR 0032), and must
// not take a person's places by itself. A lease is given to a request with
// both secrets, just before the page opens its socket.
func (l *Lab) leaseWaitingLocked(id [32]byte) bool {
	for _, lease := range l.remote.leases {
		if lease.session == id && !lease.active && l.now().Before(lease.expires) {
			return true
		}
	}
	return false
}

// Caller holds l.mu. Bound pre-proof sockets independently of pending/active
// leases; a socket without a valid first proof must still consume finite space.
func (l *Lab) reserveRemoteSocketLocked(owner string) bool {
	total := 0
	for _, count := range l.remote.sockets {
		total += count
	}
	if l.remote.sockets[owner] >= l.remote.limits.PerOwner || total >= l.remote.limits.Total {
		return false
	}
	l.remote.sockets[owner]++
	return true
}
