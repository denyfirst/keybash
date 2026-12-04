package identity

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
)

// Live sessions (ADR 0014): every terminal, desktop and Files session open
// now, for administrators and auditors to see, and for an administrator to
// end. A session is listed from the moment its start is recorded until it
// ends, by an ID of its own given then; its lease never leaves the gateway.

// liveName is a person, server or account as the Sessions page names it.
type liveName struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// liveSession is one row of the Sessions page: never a credential, a command
// line, a file name or a screen.
type liveSession struct {
	ID      string   `json:"id"`
	Person  liveName `json:"person"`
	Server  liveName `json:"server"`
	Account liveName `json:"account"`
	What    string   `json:"what"`            // terminal, desktop or files
	Files   string   `json:"files,omitempty"` // what a Files session allows
	From    string   `json:"from,omitempty"`  // where the person signed in from
	Started int64    `json:"started"`
}

// listSessionLocked gives a lease whose start was just recorded its own ID,
// so it is listed. A lease the gateway already let go of stays unlisted: it
// is ending.
func (l *Lab) listSessionLocked(lease *remoteLease, kind, source string, at time.Time) {
	held := false
	if l.remote != nil {
		for _, each := range l.remote.leases {
			held = held || each == lease
		}
	}
	if !held {
		return
	}
	id, e := randomID()
	if e != nil {
		return
	}
	lease.live, lease.kind, lease.source, lease.started = id, kind, source, at
}

// liveSessionsLocked lists every session open now, newest first.
func (l *Lab) liveSessionsLocked() []liveSession {
	out := []liveSession{}
	for _, lease := range l.remote.leases {
		if lease.live == "" || !lease.active {
			continue
		}
		row := liveSession{ID: lease.live, What: lease.kind, From: lease.source, Started: lease.started.Unix(),
			Person: liveName{ID: lease.owner}, Server: liveName{ID: lease.target}, Account: liveName{ID: lease.accountID}}
		if s := l.sessions[lease.session]; s != nil {
			row.Person.Name = s.username
		}
		if info, ok := l.remote.accounts[lease.account]; ok {
			row.Server.Name, row.Account.Name = info.name, info.username
		}
		if lease.files != "" {
			row.Files = string(lease.files)
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b liveSession) int {
		if a.Started != b.Started {
			return cmp.Compare(b.Started, a.Started)
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// liveLeaseLocked finds an open session by its own ID.
func (l *Lab) liveLeaseLocked(id string) *remoteLease {
	for _, lease := range l.remote.leases {
		if lease.live != "" && lease.active && lease.live == id {
			return lease
		}
	}
	return nil
}

// sessionsHTTP answers the Sessions page:
//
//	GET  /api/sessions           every open session: administrators and auditors
//	POST /api/sessions/{id}/end  end one: administrators, with a factor proved
//	                             within freshProof (428 asks the page for a code)
//
// Ending is recorded first; if the record cannot be written, the session goes
// on (ADR 0012). It is called with l.mu held and releases it.
func (l *Lab) sessionsHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	role := l.roleLocked(s)
	if role != roleAdmin && role != roleAuditor || l.store == nil || l.remote == nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	if r.URL.Path == "/api/sessions" && r.Method == "GET" {
		view := l.liveSessionsLocked()
		l.mu.Unlock()
		jsonReply(w, view)
		return
	}
	rest, under := strings.CutPrefix(r.URL.Path, "/api/sessions/")
	live, end := strings.CutSuffix(rest, "/end")
	// End and block (ADR 0016): the session ends, and its person is blocked
	// on its account.
	block := false
	if !end {
		live, block = strings.CutSuffix(rest, "/block")
	}
	if !under || !end && !block || !validID(live) || r.Method != "POST" {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	if role != roleAdmin {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	if l.readyLocked(id, true) != s {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	if !l.attemptLocked("users:"+s.username, userAttempts) {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	l.mu.Unlock()
	if _, ok := readFields(w, r, 1024); !ok {
		refuse(w, 400)
		return
	}
	l.mu.Lock()
	if l.readyLocked(id, true) != s {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	lease := l.liveLeaseLocked(live)
	if lease == nil {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	note := l.personNoteLocked(s, "session-stopped", lease.owner)
	note.Server, note.Account = lease.target, lease.accountID
	note.Detail = map[string]string{"session": lease.kind}
	if block {
		// One transaction blocks the person and records both entries; the
		// reload then ends every session of theirs through the account, this
		// one included, with the reason "blocked".
		blocked := l.personNoteLocked(s, "access-blocked", lease.owner)
		blocked.Server, blocked.Account = lease.target, lease.accountID
		e := l.store.setAccessTerm(s.owner, lease.target, lease.accountID, lease.owner, func(t *accessTerm) { t.Blocked = true }, l.now(), note, blocked)
		if e == errUnchanged {
			// Already blocked: the session should not be open; it ends as blocked.
			e = l.store.record(l.now(), note)
		}
		if e == errMissing {
			// Its account or server went meanwhile, and the session with it.
			l.mu.Unlock()
			refuse(w, 404)
			return
		}
		if e != nil {
			l.mu.Unlock()
			refuse(w, 503)
			return
		}
		_ = l.reloadServersLocked()
		if lease.cancel != nil {
			lease.cancel(terminalweb.ReasonBlocked)
		}
		lease.live = ""
		l.mu.Unlock()
		w.WriteHeader(204)
		return
	}
	// The record is written with the lock held, so the lease cannot leave the
	// list between being found and being ended.
	if l.store.record(l.now(), note) != nil {
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	if lease.cancel != nil {
		lease.cancel(terminalweb.ReasonAdminEnded)
	}
	// It leaves the list at once, though its socket takes a moment to close.
	lease.live = ""
	l.mu.Unlock()
	w.WriteHeader(204)
}
