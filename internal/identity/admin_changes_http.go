package identity

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"
)

// Two administrators, at the gateway (ADR 0019, part 2): the setting, the
// changes that wait, and approving them.

// waitingReply answers a change that now waits for another administrator:
// 202 with its ID. Nothing changed yet.
func waitingReply(w http.ResponseWriter, id string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	jsonReply(w, struct {
		Waiting string `json:"waiting"`
	}{id})
}

// waitsLocked keeps a change the gate would not make alone, for another
// administrator to approve: e is what the store function returned. It
// returns the waiting change's ID and nil, or "" and e when e was not a
// change that waits, or "" and why asking failed.
func (l *Lab) waitsLocked(s *session, e error) (string, error) {
	var waits *waitError
	if !errors.As(e, &waits) {
		return "", e
	}
	id, e := l.store.askChange(s.owner, waits.change, l.now(), l.noteLocked(s, "change-asked"))
	if e != nil {
		return "", e
	}
	if t := l.now().Add(changeWait); l.changesNext.IsZero() || t.Before(l.changesNext) {
		l.changesNext = t
	}
	return id, nil
}

// changesDueLocked runs every second: once a change is past its wait, it
// expires (sweepChanges). Until then it costs one comparison.
func (l *Lab) changesDueLocked() {
	if l.store == nil || l.changesNext.IsZero() || l.now().Before(l.changesNext) {
		return
	}
	next, e := l.store.sweepChanges(l.now())
	if e != nil {
		next = l.now().Add(expiryRetry)
	}
	l.changesNext = next
}

// changeStatus is the answer to a refused change of Two administrators: 404
// for none, or none the viewer may answer; 409 when it waits already, no
// longer applies, or needs two administrators; 429 past a limit; 403
// otherwise.
func changeStatus(e error) int {
	switch e {
	case nil:
		return 204
	case errMissing:
		return 404
	case errDuplicate, errStale, errOneAdmin, errUnchanged:
		return 409
	case errLimited:
		return 429
	}
	return 403
}

// changesHTTP is the API of Two administrators. Returns with l.mu released.
//   - GET /api/changes: the changes that wait (changesFor), for
//     administrators and auditors, and whether the setting is on.
//   - POST /api/changes/{id}/approve: another administrator makes it now,
//     with every usual check (approveLocked). An invite, or a new one from
//     Reset access → Both, answers with its code, for the approver to hand
//     over.
//   - POST /api/changes/{id}/deny: another administrator closes it.
//   - POST /api/changes/{id}/withdraw: its asker takes it back.
//   - POST /api/two-admins {"two_admins": "on"|"off"}: turning it on needs
//     two administrators who can sign in; turning it off waits.
//
// Every change needs a factor proved within freshProof, as for every change
// that gives or takes access, and counts against the administrator's limit.
func (l *Lab) changesHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	status, waiting := 204, ""
	var result any
	defer func() {
		l.mu.Unlock()
		switch {
		case waiting != "":
			waitingReply(w, waiting)
		case result != nil:
			jsonReply(w, result)
		case status == 204:
			w.WriteHeader(204)
		case status == 429:
			identityError(w, errLimited)
		default:
			refuse(w, status)
		}
	}()
	role := l.roleLocked(s)
	if l.store == nil {
		status = 404
		return
	}
	if r.URL.Path == "/api/changes" && r.Method == "GET" {
		if role != roleAdmin && role != roleAuditor {
			status = 403
			return
		}
		list, e := l.store.changesFor(s.owner, l.now())
		if e != nil {
			status = 503
			return
		}
		result = list
		return
	}
	if role != roleAdmin {
		status = 403
		return
	}
	var change, action string
	if r.URL.Path != "/api/two-admins" {
		rest, under := strings.CutPrefix(r.URL.Path, "/api/changes/")
		change, action, _ = strings.Cut(rest, "/")
		if !under || !validID(change) || action != "approve" && action != "deny" && action != "withdraw" {
			status = 404
			return
		}
	}
	if r.Method != "POST" {
		status = 404
		return
	}
	if l.readyLocked(id, true) != s {
		status = http.StatusPreconditionRequired
		return
	}
	if !l.attemptLocked("users:"+s.username, userAttempts) {
		status = 429
		return
	}
	s.last = l.now()
	switch action {
	case "":
		fields, ok := readFields(w, r, 256, "two_admins")
		on := fields["two_admins"] == "on"
		if !ok || !on && fields["two_admins"] != "off" {
			status = 400
			return
		}
		note := l.noteLocked(s, "two-admins-off")
		if on {
			note.Kind = "two-admins-on"
		}
		e := l.store.setTwoAdmins(act{actor: s.owner}, on, note)
		if waiting, e = l.waitsLocked(s, e); waiting == "" {
			status = changeStatus(e)
		}
	case "deny", "withdraw":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		note := l.noteLocked(s, "change-denied")
		if action == "withdraw" {
			note.Kind = "change-withdrawn"
		}
		status = changeStatus(l.store.closeChange(s.owner, change, action == "deny", l.now(), note))
	case "approve":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		result, status = l.approveLocked(r.Context(), id, s, change)
	}
}

// approveLocked makes a waiting change, by s's administrator, who did not ask
// for it: through the store function that would have made it, as if made
// now, which takes the waiting record in its own transaction (gate). A change
// to a server first reads the server again, and goes ahead only if it still
// shows the identity that was compared. A change that no longer applies is
// refused, and closes: recorded as expired, and why. It returns what to answer
// with: a code for an invite, and the status.
func (l *Lab) approveLocked(ctx context.Context, id [32]byte, s *session, change string) (any, int) {
	w, e := l.store.waitingChange(change)
	switch {
	case e != nil:
		return nil, changeStatus(e)
	case w.By == s.owner:
		return nil, 403 // nobody approves their own change
	case !w.open(l.now()):
		return nil, 409
	}
	c, a := w.Change, act{actor: s.owner, change: w.ID, now: l.now()}
	note := l.serverNoteLocked(s, c.Kind, c.Server, c.Account)
	note.Person = c.Person
	note.Detail = map[string]string{}
	if name := l.store.username(w.By); name != "" {
		note.Detail["asked"] = name
	}
	// An invite and a new invite need a password nobody knows, which costs
	// one Argon2id derivation, without l.mu.
	var hash PasswordHash
	if c.Kind == "person-invited" || c.Kind == "person-restarted" {
		l.mu.Unlock()
		var he error
		if !l.slot(ctx) {
			he = errLimited
		} else {
			hash, he = randomPassword()
			<-l.derive
		}
		l.mu.Lock()
		switch {
		case l.closed || l.readyLocked(id, true) != s || ctx.Err() != nil:
			return nil, 409
		case he == errLimited:
			return nil, 429
		case he != nil:
			return nil, 503
		}
	}
	var reply any
	var cert *x509.Certificate // an RDP certificate read again, to remember once pinned
	switch c.Kind {
	case "account-person-added", "may-ask-added":
		e = l.store.setAccountPersonAct(a, c.Server, c.Account, c.Person, true, c.Kind == "may-ask-added", l.now(), note)
	case "approval-lifted":
		e = l.store.setApprovalAct(a, c.Server, c.Account, c.Person, false, l.now(), note)
	case "access-unblocked":
		e = l.store.setAccessTermAct(a, c.Server, c.Account, c.Person, func(t *accessTerm) { t.Blocked = false }, l.now(), note)
	case "access-until":
		if c.Until != 0 {
			note.Detail["until"] = strconv.FormatInt(c.Until, 10)
		}
		e = l.store.setAccessTermAct(a, c.Server, c.Account, c.Person, func(t *accessTerm) { t.Until = c.Until }, l.now(), note)
	case "approver-added":
		e = l.store.setAccountApproverAct(a, c.Server, c.Account, c.Person, true, l.now(), note)
	case "longest-changed":
		note.Detail["seconds"] = strconv.FormatInt(c.Seconds, 10)
		e = l.store.setAccountLongestAct(a, c.Server, c.Account, c.Seconds, l.now(), note)
	case "account-put-on":
		// Recorded as when made at once: one entry for each server.
		notes := make([]activityEntry, 0, len(c.Servers))
		for _, on := range c.Servers {
			n := l.serverNoteLocked(s, c.Kind, on, c.Account)
			n.Detail = maps.Clone(note.Detail)
			notes = append(notes, n)
		}
		e = l.store.putAccountOnAct(a, c.Account, c.Servers, "", notes...)
	case "person-invited":
		note.Detail["role"] = roleWord(c.Role)
		var made, code string
		if made, code, e = l.store.inviteAccountAct(a, c.Name, c.Role, hash, l.now(), note); e == nil {
			reply = struct {
				ID   string `json:"id"`
				Code string `json:"code"`
			}{made, code}
		}
	case "role-changed":
		note.Detail["role"] = roleWord(c.Role)
		e = l.store.changeAccountAct(a, c.Person, func(p *durableAccount) error { p.Role = c.Role; return nil }, note)
	case "person-blocked", "person-unblocked":
		blocked := c.Kind == "person-blocked"
		e = l.store.changeAccountAct(a, c.Person, func(p *durableAccount) error { p.Disabled = blocked; return nil }, note)
	case "person-deleted":
		e = l.store.deleteAccountAct(a, c.Person, note)
	case "person-restarted":
		var code string
		if code, e = l.store.startOverAccountAct(a, c.Person, hash, l.now(), note); e == nil {
			reply = struct {
				Code string `json:"code"`
			}{code}
		}
	case "server-identity", "server-address":
		var refused int
		if cert, refused = l.identityAgainLocked(ctx, id, s, c, &note); refused != 0 {
			if refused == 409 {
				_ = l.store.lapseChange(w.ID, l.now())
			}
			return nil, refused
		}
		port := strconv.Itoa(int(c.Port))
		if c.Kind == "server-identity" && identityProtocol(c.Identity) == "ssh" {
			e = l.store.repinServerAct(a, c.Server, c.Identity, note)
		} else if c.Kind == "server-identity" {
			e = l.store.repinCertificateAct(a, c.Server, c.Identity, c.Unchecked, note)
		} else if _, _, endpoint, moved := l.moveTargetLocked(c.Server, c.Address, port); moved != 0 {
			e = errStale
		} else {
			e = l.store.moveServerAct(a, c.Server, c.WasIdentity, endpoint.Addr().String(), endpoint.Port(), c.Identity, c.Unchecked, note)
		}
	case "two-admins-off":
		e = l.store.setTwoAdmins(a, false, note)
	default:
		return nil, 403
	}
	if e != nil {
		// Whatever refused it now, beyond who may approve (checked above),
		// it no longer applies as asked: it closes, and is asked again if
		// still wanted.
		if e != errLimited {
			_ = l.store.lapseChange(w.ID, l.now())
		}
		if e == errLimited {
			return nil, 429
		}
		return nil, 409
	}
	// The change holds now: whoever it touched follows at once.
	if c.Person != "" {
		for _, other := range l.sessions {
			if other.owner == c.Person {
				l.refreshLocked(other.username)
				break
			}
		}
	}
	if l.remote != nil {
		_ = l.reloadServersLocked()
		if cert != nil {
			l.noteCertificateLocked(c.Server, cert)
		}
	}
	if reply != nil {
		return reply, 200
	}
	return nil, 204
}

// identityAgainLocked reads a server again before a waiting change to its
// identity is made: it must show the identity that was compared, exactly. It
// fills in the entry's details, and returns the certificate read for an RDP
// server, or the status to refuse with: 409 when it shows another identity.
func (l *Lab) identityAgainLocked(ctx context.Context, id [32]byte, s *session, c change, note *activityEntry) (*x509.Certificate, int) {
	if l.remote == nil {
		return nil, 409
	}
	listed, ok := l.remote.targets[c.Server]
	if !ok {
		return nil, 409
	}
	target := listed.Target
	if c.Kind == "server-address" {
		was, moved, endpoint, refused := l.moveTargetLocked(c.Server, c.Address, strconv.Itoa(int(c.Port)))
		if refused != 0 {
			return nil, 409
		}
		target = moved
		note.Detail["from"], note.Detail["to"] = was.endpoints()[0].String(), endpoint.String()
		if c.Unchecked {
			note.Detail["unchecked"] = "yes"
		}
	}
	note.Detail["fingerprint"] = identityFingerprint(RemoteTarget{Protocol: identityProtocol(c.Identity), Identity: c.Identity})
	if identityProtocol(c.Identity) == "ssh" {
		key, refused := l.scanLocked(ctx, id, s, target)
		if refused != 0 {
			return nil, refused
		}
		if !bytes.Equal(key.Marshal(), c.Identity) {
			return nil, 409
		}
		return nil, 0
	}
	cert, refused := l.scanCertificateLocked(ctx, id, s, target)
	if refused != 0 {
		return nil, refused
	}
	if !bytes.Equal(cert.Raw, c.Identity) || !usableLeaf(cert, target, l.now()) {
		return nil, 409
	}
	return cert, 0
}
