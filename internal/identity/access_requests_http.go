package identity

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Access on request, at the gateway (ADR 0019): the cards of Your servers,
// the Requests page's API, and requests expiring when nobody answered them.

// A person sends at most requestAsks requests in requestAskWindow, from the
// first; besides one waiting per account and maxOpenRequests in all.
const (
	requestAsks      = 20
	requestAskWindow = time.Hour
)

// askState is what one person's card for one account says of their
// requests: one that waits, or the reason the last was not approved.
type askState struct {
	request string // the waiting request's ID
	denied  string // the approver's reason, "-" for none
	at      int64  // when it was denied
	gave    int64  // the latest end of access an approved request gave that still runs
}

// asksLeftLocked reports whether person may send one more request now, and
// counts it. Counts whose hour has passed are dropped once there are as many
// as maxAttemptKeys; while that many are live, someone with none is refused
// rather than another forgotten.
func (l *Lab) asksLeftLocked(person string) bool {
	now := l.now()
	if l.asks == nil {
		l.asks = make(map[string]*window)
	}
	w := l.asks[person]
	if w == nil || now.Sub(w.start) >= requestAskWindow {
		if w == nil && len(l.asks) >= maxAttemptKeys {
			for id, old := range l.asks {
				if now.Sub(old.start) >= requestAskWindow {
					delete(l.asks, id)
				}
			}
			if len(l.asks) >= maxAttemptKeys {
				return false
			}
		}
		w = &window{start: now}
		l.asks[person] = w
	}
	if w.count >= requestAsks {
		return false
	}
	w.count++
	return true
}

// reloadRequestsLocked rebuilds what the cards say of requests, and when
// the next one expires or leaves. A list that does not read says nothing,
// and is tried again a minute later.
func (l *Lab) reloadRequestsLocked() error {
	if l.remote == nil || l.store == nil {
		return nil
	}
	now := l.now()
	list, e := l.store.listRequests()
	if e != nil {
		l.remote.asks, l.remote.requestsNext = map[string]askState{}, now.Add(expiryRetry)
		return e
	}
	asks, last := make(map[string]askState), make(map[string]accessRequest)
	var next time.Time
	later := func(at int64) {
		if t := time.Unix(at, 0); next.IsZero() || t.Before(next) {
			next = t
		}
	}
	wait, keep := int64(requestWait/time.Second), int64(requestKeep/time.Second)
	gave := make(map[string]int64)
	for _, q := range list {
		key := q.Account + "/" + q.Person
		if q.State == requestApproved && q.Until > now.Unix() && q.Until > gave[key] {
			gave[key] = q.Until
		}
		switch {
		case q.open(now):
			asks[key] = askState{request: q.ID}
			later(q.Asked + wait)
		case q.State == requestWaiting:
			later(now.Unix()) // past its wait: it expires now
		default:
			later(q.settled() + keep)
			// The latest answer counts. Of two in the same second, the one
			// asked later does: a person has one open request per account,
			// so it came after. Of two asked in the same second too, a
			// denial gives way to the other.
			if was, ok := last[key]; !ok || q.Answered > was.Answered ||
				q.Answered == was.Answered && (q.Asked > was.Asked || q.Asked == was.Asked && was.State == requestDenied) {
				last[key] = q
			}
		}
	}
	for key, q := range last {
		if _, waiting := asks[key]; waiting || q.State != requestDenied || now.Unix() >= q.Answered+wait {
			continue
		}
		note := q.Note
		if note == "" {
			note = "-"
		}
		asks[key] = askState{denied: note, at: q.Answered}
	}
	for key, until := range gave {
		state := asks[key]
		state.gave = until
		asks[key] = state
	}
	l.remote.asks, l.remote.requestsNext = asks, next
	return nil
}

// standingLocked lists who is on the account's May ask and on the account
// other than through a request approved for it that still runs: access
// given before ADR 0019's rule held, or restored from a backup of then. They
// connect without asking, so the pages show them beside the rule, with Take
// off. Nothing takes their access away by itself.
func (l *Lab) standingLocked(a serverAccount) []string {
	standing, now := make([]string, 0), l.now().Unix()
	for _, person := range a.MayAsk {
		if _, on := slices.BinarySearch(a.People, person); !on {
			continue
		}
		t := a.term(person)
		if gave := l.remote.asks[a.ID+"/"+person].gave; t.Until != 0 && t.Until <= gave && now < t.Until {
			continue
		}
		standing = append(standing, person)
	}
	return standing
}

// requestsDueLocked runs every second: once a request is past its wait or
// its keep, it expires or leaves (sweepRequests). Until then it costs one
// comparison.
func (l *Lab) requestsDueLocked() {
	if l.remote == nil || l.store == nil || l.remote.requestsNext.IsZero() || l.now().Before(l.remote.requestsNext) {
		return
	}
	if _, e := l.store.sweepRequests(l.now()); e != nil {
		l.remote.requestsNext = l.now().Add(expiryRetry)
		return
	}
	_ = l.reloadRequestsLocked()
}

// askRowLocked is the card of an account s's person may ask for and is not
// on (ADR 0019): its server as on any card, what their requests say, and
// nothing it would open.
func (l *Lab) askRowLocked(s *session, link string, info accountInfo) accessRow {
	trust := "unavailable"
	if t, ok := l.remote.targets[info.server]; ok && usableTarget(t, l.now()) && kindFits(t.Protocol, info.kind) {
		trust = "verified"
		if l.certificateChangedLocked(t) {
			trust = "stopped"
		}
	}
	row := accessRow{Account: link, Server: info.server, Name: info.name, Protocol: info.protocol, Username: info.username, Trust: trust,
		Unchecked: l.remote.unchecked[info.server], System: info.system, Folder: info.folder, Ask: "ask", Longest: info.longest, Reaches: info.reaches}
	state := l.remote.asks[info.account+"/"+s.owner]
	switch {
	case state.request != "":
		row.Ask, row.Request = "waiting", state.request
	case state.denied != "" && l.now().Unix() < state.at+int64(requestWait/time.Second):
		row.Denied = state.denied
	}
	return row
}

// requestsHTTP is the API of requests for access. Returns with l.mu
// released.
//   - GET /api/requests: the requests the viewer may see (requestsFor), for
//     approvers, administrators and auditors.
//   - POST /api/requests: a person sends one, for an account on a card of
//     theirs: its link's ID, the seconds asked and the reason. A ready
//     session is enough: asking gives nothing.
//   - POST /api/requests/{id}/withdraw: its asker takes it back.
//   - POST /api/requests/{id}/approve, /deny (with an optional reason) and
//     /end: an approver or administrator, with a factor proved within
//     freshProof, as for every change that gives or takes access.
func (l *Lab) requestsHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	status := 204
	var result any
	defer func() {
		l.mu.Unlock()
		switch {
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
	if l.remote == nil || l.store == nil {
		status = 404
		return
	}
	if r.URL.Path == "/api/requests" && r.Method == "GET" {
		if role != roleAdmin && role != roleAuditor && role != roleApprover {
			status = 403
			return
		}
		list, e := l.store.requestsFor(s.owner, l.now())
		if e != nil {
			status = 503
			return
		}
		result = list
		return
	}
	if r.URL.Path == "/api/requests" && r.Method == "POST" {
		if !l.serversLocked(s) {
			status = 403
			return
		}
		fields, ok := readFields(w, r, 2048, "account", "seconds", "reason")
		seconds, pe := strconv.ParseInt(fields["seconds"], 10, 64)
		if !ok || !validID(fields["account"]) || pe != nil || strconv.FormatInt(seconds, 10) != fields["seconds"] || !slices.Contains(requestTimes, seconds) || !reasonText(fields["reason"]) {
			status = 400
			return
		}
		info, listed := l.remote.accounts[fields["account"]]
		if !listed || !info.mayAsk[s.owner] {
			status = 404
			return
		}
		if !l.asksLeftLocked(s.owner) {
			status = 429
			return
		}
		note := l.noteLocked(s, "access-requested")
		note.Person = s.owner
		_, e := l.store.askAccess(s.owner, info.account, seconds, fields["reason"], l.now(), note)
		status = requestStatus(e)
		if e == nil {
			_ = l.reloadRequestsLocked()
		}
		return
	}
	rest, under := strings.CutPrefix(r.URL.Path, "/api/requests/")
	request, action, _ := strings.Cut(rest, "/")
	if !under || !validID(request) || r.Method != "POST" || action != "withdraw" && action != "approve" && action != "deny" && action != "end" {
		status = 404
		return
	}
	now := l.now()
	if action == "withdraw" {
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		status = requestStatus(l.store.withdrawRequest(s.owner, request, now, l.noteLocked(s, "request-withdrawn")))
		if status == 204 {
			_ = l.reloadRequestsLocked()
		}
		return
	}
	// Answering gives or takes access: approvers and administrators, with a
	// fresh factor, within the limit of changes to servers.
	if role != roleAdmin && role != roleApprover {
		status = 403
		return
	}
	if l.readyLocked(id, true) != s {
		status = http.StatusPreconditionRequired
		return
	}
	if !l.attemptLocked("servers:"+s.username, serverAttempts) {
		status = 429
		return
	}
	s.last = now
	var e error
	switch action {
	case "approve":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		e = l.store.answerRequest(s.owner, request, true, "", now, l.noteLocked(s, "request-approved"), l.noteLocked(s, "access-until"))
	case "deny":
		fields, ok := readFields(w, r, 2048, "reason")
		if !ok || fields["reason"] != "" && !reasonText(fields["reason"]) {
			status = 400
			return
		}
		e = l.store.answerRequest(s.owner, request, false, fields["reason"], now, l.noteLocked(s, "request-denied"))
	case "end":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		e = l.store.endRequest(s.owner, request, now, l.noteLocked(s, "request-ended"))
	}
	status = requestStatus(e)
	switch {
	case status == 204:
		// The person's access changed: their card, and any session the
		// access it gave opened, follow at once.
		_ = l.reloadServersLocked()
	case e == errStale && action != "end":
		// An answer to a request that no longer applies closes it.
		if l.store.lapseRequest(request, now) == nil {
			_ = l.reloadRequestsLocked()
		}
	}
}

// requestStatus is the answer to a change to a request: 404 for none, or
// none of the viewer's; 409 when it waits already or no longer applies; 422
// when nobody else could approve it; 429 past a limit; 403 otherwise.
func requestStatus(e error) int {
	switch e {
	case nil:
		return 204
	case errMissing:
		return 404
	case errDuplicate, errStale:
		return 409
	case errNobodyElse:
		return 422
	case errLimited:
		return 429
	}
	return 403
}
