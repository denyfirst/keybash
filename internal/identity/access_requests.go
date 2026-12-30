package identity

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/denyfirst/keybash/internal/unseen"
	bolt "go.etcd.io/bbolt"
)

// Access on request (docs/adr/0019-access-on-request.md). A person on an
// account who needs approval for it asks, for a time and with a reason;
// asking gives nothing. An approver, or an administrator, who is not the
// asker approves or denies it. An approval opens a time from that moment
// until the time asked runs out, or their own end on the account if sooner.
// Then their sessions end, and they stay on the account to ask again. Each
// request is one sealed record, by its own random ID. An optional additive
// namespace: a database stays as it was until the first request.
var requestBucket = []byte("access-requests-v1")

const (
	// requestWait is how long a request waits for an answer; then it
	// expires, recorded with no actor.
	requestWait = 24 * time.Hour
	// requestKeep is how long an answered request stays; Activity keeps it
	// after that.
	requestKeep = 30 * 24 * time.Hour
	// maxOpenRequests are the requests one person may have waiting at once,
	// one per account.
	maxOpenRequests = 8
	// maxRequests is how many are kept in all. With 256 people and eight
	// waiting each, waiting requests alone never fill it; the oldest
	// answered one makes room for a new one.
	maxRequests = 4096
	// maxRequestRecord bounds one record: the longest reason and note, each
	// escaped in full, and the IDs.
	maxRequestRecord = 8 * 1024
	// A reason is a few words on one line.
	reasonShortest, reasonLongest = 3, 200
)

// The states of a request. Only a waiting one changes, and only an approved
// one ends early.
const (
	requestWaiting   = "waiting"
	requestApproved  = "approved"
	requestDenied    = "denied"
	requestWithdrawn = "withdrawn"
	requestExpired   = "expired"
	requestEnded     = "ended"
)

// errStale: the request no longer applies. The person or the account it
// names changed since it was sent, so it cannot be approved, or the access
// it gave ended already.
var errStale = errors.New("the request no longer applies")

// errClockBack: the server's clock stands before the request was made, so an
// approval cannot say until when it lasts.
var errClockBack = errors.New("the clock stands before the request")

// accessRequest is one person's request for one account, for a time.
type accessRequest struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	Person  string `json:"person"`
	Seconds int64  `json:"seconds"` // asked for, one of requestTimes
	Reason  string `json:"reason"`
	Asked   int64  `json:"asked"`
	State   string `json:"state"`
	// By and Answered: who answered and when. A withdrawn request is
	// answered by its asker, an expired one by nobody. Note is the
	// approver's reason for not approving it, if they gave one. Until is
	// the end an approval set.
	By       string `json:"by,omitempty"`
	Answered int64  `json:"answered,omitempty"`
	Note     string `json:"note,omitempty"`
	Until    int64  `json:"until,omitempty"`
	// EndedBy and Ended: the approver who ended the access early, and when.
	EndedBy string `json:"ended_by,omitempty"`
	Ended   int64  `json:"ended,omitempty"`
}

// reasonText is a reason or note as a person may type one: one line of
// reasonShortest to reasonLongest characters, with no hidden characters
// (which could reorder what an approver reads), and no space at either end.
func reasonText(text string) bool { return keptReason(text) && !unseen.In(text) }

// keptReason is one as a record may hold it (see label).
func keptReason(text string) bool {
	n := utf8.RuneCountInString(text)
	return keptName(text, 4*reasonLongest) && n >= reasonShortest && n <= reasonLongest && !strings.ContainsRune(text, utf8.RuneError)
}

// valid checks a request's shape: its IDs, its time and reason, and fields
// that fit its state.
func (q accessRequest) valid() bool {
	if !validID(q.ID) || !validID(q.Account) || !validID(q.Person) || !slices.Contains(requestTimes, q.Seconds) || !keptReason(q.Reason) || q.Asked <= 0 || q.Asked >= 1<<40 ||
		q.Note != "" && !keptReason(q.Note) || q.Answered != 0 && q.Answered < q.Asked {
		return false
	}
	answered := validID(q.By) && q.Answered > 0
	ended := validID(q.EndedBy) && q.Ended >= q.Answered
	// An approved time lasts what was asked, or less when the person's own
	// end on the account came first (ADR 0019).
	gave := q.Until > q.Answered && q.Until <= q.Answered+q.Seconds
	switch q.State {
	case requestWaiting:
		return q.By == "" && q.Answered == 0 && q.Note == "" && q.Until == 0 && q.EndedBy == "" && q.Ended == 0
	case requestApproved:
		return answered && q.By != q.Person && q.Note == "" && gave && q.EndedBy == "" && q.Ended == 0
	case requestEnded:
		return answered && q.By != q.Person && q.Note == "" && gave && ended && q.Ended < q.Until
	case requestDenied:
		return answered && q.By != q.Person && q.Until == 0 && q.EndedBy == "" && q.Ended == 0
	case requestWithdrawn:
		return answered && q.By == q.Person && q.Note == "" && q.Until == 0 && q.EndedBy == "" && q.Ended == 0
	case requestExpired:
		return q.By == "" && q.Answered > 0 && q.Note == "" && q.Until == 0 && q.EndedBy == "" && q.Ended == 0
	}
	return false
}

// open reports whether a request still waits for an answer at now.
func (q accessRequest) open(now time.Time) bool {
	return q.State == requestWaiting && now.Unix() < q.Asked+int64(requestWait/time.Second)
}

// running reports whether the time an approved request gave still runs on
// account a: its person is on it needing approval, and their approved time is
// this request's and has not passed. Ending it early, blocking them, a new
// mark or taking them off closes it.
func (q accessRequest) running(a serverAccount, now time.Time) bool {
	_, listed := slices.BinarySearch(a.People, q.Person)
	t := a.term(q.Person)
	return q.State == requestApproved && listed && a.needsApproval(q.Person) && t.Open == q.Until && t.approvedAt(now)
}

// settled is when a request stopped changing, which starts its requestKeep.
func (q accessRequest) settled() int64 {
	return max(q.Asked, q.Answered, q.Ended)
}

func (s *Store) readRequest(tx *bolt.Tx, id string) (accessRequest, uint64, error) {
	var q accessRequest
	b := tx.Bucket(requestBucket)
	if !validID(id) || b == nil || b.Get([]byte(id)) == nil {
		return q, 0, errMissing
	}
	plain, revision, e := s.unseal("access-request", id, id, b.Get([]byte(id)))
	if e != nil {
		return q, 0, errRefused
	}
	defer clear(plain)
	if decodeRecord(plain, &q, maxRequestRecord) != nil || q.ID != id || !q.valid() {
		return accessRequest{}, 0, errRefused
	}
	return q, revision, nil
}

func (s *Store) putRequest(tx *bolt.Tx, q accessRequest, revision uint64) error {
	if !q.valid() || revision >= 1<<31 {
		return errRefused
	}
	b, e := tx.CreateBucketIfNotExists(requestBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(q)
	if e != nil || len(plain) > maxRequestRecord {
		return errRefused
	}
	defer clear(plain)
	sealed, e := s.seal(tx, "access-request", q.ID, q.ID, revision+1, plain)
	if e != nil {
		return errRefused
	}
	return b.Put([]byte(q.ID), sealed)
}

// requests is every request, each read as the service would; one that does
// not read refuses the whole list.
func (s *Store) requests(tx *bolt.Tx) ([]accessRequest, error) {
	list := make([]accessRequest, 0)
	b := tx.Bucket(requestBucket)
	if b == nil {
		return list, nil
	}
	e := b.ForEach(func(k, _ []byte) error {
		if len(list) >= maxRequests {
			return errRefused
		}
		q, _, e := s.readRequest(tx, string(k))
		if e != nil {
			return errRefused
		}
		list = append(list, q)
		return nil
	})
	if e != nil {
		return nil, errRefused
	}
	return list, nil
}

// listRequests is every request, in its own transaction.
func (s *Store) listRequests() ([]accessRequest, error) {
	var list []accessRequest
	e := s.view(func(tx *bolt.Tx) error { var e error; list, e = s.requests(tx); return e })
	return list, e
}

// answers reports whether by may answer requests for account a: an active
// administrator, or an active approver when the account names no approvers
// or names them (ADR 0019). Whether they asked it themselves is checked
// apart.
func answers(by durableAccount, a serverAccount) bool {
	if by.Disabled || by.Invited {
		return false
	}
	switch by.Role {
	case roleAdmin:
		return true
	case roleApprover:
		_, named := slices.BinarySearch(a.Approvers, by.ID)
		return len(a.Approvers) == 0 || named
	}
	return false
}

// answerersOf names who besides the administrators may answer a person's
// request for an account now: the account's named approvers who still answer,
// or, with none named, any approver, so long as one is someone else.
// approvers counts the active ones. Nobody answers their own request.
func answerersOf(a serverAccount, person string, people map[string]durableAccount, approvers int) ([]string, bool) {
	if len(a.Approvers) == 0 {
		if p, ok := people[person]; ok && answers(p, a) && p.Role == roleApprover {
			approvers--
		}
		return nil, approvers > 0
	}
	to := make([]string, 0, len(a.Approvers))
	for _, id := range a.Approvers {
		if p, ok := people[id]; ok && id != person && answers(p, a) {
			to = append(to, p.Username)
		}
	}
	slices.Sort(to)
	return to, false
}

// listAnswerers is everyone who may answer some account's requests now: the
// active administrators and approvers, each as their ID and role alone.
func (s *Store) listAnswerers() ([]durableAccount, error) {
	list := make([]durableAccount, 0)
	e := s.view(func(tx *bolt.Tx) error {
		all, e := s.accounts(tx)
		for _, by := range all {
			if !by.Disabled && !by.Invited && (by.Role == roleAdmin || by.Role == roleApprover) {
				list = append(list, durableAccount{ID: by.ID, Role: by.Role})
			}
		}
		return e
	})
	if e != nil {
		return nil, errRefused
	}
	return list, nil
}

// mayAnswer reports whether actor may answer requests for account a now.
func (s *Store) mayAnswer(tx *bolt.Tx, actor string, a serverAccount) bool {
	by, e := s.readAccount(tx, actor)
	return e == nil && answers(by, a)
}

// someoneElseAnswers reports whether anyone but person may answer requests
// for account a: otherwise nobody could approve theirs.
func (s *Store) someoneElseAnswers(tx *bolt.Tx, a serverAccount, person string) (bool, error) {
	all, e := s.accounts(tx)
	if e != nil {
		return false, errRefused
	}
	return slices.ContainsFunc(all, func(by durableAccount) bool { return by.ID != person && answers(by, a) }), nil
}

// mayStillAsk reports whether a request may still give person a time on
// account a (ADR 0019): they can sign in and hold access, are on it needing
// approval, are not blocked on it or past their end there, and no time a
// request approved runs for them now.
func (s *Store) mayStillAsk(tx *bolt.Tx, a serverAccount, person string, now time.Time) bool {
	p, e := s.readAccount(tx, person)
	_, listed := slices.BinarySearch(a.People, person)
	t := a.term(person)
	return e == nil && !p.Disabled && !p.Invited && p.Role != roleAuditor && listed && a.needsApproval(person) &&
		!t.Blocked && (t.Until == 0 || now.Unix() < t.Until) && !t.approvedAt(now)
}

// errNobodyElse: nobody but the asker may answer requests for this account,
// so a request could never be approved, and is not sent.
var errNobodyElse = errors.New("nobody else may approve it")

// askAccess sends person's request for an account: for seconds, at most its
// longest time, with a reason. They must be on it, needing approval, outside
// an approved time, with no other request for it waiting and fewer than
// maxOpenRequests in all, and someone else must be able to approve it. When
// maxRequests are kept, the oldest answered one leaves to make room.
func (s *Store) askAccess(person, account string, seconds int64, reason string, now time.Time, notes ...activityEntry) (string, error) {
	id, e := randomID()
	if e != nil {
		return "", e
	}
	if !validID(person) || !validID(account) || !reasonText(reason) || !slices.Contains(requestTimes, seconds) {
		return "", errRefused
	}
	e = s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		a, _, e := s.serverAccount(tx, account)
		if e != nil {
			return errMissing
		}
		if !s.mayStillAsk(tx, a, person, now) || seconds > a.longest() {
			return errRefused
		}
		if other, e := s.someoneElseAnswers(tx, a, person); e != nil || !other {
			return errNobodyElse
		}
		all, e := s.requests(tx)
		if e != nil {
			return e
		}
		waiting := 0
		for _, q := range all {
			if q.Person != person || !q.open(now) {
				continue
			}
			if q.Account == account {
				return errDuplicate
			}
			waiting++
		}
		if waiting >= maxOpenRequests {
			return errLimited
		}
		if len(all) >= maxRequests {
			oldest := -1
			for i, q := range all {
				if q.State != requestWaiting && (oldest < 0 || q.settled() < all[oldest].settled()) {
					oldest = i
				}
			}
			if oldest < 0 || tx.Bucket(requestBucket).Delete([]byte(all[oldest].ID)) != nil {
				return errLimited
			}
		}
		if b := tx.Bucket(requestBucket); b != nil && b.Get([]byte(id)) != nil {
			return errRefused
		}
		for i := range notes {
			notes[i].Detail = map[string]string{"request": id, "seconds": strconv.FormatInt(seconds, 10), "reason": reason}
		}
		s.reach(tx, a, notes)
		return s.putRequest(tx, accessRequest{ID: id, Account: account, Person: person, Seconds: seconds, Reason: reason, Asked: now.Unix(), State: requestWaiting}, 0)
	})
	if e != nil {
		return "", e
	}
	return id, nil
}

// changeRequest applies one change to a request and the account it names, in
// one transaction: change sees the account as it is now (errMissing for
// none) and says whether it changed it too.
func (s *Store) changeRequest(id string, change func(tx *bolt.Tx, q *accessRequest, a *serverAccount, found bool) (bool, error), notes ...activityEntry) error {
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		q, revision, e := s.readRequest(tx, id)
		if e != nil {
			return e
		}
		a, accountRevision, ae := s.serverAccount(tx, q.Account)
		if ae != nil && ae != errMissing {
			return errRefused
		}
		touched, e := change(tx, &q, &a, ae == nil)
		if e != nil {
			return e
		}
		// What each note says is known only now: whose request it was, and
		// the end of the time an approval gave.
		for i := range notes {
			d := map[string]string{"request": q.ID}
			switch notes[i].Kind {
			case "request-approved":
				d["seconds"], d["until"] = strconv.FormatInt(q.Seconds, 10), strconv.FormatInt(q.Until, 10)
			case "request-denied":
				if q.Note != "" {
					d["reason"] = q.Note
				}
			case "request-expired":
				d["why"] = "lapsed"
			}
			notes[i].Detail, notes[i].Person = d, q.Person
			notes[i] = s.named(tx, notes[i], time.Unix(notes[i].Time, 0))
		}
		if ae == nil {
			s.reach(tx, a, notes)
		} else {
			for i := range notes {
				notes[i].Account = q.Account
			}
		}
		if touched && s.putServerAccount(tx, a, accountRevision) != nil {
			return errRefused
		}
		return s.putRequest(tx, q, revision)
	})
}

// notBefore is now, or at when the server's clock was set back behind it: a
// request is answered after it was asked and ended after it was answered,
// whatever the clock says.
func notBefore(at int64, now time.Time) int64 { return max(at, now.Unix()) }

// withdrawRequest is its asker taking back a request that still waits.
func (s *Store) withdrawRequest(person, id string, now time.Time, notes ...activityEntry) error {
	return s.changeRequest(id, func(_ *bolt.Tx, q *accessRequest, _ *serverAccount, _ bool) (bool, error) {
		if q.Person != person {
			return false, errMissing
		}
		if !q.open(now) {
			return false, errStale
		}
		q.State, q.By, q.Answered = requestWithdrawn, person, notBefore(q.Asked, now)
		return false, nil
	}, notes...)
}

// answerRequest approves or denies a request that still waits, by someone
// who may answer it and did not send it. Approving checks again that it
// applies, then puts the person on the account until now plus the time
// asked (ADR 0016). note is the reason for not approving it, if any.
func (s *Store) answerRequest(actor, id string, approve bool, note string, now time.Time, notes ...activityEntry) error {
	if note != "" && (approve || !reasonText(note)) {
		return errRefused
	}
	return s.changeRequest(id, func(tx *bolt.Tx, q *accessRequest, a *serverAccount, found bool) (bool, error) {
		if !q.open(now) {
			return false, errStale
		}
		if !found {
			return false, errStale
		}
		if q.Person == actor || !s.mayAnswer(tx, actor, *a) {
			return false, errRefused
		}
		q.By, q.Answered = actor, notBefore(q.Asked, now)
		if !approve {
			q.State, q.Note = requestDenied, note
			return false, nil
		}
		// How long the access would last depends on the clock, so with one
		// that stands before the request nothing is opened.
		if now.Unix() < q.Asked {
			return false, errClockBack
		}
		if !s.mayStillAsk(tx, *a, q.Person, now) {
			return false, errStale
		}
		// Their time starts now, and ends no later than their own end on
		// the account. It opens nothing else: they are on it already.
		t := a.term(q.Person)
		q.State, q.Until = requestApproved, now.Unix()+q.Seconds
		if t.Until != 0 && t.Until < q.Until {
			q.Until = t.Until
		}
		t.Open = q.Until
		a.setTerm(t)
		return true, nil
	}, notes...)
}

// lapseRequest closes a request that still waits but no longer applies
// (ADR 0019): its person can no longer be given the account, or the account
// is gone. It expires at once, recorded with no actor and why. errUnchanged
// while it still applies.
func (s *Store) lapseRequest(id string, now time.Time) error {
	note := activityEntry{Time: now.Unix(), Kind: "request-expired"}
	return s.changeRequest(id, func(tx *bolt.Tx, q *accessRequest, a *serverAccount, found bool) (bool, error) {
		if !q.open(now) || found && s.mayStillAsk(tx, *a, q.Person, now) {
			return false, errUnchanged
		}
		q.State, q.Answered = requestExpired, notBefore(q.Asked, now)
		return false, nil
	}, note)
}

// endRequest is the approver of a request ending the time it gave before its
// end: the person stays on the account, and may ask again. It applies only
// while that time is the one the request gave, and only by its approver
// while they may still answer for the account.
func (s *Store) endRequest(actor, id string, now time.Time, notes ...activityEntry) error {
	return s.changeRequest(id, func(tx *bolt.Tx, q *accessRequest, a *serverAccount, found bool) (bool, error) {
		if q.State != requestApproved || q.By != actor {
			return false, errMissing
		}
		if !found || !s.mayAnswer(tx, actor, *a) {
			return false, errRefused
		}
		if !q.running(*a, now) {
			return false, errStale
		}
		t := a.term(q.Person)
		t.Open = 0
		a.setTerm(t)
		q.State, q.EndedBy, q.Ended = requestEnded, actor, notBefore(q.Answered, now)
		return true, nil
	}, notes...)
}

// sweepRequests expires the requests nobody answered within requestWait,
// each recorded with no actor, and removes those settled more than
// requestKeep ago. It returns when it next has something to do, the zero
// time for never.
func (s *Store) sweepRequests(now time.Time) (time.Time, error) {
	var next time.Time
	e := s.update(func(tx *bolt.Tx) error {
		all, e := s.requests(tx)
		if e != nil {
			return e
		}
		later := func(at int64) {
			if t := time.Unix(at, 0); next.IsZero() || t.Before(next) {
				next = t
			}
		}
		wait, keep := int64(requestWait/time.Second), int64(requestKeep/time.Second)
		for _, q := range all {
			switch {
			case q.State == requestWaiting && now.Unix() >= q.Asked+wait:
				_, revision, e := s.readRequest(tx, q.ID)
				if e != nil {
					return e
				}
				q.State, q.Answered = requestExpired, notBefore(q.Asked, now)
				if e := s.putRequest(tx, q, revision); e != nil {
					return e
				}
				note := activityEntry{Time: now.Unix(), Kind: "request-expired", Person: q.Person, Account: q.Account, Detail: map[string]string{"request": q.ID}}
				if a, _, e := s.serverAccount(tx, q.Account); e == nil {
					notes := []activityEntry{note}
					s.reach(tx, a, notes)
					note = notes[0]
				}
				if e := s.appendActivity(tx, now, s.named(tx, note, now)); e != nil {
					return e
				}
				later(q.settled() + keep)
			case q.State == requestWaiting:
				later(q.Asked + wait)
			case now.Unix() >= q.settled()+keep:
				if tx.Bucket(requestBucket).Delete([]byte(q.ID)) != nil {
					return errRefused
				}
			default:
				later(q.settled() + keep)
			}
		}
		return nil
	})
	return next, e
}

// requestView is one request as the Requests page shows it: who asked, for
// which account and its servers, for how long and why, and, once approved,
// by whom and until when. The page shows only what is open, so a settled
// request, a denial's reason and who ended an access are never sent: Activity
// keeps them (ADR 0019). Never a secret. Names of people or an account
// removed since are empty.
type requestView struct {
	ID       string `json:"id"`
	Account  string `json:"account"`
	Username string `json:"username"` // the account's name on its servers
	// Servers names the first requestServerNames of its servers, by name;
	// Reaches counts them all.
	Servers    []requestServer `json:"servers"`
	Reaches    int             `json:"reaches"`
	Person     string          `json:"person"`
	PersonName string          `json:"person_name"`
	Seconds    int64           `json:"seconds"`
	Reason     string          `json:"reason"`
	Asked      int64           `json:"asked"`
	Expires    int64           `json:"expires,omitempty"` // a waiting one's end
	State      string          `json:"state"`
	ByName     string          `json:"by_name,omitempty"`
	Answered   int64           `json:"answered,omitempty"`
	Until      int64           `json:"until,omitempty"`
	// Running: the access it gave is still the person's, until its end.
	// Answer: the viewer may approve or deny it now. End: the viewer may end
	// that access now. Own: the viewer sent it.
	Running bool `json:"running,omitempty"`
	Answer  bool `json:"answer,omitempty"`
	End     bool `json:"end,omitempty"`
	Own     bool `json:"own,omitempty"`
	// To names who may answer a waiting request now, besides the
	// administrators: the account's named approvers, or, with none named,
	// AnyApprover. Neither counts the person who asked. Both empty: only an
	// administrator can.
	To          []string `json:"to,omitempty"`
	AnyApprover bool     `json:"any_approver,omitempty"`
}

// The Requests page shows at most requestsShown requests, and of each the
// first requestServerNames servers: with every name and reason at its
// longest, and 16 approvers named on each, the answer stays under the
// page's 512 KiB.
const (
	requestsShown      = 60
	requestServerNames = 3
)

// requestServer is one server a requested account is on.
type requestServer struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
}

// requestList is what the Requests page shows: at most requestsShown
// requests, More how many more there are, and Waiting how many of all the
// viewer may answer now.
type requestList struct {
	Requests []requestView `json:"requests"`
	More     int           `json:"more"`
	Waiting  int           `json:"waiting"`
}

// requestsFor is the open requests viewer may see, in one transaction: the
// ones waiting for an answer, and the approved ones whose access runs now.
// Administrators and auditors see all of them; an approver sees those they
// may answer and their own. Waiting ones come first, oldest first; then the
// running ones, latest first.
func (s *Store) requestsFor(viewer string, now time.Time) (requestList, error) {
	list := make([]requestView, 0)
	e := s.view(func(tx *bolt.Tx) error {
		by, e := s.readAccount(tx, viewer)
		if e != nil || by.Role != roleAdmin && by.Role != roleAuditor && by.Role != roleApprover {
			return errRefused
		}
		all, e := s.requests(tx)
		if e != nil {
			return e
		}
		people, e := s.accounts(tx)
		if e != nil {
			return errRefused
		}
		names, byID, approvers := make(map[string]string, len(people)), make(map[string]durableAccount, len(people)), 0
		for _, p := range people {
			names[p.ID], byID[p.ID] = p.Username, p
			if p.Role == roleApprover && !p.Disabled && !p.Invited {
				approvers++
			}
		}
		servers, e := s.servers(tx)
		if e != nil {
			return errRefused
		}
		where := make(map[string]webServer, len(servers))
		for _, w := range servers {
			where[w.ID] = w
		}
		read := map[string]*serverAccount{}
		for _, q := range all {
			a, seen := read[q.Account]
			if !seen {
				if got, _, e := s.serverAccount(tx, q.Account); e == nil {
					a = &got
				} else if e != errMissing {
					return errRefused
				}
				read[q.Account] = a
			}
			own := q.Person == viewer
			may := a != nil && answers(by, *a) && by.Role != roleAuditor
			if by.Role == roleApprover && !own && !may {
				continue
			}
			v := requestView{ID: q.ID, Account: q.Account, Servers: make([]requestServer, 0), Person: q.Person, PersonName: names[q.Person], Seconds: q.Seconds,
				Reason: q.Reason, Asked: q.Asked, State: q.State, ByName: names[q.By], Answered: q.Answered, Until: q.Until, Own: own}
			if q.State == requestWaiting {
				v.Expires = q.Asked + int64(requestWait/time.Second)
				if !q.open(now) {
					v.State = requestExpired // the sweep records it within a second
				}
			}
			if a != nil {
				v.Username = a.Current.Username
				for _, link := range a.Links {
					if w, ok := where[link.Server]; ok {
						v.Servers = append(v.Servers, requestServer{Name: w.Name, Protocol: w.Protocol})
					}
				}
				slices.SortFunc(v.Servers, func(x, y requestServer) int { return strings.Compare(x.Name, y.Name) })
				v.Reaches, v.Servers = len(v.Servers), v.Servers[:min(len(v.Servers), requestServerNames)]
				v.Answer = may && !own && q.open(now)
				v.Running = q.running(*a, now)
				if t := a.term(q.Person); v.Running && t.Until != 0 && t.Until < v.Until {
					v.Until = t.Until // an earlier end on the account, set since, comes first
				}
				v.End = may && v.Running && q.By == viewer
				if v.State == requestWaiting {
					v.To, v.AnyApprover = answerersOf(*a, q.Person, byID, approvers)
				}
			}
			// Settled, or approved and over: it has left the page.
			if v.State != requestWaiting && !v.Running {
				continue
			}
			list = append(list, v)
		}
		return nil
	})
	if e != nil {
		return requestList{}, e
	}
	slices.SortFunc(list, func(x, y requestView) int {
		xw, yw := x.State == requestWaiting, y.State == requestWaiting
		switch {
		case xw && !yw:
			return -1
		case yw && !xw:
			return 1
		case xw:
			if x.Asked != y.Asked {
				return int(x.Asked - y.Asked)
			}
		default:
			xs, ys := max(x.Asked, x.Answered), max(y.Asked, y.Answered)
			if xs != ys {
				return int(ys - xs)
			}
		}
		return strings.Compare(x.ID, y.ID)
	})
	waiting := 0
	for _, v := range list {
		if v.Answer {
			waiting++
		}
	}
	shown := min(len(list), requestsShown)
	return requestList{Requests: list[:shown], More: len(list) - shown, Waiting: waiting}, nil
}
