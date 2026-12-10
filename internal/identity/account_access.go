package identity

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
)

// accountInfo is what the gateway keeps of an account on one server between
// changes, to decide who may use it there: never its secret. The gateway
// keeps one per link, by the link's ID (ADR 0018), which is what a person
// opens. It is rebuilt from the store with the servers
// (reloadServersLocked).
type accountInfo struct {
	account                string // the account's own ID
	server, name, protocol string // the server's ID, name and protocol
	system                 string // the mark its cards show
	files                  string // what the server allows of file transfer, "" when off
	folder                 string // the name of the folder its server is in, "" for none (ADR 0017)
	username, kind         string
	// people is everyone listed, each with their term: the zero term when
	// they have none (ADR 0016).
	people map[string]accessTerm
	// needsApproval are the people on it who need approval, approvers the
	// approvers it names, longest the most a request may ask for in seconds,
	// and reaches how many servers it is on (ADR 0019).
	needsApproval map[string]bool
	approvers     []string
	longest       int64
	reaches       int
}

// admits reports whether person may use the account now: listed, and
// their term lets them through (accessTerm.reaches), as the store says.
func (info accountInfo) admits(person string, now time.Time) bool {
	term, listed := info.people[person]
	return listed && term.reaches(now, info.needsApproval[person])
}

// Putting a password account on another server needs its password typed
// again (ADR 0018). At most proofLimit wrong ones are compared per account in
// proofWindow, from the first; each is recorded. The count is the gateway's
// own: a restart, which only the operator can do, starts it again.
const (
	proofLimit  = 5
	proofWindow = time.Hour
)

// proofLeftLocked reports whether a password typed for account may be
// compared now. Counts whose hour has passed are dropped once there are as
// many as accounts may be; while that many are live, an account with none is
// refused rather than one forgotten.
func (l *Lab) proofLeftLocked(account string) bool {
	now := l.now()
	if w := l.proofs[account]; w != nil {
		return now.Sub(w.start) >= proofWindow || w.count < proofLimit
	}
	if len(l.proofs) >= maxAllAccounts {
		for id, w := range l.proofs {
			if now.Sub(w.start) >= proofWindow {
				delete(l.proofs, id)
			}
		}
	}
	return len(l.proofs) < maxAllAccounts
}

// proofWrongLocked counts a wrong password typed for account, after
// proofLeftLocked let it be compared.
func (l *Lab) proofWrongLocked(account string) {
	now := l.now()
	if l.proofs == nil {
		l.proofs = make(map[string]*window)
	}
	if w := l.proofs[account]; w == nil || now.Sub(w.start) >= proofWindow {
		l.proofs[account] = &window{start: now}
	}
	l.proofs[account].count++
}

// kindFits says whether a server of this protocol takes a secret of this
// kind: SSH a key or a password, a desktop a password.
func kindFits(protocol, kind string) bool {
	return protocol == "ssh" && (kind == "ssh-key" || kind == "password") || protocol == "rdp" && kind == "password"
}

// SSH accepts a key or a password; RDP a password. There is no fallback from
// one to the other: the account's secret is the only one tried.
func compatible(t RemoteTarget, c Credential) bool {
	return c.Username != "" && kindFits(t.Protocol, c.Kind)
}

// mayUseLocked is the server owner reaches through account: a reachable server
// whose account lists owner, who is not blocked on it, not past the end set
// for them, and, when they need approval, within a time a request approved.
// Administrators manage every server but connect only through accounts that
// list them.
func (l *Lab) mayUseLocked(owner, account string) (RemoteTarget, bool) {
	info, ok := l.remote.accounts[account]
	if !ok || !info.admits(owner, l.now()) {
		return RemoteTarget{}, false
	}
	t, ok := l.remote.targets[info.server]
	return t, ok
}

// accountLocked is the server and the account behind a link, when s's person
// may connect through it now: listed on it, the server usable, and a secret
// its protocol takes. The account is read again from the store, which must
// list them too and still hold this link on this server. Its current secret
// says whether its key has opened a session on this server.
func (l *Lab) accountLocked(s *session, link string) (RemoteTarget, serverAccount, bool) {
	if !l.serversLocked(s) || !validID(link) {
		return RemoteTarget{}, serverAccount{}, false
	}
	t, ok := l.mayUseLocked(s.owner, link)
	if !ok || !usableTarget(t, l.now()) {
		return RemoteTarget{}, serverAccount{}, false
	}
	a, e := l.store.readServerAccount(t.ID, l.remote.accounts[link].account)
	if e != nil || !a.mayReach(s.owner, l.now()) || !compatible(t, a.Current) {
		return RemoteTarget{}, serverAccount{}, false
	}
	here, _, on := a.linkOn(t.ID)
	if !on || here.ID != link {
		return RemoteTarget{}, serverAccount{}, false
	}
	a.Current.Used = here.Used
	return t, a, true
}

// leaseCutLocked says whether a lease must end now, and why: its person was
// blocked on the account or reached the end set for them (ADR 0016) or of
// the time a request approved, or came to need approval (ADR 0019), or was
// taken off, or the server's identity or what it allows of files changed.
func (l *Lab) leaseCutLocked(lease *remoteLease) (terminalweb.Reason, bool) {
	if info, ok := l.remote.accounts[lease.account]; ok {
		if term, listed := info.people[lease.owner]; listed && term.Blocked {
			return terminalweb.ReasonBlocked, true
		} else if listed && !info.admits(lease.owner, l.now()) {
			return terminalweb.ReasonAccessEnded, true
		}
	}
	// A Files session also ends when its server no longer allows what it was granted.
	if t, ok := l.mayUseLocked(lease.owner, lease.account); !ok || t.ID != lease.target || approvalFingerprint(t) != lease.approval || lease.files != "" && l.filesModeLocked(lease.account) != lease.files {
		return terminalweb.ReasonAccessChanged, true
	}
	return "", false
}

// cutLeasesLocked ends every lease that may not go on, each with its reason.
// Every change to servers calls it, and so does the expirer every second: a
// session past the end set for its person ends within a second.
func (l *Lab) cutLeasesLocked() {
	if l.remote == nil {
		return
	}
	for key, lease := range l.remote.leases {
		if why, cut := l.leaseCutLocked(lease); cut {
			if lease.cancel != nil {
				lease.cancel(why)
			}
			delete(l.remote.leases, key)
		}
	}
}

// expiryRetry is how long the gateway waits to try again to take people off
// whose end has passed, after a removal it could not write.
const expiryRetry = time.Minute

// expiryBatch is how many people past their end the expirer takes off in one
// second, so a shared end ("End of today" for many) never holds every
// request for long.
const expiryBatch = 32

// accessEndsLocked runs every second. Once the earliest end set for anyone,
// or of a time a request approved, has come, it ends the sessions of
// everyone past theirs, takes off those past their end, and closes the
// approved times that passed; until then it costs one comparison, however
// many accounts and people there are.
func (l *Lab) accessEndsLocked() {
	if l.remote == nil || l.remote.untilFirst == 0 || l.now().Unix() < l.remote.untilFirst {
		return
	}
	l.cutLeasesLocked()
	l.expireAccessLocked()
}

// expireAccessLocked takes off every person whose end has passed (ADR 0016),
// and closes every time a request approved that has passed (ADR 0019), each
// in a transaction recorded with no administrator, then reloads the
// accounts. Their access already ended at that moment: mayUseLocked refuses
// it and cutLeasesLocked ends their sessions, written or not. A change that
// fails is tried again a minute later.
func (l *Lab) expireAccessLocked() {
	if l.remote == nil || l.store == nil || l.now().Before(l.remote.expiryNext) {
		return
	}
	now, changed, failed, written := l.now(), false, false, 0
	// An account on many servers has a link on each, all with the same
	// people: each person is taken off it once.
	done := map[[2]string]bool{}
	for _, info := range l.remote.accounts {
		for person, term := range info.people {
			ended, closed := term.Until != 0 && now.Unix() >= term.Until, term.Open != 0 && now.Unix() >= term.Open
			if !ended && !closed || done[[2]string{info.account, person}] {
				continue
			}
			// Each removal is a written transaction while l.mu is held: a
			// second takes at most expiryBatch, and the rest follow in the
			// next ones. Their access already ended at the moment.
			if written >= expiryBatch {
				break
			}
			written++
			done[[2]string{info.account, person}] = true
			var e error
			if ended {
				note := activityEntry{Time: now.Unix(), Kind: "access-expired", Person: person, Account: info.account,
					Detail: map[string]string{"until": strconv.FormatInt(term.Until, 10)}}
				e = l.store.expireAccess(info.account, person, term.Until, now, note)
			} else {
				note := activityEntry{Time: now.Unix(), Kind: "approved-time-ended", Person: person, Account: info.account,
					Detail: map[string]string{"until": strconv.FormatInt(term.Open, 10)}}
				e = l.store.endApprovedTime(info.account, person, term.Open, now, note)
			}
			switch e {
			case nil:
				changed = true
			case errMissing: // it moved or went since: the reload below reads it again
				changed = true
			default:
				failed = true
			}
		}
	}
	if failed {
		l.remote.expiryNext = now.Add(expiryRetry)
	}
	if changed {
		_ = l.reloadServersLocked()
	}
}

// Opening an account needs a ready MFA session, not a fresh password and new
// code each time: sign-in already proved both factors, and the one-use
// 30-second lease stays bound to this session and person, the account's
// generation and the server's approval. redeemRemoteLocked checks them all
// again.
func (l *Lab) grantRemoteLocked(id [32]byte, account string) (string, error) {
	s := l.readyLocked(id, false)
	if s == nil || l.remote == nil || !l.serversLocked(s) || !validID(account) {
		return "", errRefused
	}
	if !l.attemptLocked("remote:"+s.username, remoteAttempts) {
		return "", errLimited
	}
	l.sweepRemotesLocked()
	t, a, ok := l.accountLocked(s, account)
	if !ok {
		return "", errRefused
	}
	return l.issueLeaseLocked(s, &remoteLease{session: id, owner: s.owner, account: account, accountID: a.ID, target: t.ID, approval: approvalFingerprint(t), generation: a.Generation})
}

// accessRow is one card on a person's own page: a server they reach, the
// account they sign in as, and nothing of its secret.
type accessRow struct {
	Account  string `json:"account"`
	Server   string `json:"server"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Username string `json:"username"`
	// Trust is what the card says: "verified" (ready), "stopped" (a desktop
	// shows another certificate than its pin, so nothing is sent until an
	// administrator checks it) or "unavailable".
	Trust string `json:"trust"`
	// Unchecked: an administrator pinned this desktop's certificate without
	// comparing it on the server's own screen.
	Unchecked bool `json:"unchecked,omitempty"`
	// Files is what the server allows of file transfer: "download" or
	// "both", and absent when off (ADR 0011).
	Files string `json:"files,omitempty"`
	// System is the mark the server's card shows, chosen by an administrator.
	System string `json:"system,omitempty"`
	// Blocked: an administrator blocked this person on the account; the card
	// says so and opens nothing. Until: the moment their access ends, Unix
	// seconds (ADR 0016): their end on the account, or the end of the time a
	// request approved when that comes first (ADR 0019).
	Blocked bool  `json:"blocked,omitempty"`
	Until   int64 `json:"until,omitempty"`
	// Folder is the name of the folder its server is in, absent when none
	// (ADR 0017): a heading on the page, and nothing more.
	Folder string `json:"folder,omitempty"`
	// Ask: the person is on this account needing approval, and no approved
	// time runs (ADR 0019): "ask", or "waiting" while their request waits,
	// whose ID Request is.
	// Longest is the most they may ask for, in seconds, and Reaches how many
	// servers the account is on. Denied is the approver's reason for not
	// approving their last request, within a day of it; "-" when they gave
	// none. Such a card opens nothing.
	Ask     string `json:"ask,omitempty"`
	Request string `json:"request,omitempty"`
	Longest int64  `json:"longest,omitempty"`
	Reaches int    `json:"reaches,omitempty"`
	Denied  string `json:"denied,omitempty"`
	// Alone: nobody but the person could approve a request for it, so the
	// card offers none (ADR 0019). The gateway checks again when one is sent.
	Alone bool `json:"alone,omitempty"`
}

// accessLocked lists them for s's person: every account that lists them,
// blocked ones included, and none whose end has passed. One they need
// approval for and have no approved time on offers Ask for access (ADR
// 0019).
func (l *Lab) accessLocked(s *session) []accessRow {
	rows := make([]accessRow, 0)
	if !l.serversLocked(s) {
		return rows
	}
	// Who may answer requests, read once and only for a person who asks;
	// a list that does not read marks no card Alone.
	var answerers []durableAccount
	read := false
	for account, info := range l.remote.accounts {
		term, listed := info.people[s.owner]
		if !listed || term.Until != 0 && l.now().Unix() >= term.Until {
			continue
		}
		// Someone who needs approval, is not blocked, and has no approved
		// time running sees Ask for access (ADR 0019); within an approved
		// time, the card connects until it ends.
		gated := info.needsApproval[s.owner]
		if gated && !term.Blocked && !term.approvedAt(l.now()) {
			if !read {
				answerers, _ = l.store.listAnswerers()
				read = true
			}
			row := l.askRowLocked(s, account, info)
			row.Alone = row.Ask == "ask" && answerers != nil && !slices.ContainsFunc(answerers, func(by durableAccount) bool {
				return by.ID != s.owner && answers(by, serverAccount{Approvers: info.approvers})
			})
			rows = append(rows, row)
			continue
		}
		until := term.Until
		if gated && !term.Blocked && (until == 0 || term.Open < until) {
			until = term.Open
		}
		trust := "unavailable"
		if t, ok := l.remote.targets[info.server]; ok && usableTarget(t, l.now()) && kindFits(t.Protocol, info.kind) {
			trust = "verified"
			if l.certificateChangedLocked(t) {
				trust = "stopped"
			}
		}
		rows = append(rows, accessRow{Account: account, Server: info.server, Name: info.name, Protocol: info.protocol, Username: info.username, Trust: trust, Unchecked: l.remote.unchecked[info.server], System: info.system, Files: string(l.filesModeLocked(account)),
			Blocked: term.Blocked, Until: until, Folder: info.folder})
	}
	slices.SortFunc(rows, func(a, b accessRow) int {
		for _, order := range []int{strings.Compare(a.Name, b.Name), strings.Compare(a.Server, b.Server), strings.Compare(strings.ToLower(a.Username), strings.ToLower(b.Username))} {
			if order != 0 {
				return order
			}
		}
		return strings.Compare(a.Account, b.Account)
	})
	return rows
}
