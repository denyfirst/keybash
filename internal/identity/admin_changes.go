package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/rdpcert"
	bolt "go.etcd.io/bbolt"
)

// Two administrators (docs/adr/0019-access-on-request.md, part 2). With the
// installation's setting on, a change by an administrator that gives access
// or trust waits until another administrator approves it. It is kept, sealed,
// as exactly what it changes (a change), not as a request: approving it makes
// it as if made then, through the same store function and every check that
// function has, and takes the waiting record in that same transaction. Each
// store function that can give access or trust calls gate where it would
// write. An optional additive namespace: a database stays as it was until the
// first change waits.
var (
	changeBucket = []byte("admin-changes-v1")
	twoAdminsKey = []byte("two-admins")
)

const (
	// changeWait is how long a change waits for another administrator; then
	// it expires, recorded with no actor.
	changeWait = 24 * time.Hour
	// maxChanges is how many changes may wait at once.
	maxChanges = 32
	// maxChangeRecord bounds one record: two RDP certificates at their
	// largest, as base64, and the rest.
	maxChangeRecord = 92 * 1024
)

// The kinds of change that wait are each named as the entry that records it
// once approved; valid lists them, and nothing else is kept:
//   - account-person-added: putting anyone on an account to connect directly;
//   - access-unblocked: unblocking someone on an account;
//   - access-until: a later end, or no end;
//   - may-ask-added: putting someone on an account needing approval;
//   - approval-lifted: someone on an account to connect directly;
//   - approver-added;
//   - longest-changed: a longer longest time;
//   - person-invited: as an administrator or an approver;
//   - role-changed: to administrator or approver, or from administrator;
//   - person-blocked, person-deleted: an administrator;
//   - person-unblocked: anyone;
//   - person-restarted: Reset access → Both, whose new invite hands the
//     account over;
//   - server-identity: a server's pinned identity replaced;
//   - server-address: a server moved where it shows another identity;
//   - two-admins-off.

// change is one change that waits: its kind and exactly what it changes, with
// the value it replaces (Was…) where that decides whether it still applies.
// Approving rebuilds it from the store as it is then; any difference refuses
// it. Server on an account's change is the server page it was made from, or
// none.
type change struct {
	Kind        string `json:"kind"`
	Server      string `json:"server,omitempty"`
	Account     string `json:"account,omitempty"`
	Person      string `json:"person,omitempty"`
	Name        string `json:"name,omitempty"` // an invite's username
	Role        string `json:"role,omitempty"`
	WasRole     string `json:"was_role,omitempty"`
	Until       int64  `json:"until,omitempty"`
	WasUntil    int64  `json:"was_until,omitempty"`
	Seconds     int64  `json:"seconds,omitempty"`
	WasSeconds  int64  `json:"was_seconds,omitempty"`
	Identity    []byte `json:"identity,omitempty"`     // SSH: the host key; RDP: the certificate
	WasIdentity []byte `json:"was_identity,omitempty"` // the one pinned when it was asked
	Address     string `json:"address,omitempty"`
	Port        uint16 `json:"port,omitempty"`
	Unchecked   bool   `json:"unchecked,omitempty"` // RDP: pinned without the console check
	// Putting an account on more servers: which, sorted, and the generation
	// of its secret, for which a password typed again was compared when it
	// was asked.
	Servers    []string `json:"servers,omitempty"`
	Generation uint64   `json:"generation,omitempty"`
}

// same reports whether two changes change exactly the same.
func (c change) same(o change) bool {
	return c.Kind == o.Kind && c.Server == o.Server && c.Account == o.Account && c.Person == o.Person && c.Name == o.Name &&
		c.Role == o.Role && c.WasRole == o.WasRole && c.Until == o.Until && c.WasUntil == o.WasUntil && c.Seconds == o.Seconds &&
		c.WasSeconds == o.WasSeconds && bytes.Equal(c.Identity, o.Identity) && bytes.Equal(c.WasIdentity, o.WasIdentity) &&
		c.Address == o.Address && c.Port == o.Port && c.Unchecked == o.Unchecked && slices.Equal(c.Servers, o.Servers) && c.Generation == o.Generation
}

// valid checks a change's shape: the fields its kind uses, and nothing else.
func (c change) valid() bool {
	optional := func(id string) bool { return id == "" || validID(id) }
	identity := func(b []byte) bool { return len(b) > 0 && len(b) <= rdpcert.MaxCertificate }
	rest, ok := c, false
	switch c.Kind {
	case "account-person-added", "access-unblocked", "may-ask-added", "approval-lifted", "approver-added":
		ok = optional(c.Server) && validID(c.Account) && validID(c.Person)
		rest.Server, rest.Account, rest.Person = "", "", ""
	case "access-until":
		// No end, from an end; or an end later than the one there was.
		ok = optional(c.Server) && validID(c.Account) && validID(c.Person) && c.WasUntil > 0 && c.WasUntil < 1<<40 && c.Until >= 0 && c.Until < 1<<40 &&
			(c.Until == 0 || c.Until > c.WasUntil)
		rest.Server, rest.Account, rest.Person, rest.Until, rest.WasUntil = "", "", "", 0, 0
	case "longest-changed":
		ok = optional(c.Server) && validID(c.Account) && slices.Contains(requestTimes, c.Seconds) && slices.Contains(requestTimes, c.WasSeconds) && c.Seconds > c.WasSeconds
		rest.Server, rest.Account, rest.Seconds, rest.WasSeconds = "", "", 0, 0
	case "person-invited":
		ok = usernameInput(c.Name) && (c.Role == roleAdmin || c.Role == roleApprover)
		rest.Name, rest.Role = "", ""
	case "role-changed":
		ok = validID(c.Person) && validRole(c.Role) && validRole(c.WasRole) && c.Role != c.WasRole && (c.Role == roleAdmin || c.Role == roleApprover || c.WasRole == roleAdmin)
		rest.Person, rest.Role, rest.WasRole = "", "", ""
	case "person-blocked", "person-deleted":
		ok = validID(c.Person) && c.WasRole == roleAdmin
		rest.Person, rest.WasRole = "", ""
	case "person-unblocked", "person-restarted":
		ok = validID(c.Person) && validRole(c.WasRole)
		rest.Person, rest.WasRole = "", ""
	case "server-identity":
		ok = validID(c.Server) && identity(c.Identity) && identity(c.WasIdentity) && !bytes.Equal(c.Identity, c.WasIdentity)
		rest.Server, rest.Identity, rest.WasIdentity, rest.Unchecked = "", nil, nil, false
	case "server-address":
		_, literal := serverAddress(c.Address)
		ok = validID(c.Server) && literal && c.Port != 0 && identity(c.Identity) && identity(c.WasIdentity) && !bytes.Equal(c.Identity, c.WasIdentity)
		rest.Server, rest.Address, rest.Port, rest.Identity, rest.WasIdentity, rest.Unchecked = "", "", 0, nil, nil, false
	case "account-put-on":
		ok = validID(c.Account) && len(c.Servers) > 0 && len(c.Servers) <= maxAccountServers && !slices.ContainsFunc(c.Servers, func(id string) bool { return !validID(id) }) &&
			slices.IsSorted(c.Servers) && len(slices.Compact(slices.Clone(c.Servers))) == len(c.Servers) && c.Generation > 0
		rest.Account, rest.Servers, rest.Generation = "", nil, 0
	case "two-admins-off":
		ok = true
	}
	return ok && rest.same(change{Kind: c.Kind})
}

// waitingChange is one change that waits, and who asked for it when.
type waitingChange struct {
	ID     string `json:"id"`
	By     string `json:"by"`
	Asked  int64  `json:"asked"`
	Change change `json:"change"`
}

func (w waitingChange) valid() bool {
	return validID(w.ID) && validID(w.By) && w.Asked > 0 && w.Asked < 1<<40 && w.Change.valid()
}

// open reports whether a change still waits at now.
func (w waitingChange) open(now time.Time) bool {
	return now.Unix() < w.Asked+int64(changeWait/time.Second)
}

// waitError is a change that must wait for another administrator: the gate
// refused to make it, and says what to ask for.
type waitError struct{ change change }

func (e *waitError) Error() string { return "another administrator must approve this" }

// errPeopleWait: a new account is made with nobody on it while Two
// administrators is on; each person put on it then waits on their own.
var errPeopleWait = errors.New("people wait for another administrator")

// errOneAdmin: Two administrators needs two who can sign in.
var errOneAdmin = errors.New("fewer than two administrators can sign in")

// act is who makes an administrator's change: the administrator, and, when it
// is a waiting change being approved, that change's ID and the moment.
type act struct {
	actor  string
	change string
	now    time.Time
}

// twoAdminsSetting is the installation's setting, one sealed record.
type twoAdminsSetting struct {
	On bool `json:"on"`
}

// twoAdmins reads the setting. No record is the default: off. A record that
// cannot be read refuses, so nothing that would wait is made on a guess.
func (s *Store) twoAdmins(tx *bolt.Tx) (bool, uint64, error) {
	var t twoAdminsSetting
	b := tx.Bucket(installationBucket)
	if b == nil || b.Get(twoAdminsKey) == nil {
		return false, 0, nil
	}
	plain, revision, e := s.unseal("two-admins", s.instance, s.instance, b.Get(twoAdminsKey))
	if e != nil {
		return false, 0, errRefused
	}
	defer clear(plain)
	if decodeRecord(plain, &t, 256) != nil {
		return false, 0, errRefused
	}
	return t.On, revision, nil
}

// TwoAdmins reports whether the setting is on; a record that cannot be read
// reads as on.
func (s *Store) TwoAdmins() bool {
	on, read := true, false
	_ = s.view(func(tx *bolt.Tx) error {
		if got, _, e := s.twoAdmins(tx); e == nil {
			on, read = got, true
		}
		return nil
	})
	return on || !read
}

func (s *Store) putTwoAdmins(tx *bolt.Tx, on bool) error {
	_, revision, e := s.twoAdmins(tx)
	if e != nil {
		return e
	}
	b, e := tx.CreateBucketIfNotExists(installationBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(twoAdminsSetting{On: on})
	if e != nil {
		return errRefused
	}
	defer clear(plain)
	sealed, e := s.seal(tx, "two-admins", s.instance, s.instance, revision+1, plain)
	if e != nil {
		return errRefused
	}
	return b.Put(twoAdminsKey, sealed)
}

// signsIn reports whether an account can sign in as an administrator now:
// active, with a phone set up.
func signsIn(a durableAccount) bool { return activeAdmin(a) && a.Seed != "" }

// adminsSigningIn counts the administrators who can sign in now.
func (s *Store) adminsSigningIn(tx *bolt.Tx) (int, error) {
	all, e := s.accounts(tx)
	if e != nil {
		return 0, errRefused
	}
	n := 0
	for _, a := range all {
		if signsIn(a) {
			n++
		}
	}
	return n, nil
}

// AdminsSigningIn counts them in its own transaction.
func (s *Store) AdminsSigningIn() (int, error) {
	var n int
	e := s.view(func(tx *bolt.Tx) error { var e error; n, e = s.adminsSigningIn(tx); return e })
	return n, e
}

// setTwoAdmins turns the setting on or off, by an active administrator.
// Turning it on needs two administrators who can sign in. Turning it off
// waits for another administrator while it is on.
func (s *Store) setTwoAdmins(a act, on bool, notes ...activityEntry) error {
	return s.changeServersAct(a, func(tx *bolt.Tx) error {
		was, _, e := s.twoAdmins(tx)
		if e != nil {
			return e
		}
		if was == on {
			return errUnchanged
		}
		if on {
			if n, e := s.adminsSigningIn(tx); e != nil || n < 2 {
				return errOneAdmin
			}
		} else if e := s.gate(tx, a, change{Kind: "two-admins-off"}); e != nil {
			return e
		}
		return s.putTwoAdmins(tx, on)
	}, notes...)
}

// TurnOffTwoAdmins is the host's way out when no second administrator can
// sign in: it requires the instance key and the exclusive lock, like account
// recovery, and is recorded with no actor in the same transaction. Changes
// still waiting stay until they are answered or expire.
func (s *Store) TurnOffTwoAdmins() error {
	return s.update(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		on, _, e := s.twoAdmins(tx)
		if e == nil && !on {
			return nil
		}
		// A record that does not read is replaced: this is how to recover.
		if e != nil {
			if tx.Bucket(installationBucket).Delete(twoAdminsKey) != nil {
				return errRefused
			}
		}
		if e = s.putTwoAdmins(tx, false); e != nil {
			return e
		}
		return s.appendActivity(tx, time.Now(), activityEntry{Kind: "console-two-admins-off"})
	})
}

// gate is where a change that gives access or trust is made or waits. With
// the setting off it is made. With it on, it waits (a waitError), unless it
// is the waiting change being approved: then that change must still wait,
// must not be the approver's own, its asker must still be an active
// administrator, and it must be exactly the change asked for, as rebuilt
// from the store now. It leaves the waiting records in the same transaction.
func (s *Store) gate(tx *bolt.Tx, a act, c change) error {
	if a.change == "" {
		on, _, e := s.twoAdmins(tx)
		switch {
		case e != nil:
			return errRefused
		case on:
			return &waitError{c}
		}
		return nil
	}
	w, _, e := s.readChange(tx, a.change)
	switch {
	case e == errMissing:
		return errStale
	case e != nil:
		return errRefused
	case w.By == a.actor:
		return errRefused
	case !w.open(a.now) || !w.Change.same(c):
		return errStale
	}
	if asker, e := s.readAccount(tx, w.By); e != nil || !activeAdmin(asker) {
		return errStale
	}
	return tx.Bucket(changeBucket).Delete([]byte(w.ID))
}

// taken closes a transaction that approves a waiting change: the change must
// have passed its gate, which took it. Otherwise the store function made
// something other than the change asked for, or nothing, and all of it rolls
// back.
func (s *Store) taken(tx *bolt.Tx, a act) error {
	if a.change == "" {
		return nil
	}
	if b := tx.Bucket(changeBucket); b != nil && b.Get([]byte(a.change)) != nil {
		return errStale
	}
	return nil
}

func (s *Store) readChange(tx *bolt.Tx, id string) (waitingChange, uint64, error) {
	var w waitingChange
	b := tx.Bucket(changeBucket)
	if !validID(id) || b == nil || b.Get([]byte(id)) == nil {
		return w, 0, errMissing
	}
	plain, revision, e := s.unseal("admin-change", id, id, b.Get([]byte(id)))
	if e != nil {
		return w, 0, errRefused
	}
	defer clear(plain)
	if decodeRecord(plain, &w, maxChangeRecord) != nil || w.ID != id || !w.valid() {
		return waitingChange{}, 0, errRefused
	}
	return w, revision, nil
}

func (s *Store) putChange(tx *bolt.Tx, w waitingChange) error {
	if !w.valid() {
		return errRefused
	}
	b, e := tx.CreateBucketIfNotExists(changeBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(w)
	if e != nil || len(plain) > maxChangeRecord {
		return errRefused
	}
	defer clear(plain)
	sealed, e := s.seal(tx, "admin-change", w.ID, w.ID, 1, plain)
	if e != nil {
		return errRefused
	}
	return b.Put([]byte(w.ID), sealed)
}

// changes is every waiting change, each read as the service would, oldest
// first; one that does not read refuses the whole list.
func (s *Store) changes(tx *bolt.Tx) ([]waitingChange, error) {
	list := make([]waitingChange, 0)
	b := tx.Bucket(changeBucket)
	if b == nil {
		return list, nil
	}
	e := b.ForEach(func(k, _ []byte) error {
		if len(list) >= maxChanges {
			return errRefused
		}
		w, _, e := s.readChange(tx, string(k))
		if e != nil {
			return errRefused
		}
		list = append(list, w)
		return nil
	})
	if e != nil {
		return nil, errRefused
	}
	slices.SortFunc(list, func(x, y waitingChange) int {
		if x.Asked != y.Asked {
			return int(x.Asked - y.Asked)
		}
		return strings.Compare(x.ID, y.ID)
	})
	return list, nil
}

// changeNotes fills in what entries about a change say: its ID and kind, and
// whom and what it is about.
func (s *Store) changeNotes(tx *bolt.Tx, w waitingChange, notes []activityEntry) {
	c := w.Change
	for i := range notes {
		d := map[string]string{"change": w.ID, "kind": c.Kind}
		if notes[i].Kind == "change-asked" {
			switch c.Kind {
			case "person-invited":
				d["name"], d["role"] = c.Name, roleWord(c.Role)
			case "role-changed":
				d["role"] = roleWord(c.Role)
			case "access-until":
				if c.Until != 0 {
					d["until"] = strconv.FormatInt(c.Until, 10)
				}
			case "longest-changed":
				d["seconds"] = strconv.FormatInt(c.Seconds, 10)
			case "account-put-on":
				d["adding"] = strconv.Itoa(len(c.Servers))
			case "server-identity", "server-address":
				d["fingerprint"] = identityFingerprint(RemoteTarget{Protocol: identityProtocol(c.Identity), Identity: c.Identity})
				if c.Kind == "server-address" {
					d["to"] = endpointText(c.Address, c.Port)
				}
			}
		}
		notes[i].Detail, notes[i].Person, notes[i].Server = d, c.Person, c.Server
		if notes[i].Kind == "change-expired" && !w.open(time.Unix(notes[i].Time, 0)) {
			d["why"] = "unanswered"
		} else if notes[i].Kind == "change-expired" {
			d["why"] = "lapsed"
		}
		notes[i] = s.named(tx, notes[i], time.Unix(notes[i].Time, 0))
		if validID(c.Account) {
			if a, _, e := s.serverAccount(tx, c.Account); e == nil {
				one := []activityEntry{notes[i]}
				s.reach(tx, a, one)
				notes[i] = one[0]
			} else {
				notes[i].Account = c.Account
			}
		}
	}
}

// askChange keeps a change that waits for another administrator, asked by an
// active administrator while the setting is on. The same change waiting
// already is errDuplicate; maxChanges waiting is errLimited.
func (s *Store) askChange(actor string, c change, now time.Time, notes ...activityEntry) (string, error) {
	id, e := randomID()
	if e != nil {
		return "", e
	}
	if !c.valid() {
		return "", errRefused
	}
	w := waitingChange{ID: id, By: actor, Asked: now.Unix(), Change: c}
	e = s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		if by, e := s.readAccount(tx, actor); e != nil || !activeAdmin(by) {
			return errRefused
		}
		if on, _, e := s.twoAdmins(tx); e != nil || !on {
			return errStale
		}
		all, e := s.changes(tx)
		if e != nil {
			return e
		}
		open := 0
		for _, other := range all {
			if !other.open(now) {
				continue
			}
			if other.Change.same(c) {
				return errDuplicate
			}
			open++
		}
		if len(all) >= maxChanges || open >= maxChanges {
			return errLimited
		}
		if b := tx.Bucket(changeBucket); b != nil && b.Get([]byte(id)) != nil {
			return errRefused
		}
		s.changeNotes(tx, w, notes)
		return s.putChange(tx, w)
	})
	if e != nil {
		return "", e
	}
	return id, nil
}

// closeChange ends a waiting change without making it: denied by another
// active administrator, or withdrawn by its asker. It records the one entry
// given.
func (s *Store) closeChange(actor, id string, deny bool, now time.Time, note activityEntry) error {
	notes := []activityEntry{note}
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		w, _, e := s.readChange(tx, id)
		if e != nil {
			return e
		}
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errRefused
		}
		switch {
		case deny && w.By == actor, !deny && w.By != actor:
			return errMissing
		case !w.open(now):
			return errStale
		}
		s.changeNotes(tx, w, notes)
		return tx.Bucket(changeBucket).Delete([]byte(id))
	})
}

// lapseChange closes a waiting change that no longer applies: approving it
// was refused because what it depends on changed. It is recorded with no
// actor, and why.
func (s *Store) lapseChange(id string, now time.Time) error {
	notes := []activityEntry{{Time: now.Unix(), Kind: "change-expired"}}
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		w, _, e := s.readChange(tx, id)
		if e != nil {
			return e
		}
		s.changeNotes(tx, w, notes)
		return tx.Bucket(changeBucket).Delete([]byte(id))
	})
}

// sweepChanges removes the changes nobody answered within changeWait, each
// recorded with no actor. It returns when it next has something to do, the
// zero time for never.
func (s *Store) sweepChanges(now time.Time) (time.Time, error) {
	// A sweep that finds nothing past its wait only reads: Keybash sweeps
	// once at every start, and the store's file stays as it was.
	var next time.Time
	due := false
	e := s.view(func(tx *bolt.Tx) error {
		all, e := s.changes(tx)
		if e != nil {
			return e
		}
		for _, w := range all {
			if !w.open(now) {
				due = true
			} else if t := time.Unix(w.Asked, 0).Add(changeWait); next.IsZero() || t.Before(next) {
				next = t
			}
		}
		return nil
	})
	if e != nil || !due {
		return next, e
	}
	next = time.Time{}
	e = s.update(func(tx *bolt.Tx) error {
		all, e := s.changes(tx)
		if e != nil {
			return e
		}
		for _, w := range all {
			if w.open(now) {
				if t := time.Unix(w.Asked, 0).Add(changeWait); next.IsZero() || t.Before(next) {
					next = t
				}
				continue
			}
			notes := []activityEntry{{Time: now.Unix(), Kind: "change-expired"}}
			s.changeNotes(tx, w, notes)
			if tx.Bucket(changeBucket).Delete([]byte(w.ID)) != nil {
				return errRefused
			}
			if e := s.appendActivity(tx, now, notes...); e != nil {
				return e
			}
		}
		return nil
	})
	return next, e
}

// changeView is one waiting change as the Requests page shows it: who asked,
// what it changes from what, and what the viewer may do. Names of people,
// accounts or servers removed since are empty. Never a secret: an identity is
// shown as its fingerprint.
type changeView struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	By          string `json:"by"`
	ByName      string `json:"by_name"`
	Asked       int64  `json:"asked"`
	Expires     int64  `json:"expires"`
	Person      string `json:"person,omitempty"`
	PersonName  string `json:"person_name,omitempty"`
	Account     string `json:"account,omitempty"`
	AccountName string `json:"account_name,omitempty"`
	Server      string `json:"server,omitempty"`
	ServerName  string `json:"server_name,omitempty"`
	Protocol    string `json:"protocol,omitempty"` // the server's
	Name        string `json:"name,omitempty"`     // an invite's username
	Role        string `json:"role,omitempty"`     // as the page words it
	WasRole     string `json:"was_role,omitempty"`
	Until       int64  `json:"until,omitempty"`
	WasUntil    int64  `json:"was_until,omitempty"`
	Seconds     int64  `json:"seconds,omitempty"`
	WasSeconds  int64  `json:"was_seconds,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Was         string `json:"was,omitempty"` // the fingerprint pinned when it was asked
	To          string `json:"to,omitempty"`  // a move's new address
	// Putting an account on more servers: their names, "" for one since removed.
	ServerNames []string `json:"server_names,omitempty"`
	Unchecked   bool     `json:"unchecked,omitempty"`
	// Own: the viewer asked for it. Answer: the viewer may approve or deny it.
	Own    bool `json:"own,omitempty"`
	Answer bool `json:"answer,omitempty"`
}

// changeList is what the Requests page shows of waiting changes, and how many
// the viewer may answer.
type changeList struct {
	On      bool         `json:"on"`
	Changes []changeView `json:"changes"`
	Waiting int          `json:"waiting"`
}

// changesFor is the waiting changes viewer may see, oldest first:
// administrators and auditors see them all; only another administrator may
// answer one.
func (s *Store) changesFor(viewer string, now time.Time) (changeList, error) {
	out := changeList{Changes: make([]changeView, 0)}
	e := s.view(func(tx *bolt.Tx) error {
		by, e := s.readAccount(tx, viewer)
		if e != nil || by.Role != roleAdmin && by.Role != roleAuditor {
			return errRefused
		}
		if out.On, _, e = s.twoAdmins(tx); e != nil {
			return e
		}
		all, e := s.changes(tx)
		if e != nil {
			return e
		}
		person := func(id string) string {
			if p, e := s.readAccount(tx, id); e == nil {
				return p.Username
			}
			return ""
		}
		for _, w := range all {
			if !w.open(now) {
				continue // the sweep records it within a second
			}
			c := w.Change
			v := changeView{ID: w.ID, Kind: c.Kind, By: w.By, ByName: person(w.By), Asked: w.Asked, Expires: w.Asked + int64(changeWait/time.Second),
				Person: c.Person, Account: c.Account, Server: c.Server, Name: c.Name, Until: c.Until, WasUntil: c.WasUntil, Seconds: c.Seconds, WasSeconds: c.WasSeconds,
				To: endpointText(c.Address, c.Port), Unchecked: c.Unchecked, Own: w.By == viewer}
			if c.Kind == "person-invited" || c.Kind == "role-changed" {
				v.Role = roleWord(c.Role)
			}
			if c.Person != "" {
				v.PersonName = person(c.Person)
			}
			// The role a person had, where the change keeps it: on a change to
			// a person, not to their access.
			if c.Kind == "role-changed" || c.Kind == "person-blocked" || c.Kind == "person-unblocked" || c.Kind == "person-deleted" || c.Kind == "person-restarted" {
				v.WasRole = roleWord(c.WasRole)
			}
			if c.Account != "" {
				if a, _, e := s.serverAccount(tx, c.Account); e == nil {
					v.AccountName = a.Current.Username
				}
			}
			if c.Server != "" {
				if srv, e := s.server(tx, c.Server); e == nil && !srv.Removed {
					v.ServerName, v.Protocol = srv.Name, srv.Protocol
				}
			}
			for _, server := range c.Servers {
				name := ""
				if srv, e := s.server(tx, server); e == nil && !srv.Removed {
					name = srv.Name
				}
				v.ServerNames = append(v.ServerNames, name)
			}
			if len(c.Identity) > 0 {
				protocol := identityProtocol(c.Identity)
				v.Fingerprint = identityFingerprint(RemoteTarget{Protocol: protocol, Identity: c.Identity})
				v.Was = identityFingerprint(RemoteTarget{Protocol: protocol, Identity: c.WasIdentity})
			}
			v.Answer = by.Role == roleAdmin && activeAdmin(by) && !v.Own
			if v.Answer {
				out.Waiting++
			}
			out.Changes = append(out.Changes, v)
		}
		return nil
	})
	if e != nil {
		return changeList{}, errRefused
	}
	return out, nil
}

// identityProtocol tells an SSH host key from an RDP certificate: a host key
// in wire format starts with its length and type name.
func identityProtocol(identity []byte) string {
	if _, ok := ed25519HostKey(identity); ok {
		return "ssh"
	}
	return "rdp"
}

// endpointText is an address and port as the pages show one, "" for none.
func endpointText(address string, port uint16) string {
	if address == "" {
		return ""
	}
	if strings.Contains(address, ":") {
		return "[" + address + "]:" + strconv.Itoa(int(port))
	}
	return address + ":" + strconv.Itoa(int(port))
}

// waitingChange reads one waiting change, in its own transaction: errMissing
// when there is none.
func (s *Store) waitingChange(id string) (waitingChange, error) {
	var w waitingChange
	var why error
	if s.view(func(tx *bolt.Tx) error { w, _, why = s.readChange(tx, id); return nil }) != nil {
		return waitingChange{}, errRefused
	}
	return w, why
}

// username is an account's username now, "" for none.
func (s *Store) username(id string) string {
	name := ""
	_ = s.view(func(tx *bolt.Tx) error {
		if a, e := s.readAccount(tx, id); e == nil {
			name = a.Username
		}
		return nil
	})
	return name
}
