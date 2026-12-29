package identity

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Why an administrator's change was refused, where the page can say more
// than "not allowed".
var (
	errTaken     = errors.New("username taken")
	errMissing   = errors.New("no such account")
	errLastAdmin = errors.New("no administrator would remain")
	errNoPhone   = errors.New("no phone to confirm a new password with")
	// Passkeys only (ADR 0022): the person's password does not sign them
	// in, and their phone confirms nothing.
	errUsesPasskeysOnly = errors.New("signs in with passkeys only")
)

// updateWhy is update that keeps the reason fn refused with; a failed commit
// is errRefused.
func (s *Store) updateWhy(fn func(*bolt.Tx) error) error {
	var why error
	if s.update(func(tx *bolt.Tx) error { why = fn(tx); return why }) != nil {
		if why != nil {
			return why
		}
		return errRefused
	}
	return nil
}

// Four roles. A user reaches servers through the accounts an administrator
// puts them on. An approver is a user who may also approve other people's
// requests for access (ADR 0019). An administrator also manages servers,
// accounts and people. An auditor reaches no server and holds no secret: they
// read what happened. The stored user role is empty, so records from before
// roles read as users.
const (
	roleUser     = ""
	roleAdmin    = "admin"
	roleAuditor  = "auditor"
	roleApprover = "approver"
)

func validRole(role string) bool {
	return role == roleUser || role == roleAdmin || role == roleAuditor || role == roleApprover
}

// roleWord and wordRole translate between the stored role and the word the
// page uses; an unknown word is no role at all.
func roleWord(role string) string {
	if role == roleUser {
		return "user"
	}
	return role
}
func wordRole(word string) (string, bool) {
	switch word {
	case "user":
		return roleUser, true
	case roleAdmin, roleAuditor, roleApprover:
		return word, true
	}
	return "", false
}

// activeAdmin can administer now: an administrator who is not blocked and has
// chosen a password.
func activeAdmin(a durableAccount) bool { return a.Role == roleAdmin && !a.Disabled && !a.Invited }

// accountSummary is what the Users page shows: never a password, factor or code.
type accountSummary struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	State    string `json:"state"` // active, setup, invited, expired or blocked
	// How many passkeys they have (ADR 0022), and whether they sign in with
	// them only, which decides what Reset access can do: nothing else about
	// them.
	Passkeys     int  `json:"passkeys,omitempty"`
	PasskeysOnly bool `json:"passkeysOnly,omitempty"`
}

func summarize(a durableAccount, now time.Time) accountSummary {
	state := "active"
	switch {
	case a.Disabled:
		state = "blocked"
	case a.Seed == "" && len(a.Enrollment) != 0 && now.Unix() >= a.EnrollmentEnd:
		state = "expired" // its invite or setup code can no longer be used
	case a.Invited:
		state = "invited"
	case a.Seed == "":
		state = "setup"
	}
	return accountSummary{a.ID, a.Username, roleWord(a.Role), state, len(a.Passkeys), a.PasskeysOnly}
}

func (s *Store) accounts(tx *bolt.Tx) ([]durableAccount, error) {
	var all []durableAccount
	e := tx.Bucket(accountBucket).ForEach(func(k, _ []byte) error {
		a, e := s.readAccount(tx, string(k))
		if e != nil || len(all) >= 256 {
			return errRefused
		}
		all = append(all, a)
		return nil
	})
	return all, e
}

func (s *Store) listAccounts(now time.Time) ([]accountSummary, error) {
	var list []accountSummary
	e := s.view(func(tx *bolt.Tx) error {
		all, e := s.accounts(tx)
		for _, a := range all {
			list = append(list, summarize(a, now))
		}
		return e
	})
	if e != nil {
		return nil, errRefused
	}
	slices.SortFunc(list, func(a, b accountSummary) int { return strings.Compare(a.Username, b.Username) })
	return list, nil
}

// inviteAccount makes an account whose holder chooses its password: hash is
// of a random secret nobody keeps, and the returned code is the invite. Only
// the code and the password the holder then chooses open it. The actor must
// be an active administrator when it commits.
func (s *Store) inviteAccount(actor, name, role string, hash PasswordHash, now time.Time, notes ...activityEntry) (string, string, error) {
	var id, code, source string
	if len(notes) != 0 {
		source = notes[0].Source
	}
	e := s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		if by, e := s.readAccount(tx, actor); e != nil || !activeAdmin(by) {
			return errRefused
		}
		if tx.Bucket(nameBucket).Get(s.nameIndex(name)) != nil {
			return errTaken
		}
		made, setup, e := s.createAccount(tx, name, hash, now, newAccount{role: role, setup: true, invited: true})
		if e != nil {
			return e
		}
		if e = s.teamForNewPerson(tx, now, actor, source); e != nil {
			return e
		}
		id, code = made.ID, setup
		for i := range notes {
			notes[i].Person = made.ID
		}
		return nil
	})
	if e != nil {
		return "", "", e
	}
	return id, code, nil
}

func (s *Store) accountNamed(tx *bolt.Tx, name string) (durableAccount, error) {
	id := tx.Bucket(nameBucket).Get(s.nameIndex(name))
	if id == nil {
		return durableAccount{}, errRefused
	}
	a, e := s.readAccount(tx, string(id))
	if e != nil || a.Username != name {
		return durableAccount{}, errRefused
	}
	return a, nil
}

// invitedBy reports whether digest is of the code this account's invite waits
// for.
func (a durableAccount) invitedBy(digest [32]byte, now time.Time) bool {
	return a.Invited && !a.Disabled && len(a.Enrollment) == 32 && now.Unix() < a.EnrollmentEnd && subtle.ConstantTimeCompare(digest[:], a.Enrollment) == 1
}

// resetBy reports whether digest is of the password reset code this account
// waits for.
func (a durableAccount) resetBy(digest [32]byte, now time.Time) bool {
	return !a.Invited && !a.Disabled && a.Seed != "" && len(a.PasswordReset) == 32 && now.Unix() < a.PasswordResetEnd && subtle.ConstantTimeCompare(digest[:], a.PasswordReset) == 1
}

// inviteValid and resetValid report whether code is the one name's invite, or
// password reset, waits for now. They spend nothing. A code has 256 random
// bits, so whoever sends the right one was given it, and waits for nobody
// else's wrong ones (ADR 0033). This is asked before anything is counted, so a
// name nobody has costs as much as one somebody has: how soon the refusal
// comes must not say which names there are.
func (s *Store) inviteValid(name, code string, now time.Time) bool {
	return s.codeValid(name, code, func(a durableAccount, digest [32]byte) bool { return a.invitedBy(digest, now) })
}

func (s *Store) resetValid(name, code string, now time.Time) bool {
	return s.codeValid(name, code, func(a durableAccount, digest [32]byte) bool { return a.resetBy(digest, now) })
}

func (s *Store) codeValid(name, code string, by func(durableAccount, [32]byte) bool) bool {
	digest, ok := tokenID(code)
	return ok && s.view(func(tx *bolt.Tx) error {
		a, e := s.accountNamed(tx, name)
		if e != nil {
			if _, id := tx.Bucket(nameBucket).Cursor().First(); id != nil {
				_, _ = s.readAccount(tx, string(id)) // somebody else's, for the time it takes
			}
			return errRefused
		}
		if !by(a, digest) {
			return errRefused
		}
		return nil
	}) == nil
}

// claimInvite sets the password an invited holder chose, once, with the
// invite code. The code stays the account's setup code until the phone is
// enrolled, so a holder who stops before that can sign in and finish later.
func (s *Store) claimInvite(name, code string, hash PasswordHash, now time.Time, notes ...activityEntry) error {
	digest, ok := tokenID(code)
	if !ok || !hash.valid() {
		return errRefused
	}
	return s.updateRecorded(notes, func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		a, e := s.accountNamed(tx, name)
		if e != nil || !a.invitedBy(digest, now) {
			return errRefused
		}
		a.setPassword(hash)
		a.Invited = false
		a.Revision++
		for i := range notes {
			notes[i].Actor = a.ID
		}
		return s.saveAccount(tx, a)
	})
}

// changeAccount applies one administrator's change to another account in one
// transaction. The actor must be an active administrator, may not change
// themselves here (their own password and factor are on the Account page),
// and the result must leave at least one active administrator. An auditor
// reaches no server, so one is taken off every server account in the same
// transaction; someone who stops being an approver leaves every account's
// approvers (ADR 0019).
func (s *Store) changeAccount(actor, target string, set func(*durableAccount) error, notes ...activityEntry) error {
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		if actor == target {
			return errRefused
		}
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errRefused
		}
		p, e := s.readAccount(tx, target)
		if e != nil {
			return errMissing
		}
		before := p
		if e = set(&p); e != nil {
			return e
		}
		p.Revision++
		if s.saveAccount(tx, p) != nil {
			return errRefused
		}
		if p.Role == roleAuditor && s.dropPerson(tx, p.ID) != nil {
			return errRefused
		}
		if before.Role == roleApprover && p.Role != roleApprover && s.dropApprover(tx, p.ID) != nil {
			return errRefused
		}
		return s.anAdminRemains(tx)
	})
}

// deleteAccount removes another account, takes it off every server account,
// and removes how its pages look, in the same transaction.
func (s *Store) deleteAccount(actor, target string, notes ...activityEntry) error {
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		if actor == target {
			return errRefused
		}
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errRefused
		}
		p, e := s.readAccount(tx, target)
		if e != nil {
			return errMissing
		}
		if e = s.deleteOwned(tx, p.ID); e != nil {
			return e
		}
		if e = s.dropPerson(tx, p.ID); e != nil {
			return e
		}
		if tx.Bucket(nameBucket).Delete(s.nameIndex(p.Username)) != nil || tx.Bucket(accountBucket).Delete([]byte(p.ID)) != nil {
			return errRefused
		}
		return s.anAdminRemains(tx)
	})
}

// deleteOwned removes how an account's pages look, the one thing it owns.
func (s *Store) deleteOwned(tx *bolt.Tx, owner string) error {
	prefix := []byte(owner + "/")
	for _, name := range [][]byte{preferenceBucket} {
		b := tx.Bucket(name)
		if b == nil {
			continue
		}
		var keys [][]byte
		c := b.Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			keys = append(keys, slices.Clone(k))
		}
		for _, k := range keys {
			if b.Delete(k) != nil {
				return errRefused
			}
		}
	}
	return nil
}

func (s *Store) anAdminRemains(tx *bolt.Tx) error {
	all, e := s.accounts(tx)
	if e != nil {
		return errRefused
	}
	if !slices.ContainsFunc(all, activeAdmin) {
		return errLastAdmin
	}
	return nil
}

// adoptSoleAdmin names the only account administrator when there is no
// administrator at all: a copy set up before roles existed, whose one account
// is the person who set it up. A copy with several accounts and no
// administrator names one with `keybash account-recover --admin`. A start
// with nothing to adopt rolls back and writes nothing: a failed upgrade checks
// that the database it put back is the same, byte for byte.
func (s *Store) adoptSoleAdmin() error {
	nothing := errors.New("nothing to adopt")
	e := s.updateWhy(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		all, e := s.accounts(tx)
		if e != nil {
			return e
		}
		if len(all) != 1 || all[0].Role == roleAdmin {
			return nothing
		}
		a := all[0]
		approver := a.Role == roleApprover
		a.Role = roleAdmin
		a.Revision++
		if e = s.saveAccount(tx, a); e != nil || !approver {
			return e
		}
		return s.dropApprover(tx, a.ID)
	})
	if e == nothing {
		return nil
	}
	return e
}

// resetAccess clears an account's phone and recovery codes and issues a new
// setup code. The password stays, and the account is not made an invite:
// only its holder, with their own password and that code, can enroll again.
// The administrator who receives the code therefore cannot become the
// account and reach its keys, passwords and connections, which stay. A
// holder who also lost their password needs the operator's offline
// account-recover, or deletion and a new invite. An account still waiting
// for its invite stays one, so the new code is its new invite.
func resetAccess(now time.Time) (func(*durableAccount) error, *string) {
	code := new(string)
	return func(a *durableAccount) error {
		var e error
		// The phone, recovery codes and passkeys; and a password reset code,
		// which needed the phone just cleared.
		clearFactors(a)
		a.clearReset()
		*code, e = issueEnrollment(a, now)
		return e
	}, code
}

// passwordReset gives an account a one-time code for choosing a new password,
// for a holder who forgot theirs but keeps their phone. The password, phone
// and recovery codes stay until the code is used, and it works only with the
// holder's own phone code or a recovery code: the administrator who receives
// it still cannot become the account. An account without a phone, invited or
// blocked has nothing to confirm it with, and one with Passkeys only neither
// signs in with its password nor confirms anything with its phone: its
// person changes the password on Your account.
func passwordReset(now time.Time) (func(*durableAccount) error, *string) {
	code := new(string)
	return func(a *durableAccount) error {
		if a.Seed == "" || a.Invited || a.Disabled {
			return errNoPhone
		}
		if a.PasskeysOnly {
			return errUsesPasskeysOnly
		}
		raw, e := token()
		if e != nil {
			return errRefused
		}
		digest, _ := tokenID(raw)
		a.clearReset()
		a.PasswordReset, a.PasswordResetEnd, *code = digest[:], now.Add(enrollmentLife).Unix(), raw
		return nil
	}, code
}

// resetPassword sets the password a holder chose with an administrator's
// reset code and their own factor, once. A wrong name or code is refused
// before the factor is looked at. A wrong factor beside the right code counts
// against that code alone, and after resetCodeTries of them it opens nothing:
// whoever has the code and not the phone gets those few guesses, and nobody's
// sign-in waits for them. The code is spent, and every session ends, when it
// succeeds.
func (s *Store) resetPassword(name, code, factor string, hash PasswordHash, now time.Time, notes ...activityEntry) error {
	digest, ok := tokenID(code)
	if !ok || !hash.valid() {
		return errRefused
	}
	accepted := false
	e := s.update(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		a, e := s.accountNamed(tx, name)
		if e != nil || !a.resetBy(digest, now) {
			return errRefused
		}
		if accepted = s.spendFactor(&a, factor, now); accepted {
			a.setPassword(hash)
			a.Revision++
		} else if a.PasswordResetWrong++; a.PasswordResetWrong >= resetCodeTries {
			a.clearReset()
		}
		if e := s.saveAccount(tx, a); e != nil {
			return e
		}
		return s.appendActivity(tx, now, factorNotes(notes, accepted, factor, a.ID)...)
	})
	if e != nil || !accepted {
		return errRefused
	}
	return nil
}

// startOverAccount sends an account back to an invite when its holder lost
// both password and phone, and deletes how its pages look in the same
// transaction. The code that opens it again goes to the administrator who
// asked, so it opens an account that has nothing: it is off every server
// account and approves for none, and its role is User. Whatever it had before
// is given again, each under the name of the administrator who gives it. Its ID
// and username stay, and a blocked account stays blocked. hash is of a random
// secret nobody keeps.
func (s *Store) startOverAccount(actor, target string, hash PasswordHash, now time.Time, notes ...activityEntry) (string, error) {
	var code string
	e := s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		if actor == target {
			return errRefused
		}
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errRefused
		}
		p, e := s.readAccount(tx, target)
		if e != nil {
			return errMissing
		}
		if e = s.deleteOwned(tx, p.ID); e != nil {
			return e
		}
		if e = s.dropPerson(tx, p.ID); e != nil {
			return e
		}
		p.setPassword(hash)
		p.Invited, p.Role = true, roleUser
		clearFactors(&p) // the phone, recovery codes and passkeys
		if code, e = issueEnrollment(&p, now); e != nil {
			return errRefused
		}
		p.Revision++
		if s.saveAccount(tx, p) != nil {
			return errRefused
		}
		return s.anAdminRemains(tx)
	})
	if e != nil {
		return "", e
	}
	return code, nil
}
