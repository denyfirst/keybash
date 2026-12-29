package identity

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func resetCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var reply struct{ Code string }
	if json.Unmarshal(w.Body.Bytes(), &reply) != nil || len(reply.Code) != 43 {
		t.Fatal("no one-time code in the reply")
	}
	return reply.Code
}

// A forgotten password: an administrator's code and the holder's own factor
// set a new one together, once. The code alone, a wrong code, a spent or an
// expired one open nothing, so the administrator who holds the code cannot
// become the account, and a wrong code never spends the holder's factor.
func TestPasswordResetNeedsTheCodeAndTheHoldersFactor(t *testing.T) {
	f := adminFixture(t)
	if _, e := f.store.CreateAccount("carol", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	carol, seed, codes := enrollFixture(t, f.store, "carol", f.now)
	held := &custodyClient{t: t, l: f.l}
	held.expect("POST", "/api/session", inputJSON(map[string]string{"username": "carol", "password": bobPassword}), 204)
	held.session("challenge")
	held.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[0]}), 204)
	held.session("ready")
	ready := mustLookup(t, f.store, "carol")
	path := "/api/users/" + carol.ID + "/password"
	code := resetCode(t, f.alice.expect("POST", path, "{}", 200))
	held.expect("GET", "/api/session", "", 401) // a change ends the person's sessions
	if a := mustLookup(t, f.store, "carol"); a.Seed != seed || a.password() != carol.password() || len(a.Recovery) != len(ready.Recovery) || a.LastCounter != ready.LastCounter {
		t.Fatal("issuing a reset code changed the password or the factor")
	}
	other := &custodyClient{t: t, l: f.l} // a session opened after the code, which the reset ends
	other.expect("POST", "/api/session", inputJSON(map[string]string{"username": "carol", "password": bobPassword}), 204)
	other.session("challenge")
	other.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[2]}), 204)
	other.session("ready")
	reset := func(name, code, factor, password string, status int) *custodyClient {
		c := &custodyClient{t: t, l: f.l}
		c.expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": name, "code": code, "factor": factor, "password": password}), status)
		return c
	}
	spent := func() int { return mustLookup(t, f.store, "carol").PasswordResetWrong }
	reset("carol", strings.Repeat("A", 43), otpCode(t, seed, f.now.Unix()/30), nextPassword, 401)
	reset("nobody", code, otpCode(t, seed, f.now.Unix()/30), nextPassword, 401)
	if spent() != 0 {
		t.Fatal("a wrong name or code counted as a wrong factor")
	}
	// The administrator holds the code, not the phone.
	reset("carol", code, "not-a-factor", nextPassword, 401)
	if a := mustLookup(t, f.store, "carol"); a.PasswordResetWrong != 1 || a.wrongCodes != (wrongCodes{}) || a.Browsers != nil {
		t.Fatal("a wrong factor did not count against the reset code, and there alone")
	}
	reset("carol", code, otpCode(t, seed, f.now.Unix()/30), "short", 400)
	extra := &custodyClient{t: t, l: f.l}
	extra.call("POST", "/api/password-reset", `{"username":"carol","code":"`+code+`","factor":"123456","password":"`+nextPassword+`","role":"admin"}`)
	if extra.cookie != nil {
		t.Fatal("a reset with an unknown field signed in")
	}
	// The holder: the code, the current phone code and a new password, which
	// signs them in.
	signed := reset("carol", code, otpCode(t, seed, f.now.Unix()/30), nextPassword, 204)
	other.expect("GET", "/api/session", "", 401)
	signed.session("ready")
	if roleOf(t, signed) != "user" {
		t.Fatal("a reset changed the role")
	}
	f.advance(time.Minute)
	reset("carol", code, codes[1], bobPassword, 401) // spent
	(&custodyClient{t: t, l: f.l}).expect("POST", "/api/session", inputJSON(map[string]string{"username": "carol", "password": bobPassword}), 401)
	(&custodyClient{t: t, l: f.l}).expect("POST", "/api/session", inputJSON(map[string]string{"username": "carol", "password": nextPassword}), 204)
	// A recovery code proves the factor too; a reset ends the earlier session.
	code = resetCode(t, f.alice.expect("POST", path, "{}", 200))
	late := resetCode(t, f.alice.expect("POST", path, "{}", 200)) // replaces code
	reset("carol", code, codes[1], bobPassword, 401)
	reset("carol", late, codes[1], bobPassword, 204)
	if len(mustLookup(t, f.store, "carol").Recovery) != len(codes)-3 {
		t.Fatal("the recovery code was not spent")
	}
	// Five wrong codes a minute per name, then none; the right one waits for
	// nobody's (ADR 0033).
	f.advance(time.Minute)
	for _, name := range []string{"ghost", "carol"} {
		for range resetAttempts {
			reset(name, strings.Repeat("A", 43), "123456", nextPassword, 401)
		}
		reset(name, strings.Repeat("A", 43), "123456", nextPassword, 429)
	}
	code = resetCode(t, f.alice.expect("POST", path, "{}", 200))
	reset("ghost", code, codes[3], nextPassword, 429)
	reset("carol", code, codes[3], nextPassword, 204)
	// An expired code opens nothing.
	f.advance(time.Minute)
	code = resetCode(t, f.alice.expect("POST", path, "{}", 200))
	f.advance(enrollmentLife)
	reset("carol", code, otpCode(t, seed, f.now.Unix()/30), nextPassword, 401)
}

// Whoever has a reset code and not the phone gets five guesses with it, and
// then the code opens nothing, whatever comes beside it. Nobody's sign-in
// waits for them, and a new code begins again.
func TestAResetCodeEndsAfterFiveWrongFactors(t *testing.T) {
	f := adminFixture(t)
	if _, e := f.store.CreateAccount("carol", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	carol, _, codes := enrollFixture(t, f.store, "carol", f.now)
	path := "/api/users/" + carol.ID + "/password"
	reset := func(code, factor string, status int) {
		t.Helper()
		(&custodyClient{t: t, l: f.l}).expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": "carol", "code": code, "factor": factor, "password": nextPassword}), status)
	}
	code := resetCode(t, f.alice.expect("POST", path, "{}", 200))
	for range resetCodeTries {
		reset(code, "not-a-factor", 401)
	}
	if a := mustLookup(t, f.store, "carol"); a.PasswordReset != nil || a.PasswordResetEnd != 0 || a.PasswordResetWrong != 0 || a.wrongCodes != (wrongCodes{}) {
		t.Fatal("a reset code outlived five wrong factors, or they count at sign-in")
	}
	reset(code, codes[0], 401)
	if a := mustLookup(t, f.store, "carol"); a.password() != carol.password() || len(a.Recovery) != len(codes) {
		t.Fatal("a spent reset code changed the password or took a recovery code")
	}
	code = resetCode(t, f.alice.expect("POST", path, "{}", 200))
	for range resetCodeTries - 1 {
		reset(code, "not-a-factor", 401)
	}
	// A new code forgets what was wrong beside the one before.
	code = resetCode(t, f.alice.expect("POST", path, "{}", 200))
	reset(code, "not-a-factor", 401)
	reset(code, codes[0], 204)
}

// Only an administrator issues a reset code, freshly confirmed, for someone
// else who has a phone and is neither invited nor blocked.
func TestPasswordResetCodesAreForEnrolledPeople(t *testing.T) {
	f := adminFixture(t)
	user, carol := f.person("carol", roleUser)
	user.expect("POST", "/api/users/"+carol.ID+"/password", "{}", 403)
	self := mustLookup(t, f.store, "alice")
	f.alice.expect("POST", "/api/users/"+self.ID+"/password", "{}", 403)
	f.alice.expect("POST", "/api/users/"+strings.Repeat("e", 32)+"/password", "{}", 404)
	f.alice.expect("POST", "/api/users/"+carol.ID+"/password", `{"extra":"1"}`, 400)
	if _, e := f.store.CreateAccount("dave", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	f.alice.expect("POST", "/api/users/"+mustLookup(t, f.store, "dave").ID+"/password", "{}", 409) // no phone yet
	invited, _ := invite(t, f.alice, "erin", "user", 200)
	f.alice.expect("POST", "/api/users/"+invited+"/password", "{}", 409)
	f.alice.expect("POST", "/api/users/"+carol.ID+"/block", "{}", 204)
	f.alice.expect("POST", "/api/users/"+carol.ID+"/password", "{}", 409)
	f.alice.expect("POST", "/api/users/"+carol.ID+"/unblock", "{}", 204)
	f.advance(freshProof)
	f.alice.expect("POST", "/api/users/"+carol.ID+"/password", "{}", 428)
}

// Starting over, for someone who lost both password and phone, makes the
// account a fresh invite with nothing (ADR 0039): how its pages look is deleted,
// and it is off every server account and approver of none. The ID and the name
// stay, and so do the server accounts, for the others on them.
func TestStartOverLeavesTheAccountNothing(t *testing.T) {
	f := adminFixture(t)
	frankSession, frank := f.person("frank", roleUser)
	if f.store.setPreferences(frank.ID, preferences{Theme: "dark"}) != nil {
		t.Fatal("fixture look failed")
	}
	self := mustLookup(t, f.store, "alice")
	_, grace := f.person("grace", roleApprover)
	account := accountFixture(t, f.l, f.target.ID, "frank", "Synthetic start-over secret 91", frank.ID, self.ID)
	second := accountFixture(t, f.l, f.target.ID, "graces", "Synthetic start-over secret 92", frank.ID, grace.ID)
	f.alice.expect("POST", accountPath(f.target.ID, account, "approver-grant"), inputJSON(map[string]string{"person": grace.ID}), 204)
	f.alice.expect("POST", "/api/users/"+self.ID+"/restart", "{}", 403)
	f.alice.expect("POST", "/api/users/"+frank.ID+"/restart", `{"extra":"1"}`, 400)
	code := resetCode(t, f.alice.expect("POST", "/api/users/"+frank.ID+"/restart", "{}", 200))
	frankSession.expect("GET", "/api/session", "", 401)
	a := mustLookup(t, f.store, "frank")
	if a.ID != frank.ID || a.Role != roleUser || !a.Invited || a.Seed != "" || len(a.Recovery) != 0 || a.password() == frank.password() {
		t.Fatal("starting over did not make the account a fresh invite")
	}
	prefix := []byte(frank.ID + "/")
	if f.store.view(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{preferenceBucket} {
			if b := tx.Bucket(name); b != nil {
				if k, _ := b.Cursor().Seek(prefix); k != nil && bytes.HasPrefix(k, prefix) {
					return errRefused
				}
			}
		}
		return nil
	}) != nil {
		t.Fatal("a look outlived starting over")
	}
	on := func(id string) serverAccount {
		t.Helper()
		got, e := f.store.readServerAccount(f.target.ID, id)
		if e != nil {
			t.Fatal("starting over removed a server account")
		}
		return got
	}
	if got := on(account); !slices.Equal(got.People, []string{self.ID}) || !slices.Equal(got.Approvers, []string{grace.ID}) {
		t.Fatalf("after frank started over: %v, approvers %v", got.People, got.Approvers)
	}
	if got := on(second); !slices.Equal(got.People, []string{grace.ID}) {
		t.Fatalf("after frank started over: %v on the second account", got.People)
	}
	f.alice.expect("POST", "/api/users/"+grace.ID+"/restart", "{}", 200)
	if got := mustLookup(t, f.store, "grace"); got.Role != roleUser || got.ID != grace.ID || !got.Invited {
		t.Fatalf("an approver who started over: role %q", got.Role)
	}
	if len(on(account).Approvers) != 0 || len(on(second).People) != 0 {
		t.Fatal("an approver who started over stayed on a list")
	}
	if _, e := f.store.Backup(io.Discard, f.now); e != nil {
		t.Fatal("the store no longer verifies after starting over")
	}
	(&custodyClient{t: t, l: f.l}).expect("POST", "/api/session", inputJSON(map[string]string{"username": "frank", "password": bobPassword}), 401)
	claimed := &custodyClient{t: t, l: f.l}
	claimed.expect("POST", "/api/invite", inputJSON(map[string]string{"username": "frank", "code": code, "password": nextPassword}), 204)
	claimed.session("enroll")
}

// An administrator who takes the code of someone they started over, whoever it
// was, reaches no server, answers no request and administers nothing in that
// person's name.
func TestAnAdministratorReachesNothingAsSomeoneStartedOver(t *testing.T) {
	for _, role := range []string{roleUser, roleApprover, roleAdmin, roleAuditor} {
		t.Run("a former "+roleWord(role), func(t *testing.T) {
			r := requestFixture(t)
			_, frank := r.person("frank", role)
			if role != roleAuditor {
				accountFixture(t, r.l, r.target.ID, "franks", "Synthetic start-over secret 93", frank.ID)
			}
			r.onNeedingApproval(r.account, r.aliceID, 204)
			askFor(r.alice, r.account, 900, "Read one log line", 204)
			code := resetCode(t, r.alice.expect("POST", "/api/users/"+frank.ID+"/restart", "{}", 200))
			as := &custodyClient{t: t, l: r.l, page: "Synthetic-page-key-of-one-browser-000000004"}
			as.expect("POST", "/api/invite", inputJSON(map[string]string{"username": "frank", "code": code, "password": nextPassword}), 204)
			as.session("enroll")
			var seed struct{ Secret string }
			if json.Unmarshal(as.expect("POST", "/api/mfa/enrollment", "{}", 200).Body.Bytes(), &seed) != nil {
				t.Fatal("no seed")
			}
			as.expect("POST", "/api/mfa/confirm", verifyBody(otpCode(t, seed.Secret, r.now.Unix()/30)), 200)
			as.session("ready")
			if got := roleOf(t, as); got != "user" {
				t.Fatalf("the account came back as %s", got)
			}
			access := []json.RawMessage{nil}
			if w := as.expect("GET", "/api/access", "", 200); json.Unmarshal(w.Body.Bytes(), &access) != nil || len(access) != 0 {
				t.Fatalf("the account still reaches %s", w.Body.String())
			}
			as.expect("GET", "/api/requests", "", 403)
			as.expect("POST", "/api/requests/"+waitingID(t, r.alice, r.account)+"/approve", "{}", 403)
			as.expect("GET", "/api/users", "", 403)
			as.expect("GET", "/api/servers", "", 403)
		})
	}
}

// A record's reset code is whole or absent, with its expiry, and never on an
// invite.
func TestAccountRecordsRefuseMalformedPasswordResets(t *testing.T) {
	store, _, _ := bootstrapped(t)
	a, _ := store.lookup("alice")
	for _, bad := range []func(*durableAccount){
		func(a *durableAccount) { a.PasswordReset, a.PasswordResetEnd = make([]byte, 31), 1 },
		func(a *durableAccount) { a.PasswordReset = make([]byte, 32) },
		func(a *durableAccount) { a.PasswordResetEnd = 1 },
		func(a *durableAccount) { a.PasswordReset, a.PasswordResetEnd = make([]byte, 32), -1 },
		func(a *durableAccount) { a.PasswordResetWrong = 1 },
		func(a *durableAccount) {
			a.PasswordReset, a.PasswordResetEnd, a.PasswordResetWrong = make([]byte, 32), 1, -1
		},
		func(a *durableAccount) {
			a.PasswordReset, a.PasswordResetEnd, a.PasswordResetWrong = make([]byte, 32), 1, resetCodeTries
		},
		func(a *durableAccount) {
			a.PasswordReset, a.PasswordResetEnd, a.Invited, a.Enrollment, a.EnrollmentEnd = make([]byte, 32), 1, true, make([]byte, 32), 1
		},
	} {
		changed := a
		bad(&changed)
		changed.Revision++
		plantAccount(t, store, changed)
		if _, e := store.lookup("alice"); e == nil {
			t.Fatal("an account record with a malformed reset code was read")
		}
		if store.update(func(tx *bolt.Tx) error { a.Revision = changed.Revision + 1; return store.saveAccount(tx, a) }) != nil {
			t.Fatal("fixture restore failed")
		}
	}
}
