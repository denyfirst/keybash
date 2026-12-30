package identity

import (
	"encoding/json"
	"testing"
	"time"
)

// Passkeys only (ADR 0022, part 3): only a passkey signs the person in and
// confirms their changes.

// onlyJSON turns Passkeys only on or off with a signature, as the page sends
// it.
func onlyJSON(a passkeyAssertion, on string) string {
	fields := map[string]string{}
	if json.Unmarshal([]byte(signedJSON(a)), &fields) != nil {
		panic("signed fields did not read")
	}
	fields["on"] = on
	return inputJSON(fields)
}

// only turns Passkeys only on or off for c's person with passkey p.
func (c *passkeyClient) only(p *softPasskey, on string, status int) {
	c.f.t.Helper()
	c.expect("POST", "/api/passkeys/only", onlyJSON(p.next(c.f.t, c.confirmOptions(), mustLookup(c.f.t, c.f.s, "alice").Handle), on), status)
}

// sessionSays is what /api/session tells the pages about passkeys.
func (c *passkeyClient) sessionSays() (offered, only bool) {
	c.f.t.Helper()
	var data struct {
		Passkeys     bool `json:"passkeys"`
		PasskeysOnly bool `json:"passkeysOnly"`
	}
	if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &data) != nil {
		c.f.t.Fatal("session did not read")
	}
	return data.Passkeys, data.PasskeysOnly
}

func TestPasskeysOnlyNeedsTwoPasskeysAndOneOfThem(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c, other := f.client("192.168.1.7:5000"), f.client("192.168.1.8:5000")
	c.signIn()
	first, second := newSoftPasskey(t, passkeyES256, false), newSoftPasskey(t, passkeyEdDSA, true)
	c.add(first, "Work laptop")
	handle := mustLookup(t, f.s, "alice").Handle
	// One passkey is not enough: losing it would leave no way in.
	c.only(first, "on", 409)
	c.add(second, "Phone")
	// Malformed input: no signature, no answer, or a word that is neither.
	c.expect("POST", "/api/passkeys/only", inputJSON(map[string]string{"on": "on"}), 400)
	c.expect("POST", "/api/passkeys/only", signedJSON(first.next(t, c.confirmOptions(), handle)), 400)
	c.expect("POST", "/api/passkeys/only", onlyJSON(first.next(t, c.confirmOptions(), handle), "yes"), 400)
	// A code proves nothing here: the session is fresh from one, and the
	// signature must still come with the request. A wrong one is refused,
	// counted and recorded like a confirmation.
	bad := first.next(t, c.confirmOptions(), handle)
	bad.Signature[0] ^= 1
	c.expect("POST", "/api/passkeys/only", onlyJSON(bad, "on"), 401)
	if a := mustLookup(t, f.s, "alice"); a.PasskeysOnly {
		t.Fatal("a wrong signature turned Passkeys only on")
	}
	if got := kindOf(t, f.s, "confirm-refused"); len(got) != 1 || got[0].Detail["factor"] != "passkey" {
		t.Fatalf("confirm-refused entries %+v", got)
	}
	if offered, only := c.sessionSays(); !offered || only {
		t.Fatal("the session said Passkeys only before it was on")
	}
	other.signIn()

	f.advance(time.Minute) // a new minute for the per-person limit
	c.only(first, "on", 204)
	a := mustLookup(t, f.s, "alice")
	if !a.PasskeysOnly || len(a.Passkeys) != 2 {
		t.Fatal("Passkeys only was not turned on")
	}
	// Every other session ends, since one may have begun with the
	// password; this one is issued again, fresh from the signature.
	other.expect("GET", "/api/session", "", 401)
	c.session("ready")
	c.expect("POST", freshOnly, unknownPasskey, 404)
	if _, only := c.sessionSays(); !only {
		t.Fatal("the session did not say Passkeys only")
	}
	if got := kindOf(t, f.s, "passkeys-only-on"); len(got) != 1 || got[0].ActorName != "alice" {
		t.Fatalf("passkeys-only-on entries %+v", got)
	}
	// People says so, for Reset access.
	var people struct{ Accounts []accountSummary }
	if json.Unmarshal(c.expect("GET", "/api/users", "", 200).Body.Bytes(), &people) != nil || len(people.Accounts) != 1 || !people.Accounts[0].PasskeysOnly || people.Accounts[0].Passkeys != 2 {
		t.Fatalf("people %+v", people)
	}
	// Twice is refused.
	c.only(second, "on", 409)
	if got := kindOf(t, f.s, "passkeys-only-on"); len(got) != 1 {
		t.Fatal("Passkeys only was turned on twice")
	}
}

func TestPasskeysOnlyStopsThePasswordAndTheCodes(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	first, second := newSoftPasskey(t, passkeyES256, false), newSoftPasskey(t, passkeyRS256, false)
	c.add(first, "Work laptop")
	c.add(second, "Security key")
	handle := mustLookup(t, f.s, "alice").Handle
	// A password reset code waiting for her, as another administrator
	// would have given; Passkeys only spends it.
	var waiting string
	setAccount(t, f.s, "alice", func(a *durableAccount) {
		change, code := passwordReset(*f.now)
		if change(a) != nil {
			t.Fatal("fixture reset code refused")
		}
		waiting = *code
	})
	c.session("ready")
	c.only(first, "on", 204)
	c.session("ready")
	if a := mustLookup(t, f.s, "alice"); len(a.PasswordReset) != 0 {
		t.Fatal("Passkeys only left a password reset code waiting")
	}

	// The right password gets the wrong one's answer, and the record says
	// it was right.
	wrong := f.client("192.168.1.20:5000").call("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": "not her password at all"}))
	right := f.client("192.168.1.21:5000").call("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}))
	if wrong.Code != 401 || right.Code != 401 || wrong.Body.String() != right.Body.String() || len(right.Result().Cookies()) != 0 {
		t.Fatalf("the right password answered %d %q, a wrong one %d %q", right.Code, right.Body.String(), wrong.Code, wrong.Body.String())
	}
	steps := map[string]int{}
	for _, e := range kindOf(t, f.s, "sign-in-refused") {
		if e.ActorName == "alice" {
			steps[e.Detail["step"]]++
		}
	}
	if steps["passkeys-only"] != 1 || steps["password"] != 1 {
		t.Fatalf("refused sign-ins by step %v", steps)
	}

	// Confirming with the phone or a recovery code is refused, and the
	// recovery code is not spent.
	f.advance(freshProof)
	recovery := len(mustLookup(t, f.s, "alice").Recovery)
	c.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": otpCode(t, f.seed, f.now.Unix()/30)}), 401)
	c.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 401)
	if mustLookup(t, f.s, "alice").Recovery == nil || len(mustLookup(t, f.s, "alice").Recovery) != recovery {
		t.Fatal("a recovery code was spent under Passkeys only")
	}
	c.expect("POST", freshOnly, unknownPasskey, 428)
	// A passkey confirms, and signs in.
	c.expect("POST", "/api/reauth/passkey", signedJSON(second.next(t, c.confirmOptions(), handle)), 204)
	c.expect("POST", freshOnly, unknownPasskey, 404)
	if f.client("192.168.1.22:5000").passkeySignIn(first, handle).Code != 204 {
		t.Fatal("a passkey did not sign in under Passkeys only")
	}

	// The waiting reset code stays spent once Passkeys only is off again.
	f.advance(time.Minute)
	c.only(second, "off", 204)
	c.expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": "alice", "code": waiting, "factor": otpCode(t, f.seed, f.now.Unix()/30), "password": "a brand new password for alice"}), 401)
	// Off, the password and the phone sign in again.
	f.client("192.168.1.23:5000").signIn()
}

func TestPasskeysOnlyKeepsTwoPasskeys(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c, other := f.client("192.168.1.7:5000"), f.client("192.168.1.8:5000")
	c.signIn()
	first, second, third := newSoftPasskey(t, passkeyES256, false), newSoftPasskey(t, passkeyEdDSA, false), newSoftPasskey(t, passkeyRS256, true)
	c.add(first, "Work laptop")
	c.add(second, "Phone")
	c.only(first, "on", 204)
	c.session("ready")
	remove := func(p *softPasskey, status int) {
		t.Helper()
		c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(p.id)}), status)
		if status == 204 {
			c.session("ready")
		}
	}
	remove(second, 409)
	c.add(third, "Tablet")
	remove(third, 204)
	remove(second, 409)
	if a := mustLookup(t, f.s, "alice"); len(a.Passkeys) != 2 || !a.PasskeysOnly {
		t.Fatalf("%d passkeys left under Passkeys only", len(a.Passkeys))
	}
	// Turning it off needs a passkey too, and ends no session: each began
	// with a passkey.
	if other.passkeySignIn(second, mustLookup(t, f.s, "alice").Handle).Code != 204 {
		t.Fatal("the other device did not sign in")
	}
	other.session("ready")
	f.advance(time.Minute)
	bad := first.next(t, c.confirmOptions(), mustLookup(t, f.s, "alice").Handle)
	bad.Signature[0] ^= 1
	c.expect("POST", "/api/passkeys/only", onlyJSON(bad, "off"), 401)
	c.only(first, "off", 204)
	other.expect("GET", "/api/session", "", 200)
	c.only(first, "off", 409)
	if got := kindOf(t, f.s, "passkeys-only-off"); len(got) != 1 || got[0].ActorName != "alice" {
		t.Fatalf("passkeys-only-off entries %+v", got)
	}
	// Off, one passkey may go, and one is too few to turn it on again.
	remove(second, 204)
	f.advance(time.Minute)
	c.only(first, "on", 409)
}

func TestPasskeysOnlyIsTheirsAndResetAccessEndsIt(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	// bob, with two passkeys and Passkeys only, and alice, his
	// administrator.
	if _, e := f.s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("fixture account refused")
	}
	bob, _, _ := enrollFixture(t, f.s, "bob", *f.now)
	handle := randomBytes(t, 32)
	for _, name := range []string{"Laptop", "Phone"} {
		if _, _, e := addSoftPasskey(t, f.s, mustLookup(t, f.s, "bob"), handle, name, *f.now); e != nil {
			t.Fatal("fixture passkey refused")
		}
	}
	if f.s.setPasskeysOnly(bob.ID, mustLookup(t, f.s, "bob").Revision, true) != nil {
		t.Fatal("fixture Passkeys only refused")
	}
	c := f.client("192.168.1.7:5000")
	c.signIn()
	// Their password changes nothing while it is on: no code to give.
	c.expect("POST", "/api/users/"+bob.ID+"/password", "{}", 409)
	if len(kindOf(t, f.s, "password-reset")) != 0 || len(mustLookup(t, f.s, "bob").PasswordReset) != 0 {
		t.Fatal("a password reset code was given under Passkeys only")
	}
	// Their phone is the way back from lost passkeys: it removes them and
	// turns Passkeys only off.
	c.expect("POST", "/api/users/"+bob.ID+"/reset", "{}", 200)
	if b := mustLookup(t, f.s, "bob"); b.PasskeysOnly || len(b.Passkeys) != 0 || b.Seed != "" {
		t.Fatal("Reset access left Passkeys only on")
	}
	// Under an address there is no Passkeys only to turn on or to show.
	g := newPasskeyLab(t, "https://192.168.1.10:8443")
	d := g.client("192.168.1.7:5000")
	d.signIn()
	d.expect("POST", "/api/passkeys/only", inputJSON(map[string]string{"on": "on"}), 404)
	if offered, only := d.sessionSays(); offered || only {
		t.Fatal("a copy reached by its address offered passkeys")
	}
}
