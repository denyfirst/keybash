package identity

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// providerOn sets up the tests' provider and turns it on, as an
// administrator would.
func providerOn(t *testing.T, f *adminLab) {
	t.Helper()
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	if c := providerConfigOf(t, f.store); c.settings == nil || !c.settings.On {
		t.Fatal("fixture provider is not on")
	}
}

// linkedPerson makes name an enrolled provider person, linked as sub.
func linkedPerson(t *testing.T, f *adminLab, name, sub string) durableAccount {
	t.Helper()
	if _, e := f.store.CreateAccount(name, bobPassword); e != nil {
		t.Fatal("fixture account refused")
	}
	enrollFixture(t, f.store, name, f.now)
	setAccount(t, f.store, name, func(a *durableAccount) {
		a.Way, a.ProviderAccount, a.Issuer, a.Subject = wayProvider, name+"@example.com", testIssuer, sub
	})
	return mustLookup(t, f.store, name)
}

// summaryOf is name's row on People.
func summaryOf(t *testing.T, f *adminLab, name string) map[string]any {
	t.Helper()
	var list struct{ Accounts []map[string]any }
	if json.Unmarshal(f.alice.expect("GET", "/api/users", "", 200).Body.Bytes(), &list) != nil {
		t.Fatal("People did not read")
	}
	for _, row := range list.Accounts {
		if row["username"] == name {
			return row
		}
	}
	t.Fatalf("%s is not on People", name)
	return nil
}

// reasonOf is the word a refusal gave.
func reasonOf(t *testing.T, body []byte) string {
	t.Helper()
	var r struct{ Reason string }
	if json.Unmarshal(body, &r) != nil {
		t.Fatalf("no reason in %q", body)
	}
	return r.Reason
}

func inviteBody(name, role string, more map[string]string) string {
	fields := map[string]string{"username": name, "role": role}
	for k, v := range more {
		fields[k] = v
	}
	return inputJSON(fields)
}

func TestAProviderPersonIsInvitedByTheirAccountName(t *testing.T) {
	f, _ := providerFixture(t)
	through := func(account string) map[string]string {
		return map[string]string{"way": "provider", "account": account}
	}

	// No provider is on: nobody is invited through one.
	w := f.alice.expect("POST", "/api/users", inviteBody("aysel", "user", through("aysel@example.com")), 409)
	if reasonOf(t, w.Body.Bytes()) != "no-provider" {
		t.Fatal("the refusal did not say no provider is on")
	}
	if _, e := f.store.lookup("aysel"); e == nil {
		t.Fatal("an invite through no provider was made")
	}
	providerOn(t, f)

	// Each malformed way is refused before anything is made.
	for name, body := range map[string]string{
		"no account":                inviteBody("p1", "user", through("")),
		"spaces only":               inviteBody("p2", "user", through("   ")),
		"two words":                 inviteBody("p3", "user", through("aysel example")),
		"a control character":       inviteBody("p4", "user", through("aysel\u0007@example.com")),
		"256 bytes":                 inviteBody("p5", "user", through(strings.Repeat("a", 256))),
		"another way":               inviteBody("p6", "user", map[string]string{"way": "ldap", "account": "aysel@example.com"}),
		"a password with a name":    inviteBody("p7", "user", map[string]string{"way": "password", "account": "aysel@example.com"}),
		"the way without a name":    inviteBody("p8", "user", map[string]string{"way": "provider"}),
		"a name without the way":    inviteBody("p9", "user", map[string]string{"account": "aysel@example.com"}),
		"a way in another case":     inviteBody("p10", "user", map[string]string{"way": "Provider", "account": "aysel@example.com"}),
		"a field of another letter": inviteBody("p11", "user", map[string]string{"way": "provider", "Account": "aysel@example.com"}),
	} {
		f.advance(5 * time.Second)
		if w := f.alice.call("POST", "/api/users", body); w.Code != 400 {
			t.Fatalf("%s: got %d", name, w.Code)
		}
	}
	for i := 1; i <= 11; i++ {
		if _, e := f.store.lookup("p" + strconv.Itoa(i)); e == nil {
			t.Fatalf("p%d: an account was made", i)
		}
	}

	// An administrator never signs in through the provider.
	f.advance(5 * time.Second)
	w = f.alice.expect("POST", "/api/users", inviteBody("root2", "admin", through("root2@example.com")), 409)
	if reasonOf(t, w.Body.Bytes()) != "admin" {
		t.Fatal("the refusal did not say administrators use a password")
	}

	// The account name is kept as typed, spaces at its ends dropped; at 255
	// bytes it still fits.
	for _, c := range []struct{ name, account string }{{"aysel", "  Aysel@Example.com "}, {"long", strings.Repeat("a", 251) + "@x.y"}} {
		name, account := c.name, c.account
		f.advance(5 * time.Second)
		var made struct{ ID, Code string }
		if json.Unmarshal(f.alice.expect("POST", "/api/users", inviteBody(name, "approver", through(account)), 200).Body.Bytes(), &made) != nil || made.Code == "" {
			t.Fatalf("%s: no invite", name)
		}
		a := mustLookup(t, f.store, name)
		if a.Way != wayProvider || a.ProviderAccount != strings.TrimSpace(account) || !a.Invited || a.Issuer != "" || a.Subject != "" || a.Role != roleApprover {
			t.Fatalf("%s: stored %q %q invited %v link %q %q", name, a.Way, a.ProviderAccount, a.Invited, a.Issuer, a.Subject)
		}
	}
	row := summaryOf(t, f, "aysel")
	if row["way"] != "provider" || row["providerAccount"] != "Aysel@Example.com" || row["linked"] != nil || row["state"] != "invited" {
		t.Fatalf("People shows %+v", row)
	}

	// A password invite is as before, and says so.
	f.advance(5 * time.Second)
	f.alice.expect("POST", "/api/users", inviteBody("bob", "user", nil), 200)
	if b := mustLookup(t, f.store, "bob"); b.Way != "" || b.ProviderAccount != "" {
		t.Fatal("a password invite holds something of the provider")
	}
	if row := summaryOf(t, f, "bob"); row["way"] != nil || row["providerAccount"] != nil || row["linked"] != nil {
		t.Fatalf("People shows a password person as %+v", row)
	}
	invited := kindOf(t, f.store, "person-invited")
	if len(invited) != 3 || invited[0].Detail["way"] != "password" || invited[0].Detail["account"] != "" || invited[1].Detail["account"] != strings.Repeat("a", 251)+"@x.y" ||
		invited[2].Detail["way"] != "provider" || invited[2].Detail["account"] != "Aysel@Example.com" || invited[2].Detail["role"] != "approver" {
		t.Fatalf("Activity recorded %+v", invited)
	}

	// The invite is accepted at the provider, never with a password.
	code := ""
	f.advance(5 * time.Second)
	if e := f.store.update(func(tx *bolt.Tx) error {
		a, e := f.store.readAccount(tx, mustLookup(t, f.store, "aysel").ID)
		if e != nil {
			return e
		}
		code, e = issueEnrollment(&a, f.now)
		a.Revision++
		return errors.Join(e, f.store.saveAccount(tx, a))
	}); e != nil {
		t.Fatal("fixture code failed")
	}
	holder := &custodyClient{t: t, l: f.l}
	holder.expect("POST", "/api/invite", inputJSON(map[string]string{"username": "aysel", "code": code, "password": "a long passphrase for aysel 2026"}), 401)
	if !mustLookup(t, f.store, "aysel").Invited {
		t.Fatal("a provider invite was taken with a password")
	}
}

func TestAnAdministratorNeverSignsInThroughTheProvider(t *testing.T) {
	f, _ := providerFixture(t)
	providerOn(t, f)
	bob := linkedPerson(t, f, "bob", "sub-bob")

	// A provider person is not made an administrator; they move to a
	// password first.
	w := f.alice.expect("POST", "/api/users/"+bob.ID+"/role", inputJSON(map[string]string{"role": "admin"}), 409)
	if reasonOf(t, w.Body.Bytes()) != "admin" || mustLookup(t, f.store, "bob").Role != roleUser {
		t.Fatal("a provider person was made an administrator")
	}
	f.advance(5 * time.Second)
	f.alice.expect("POST", "/api/users/"+bob.ID+"/role", inputJSON(map[string]string{"role": "approver"}), 204)

	// An administrator is not moved to the provider.
	if _, e := f.store.CreateAccount("carol", bobPassword); e != nil {
		t.Fatal("fixture account refused")
	}
	setAccount(t, f.store, "carol", func(a *durableAccount) { a.Role = roleAdmin })
	carol := mustLookup(t, f.store, "carol")
	f.advance(5 * time.Second)
	w = f.alice.expect("POST", "/api/users/"+carol.ID+"/restart", inputJSON(map[string]string{"way": "provider", "account": "carol@example.com"}), 409)
	if reasonOf(t, w.Body.Bytes()) != "admin" || mustLookup(t, f.store, "carol").Way != "" {
		t.Fatal("an administrator was moved to the provider")
	}

	// The store holds the rule, whatever writes: such a record is neither
	// written nor read.
	both := mustLookup(t, f.store, "bob")
	both.Role = roleAdmin
	if validAccount(both) || f.store.update(func(tx *bolt.Tx) error { return f.store.saveAccount(tx, both) }) == nil {
		t.Fatal("an administrator who is a provider person was written")
	}
	if _, _, e := f.store.inviteAccount(mustLookup(t, f.store, "alice").ID, "dan", roleAdmin, wayProvider, "dan@example.com", bob.password(), f.now); e != errProviderAdmin {
		t.Fatalf("the store invited an administrator through the provider: %v", e)
	}
	if _, e := f.store.startOverAccount(mustLookup(t, f.store, "alice").ID, carol.ID, wayProvider, "carol@example.com", bob.password(), f.now); e != errProviderAdmin {
		t.Fatalf("the store moved an administrator to the provider: %v", e)
	}
	plantAccount(t, f.store, both)
	if _, e := f.store.lookup("bob"); e == nil {
		t.Fatal("an administrator who is a provider person was read")
	}
}

func TestResetAccessBothChoosesHowThePersonSignsIn(t *testing.T) {
	f, _ := providerFixture(t)
	providerOn(t, f)
	bob := linkedPerson(t, f, "bob", "sub-bob")
	if _, e := f.store.CreateAccount("carol", bobPassword); e != nil {
		t.Fatal("fixture account refused")
	}
	enrollFixture(t, f.store, "carol", f.now)
	carol := mustLookup(t, f.store, "carol")
	restart := func(id string, body string, status int) []byte {
		t.Helper()
		f.advance(5 * time.Second)
		return f.alice.expect("POST", "/api/users/"+id+"/restart", body, status).Body.Bytes()
	}

	// A password person moves to the provider: an invite again, with the
	// account name, no link, and no way back in with their password.
	restart(carol.ID, inputJSON(map[string]string{"way": "provider", "account": "carol@example.com"}), 200)
	c := mustLookup(t, f.store, "carol")
	if c.Way != wayProvider || c.ProviderAccount != "carol@example.com" || !c.Invited || c.Subject != "" || c.Seed != "" || c.Hash == carol.Hash {
		t.Fatalf("carol was moved as %+v", summarize(c, f.now))
	}
	// A provider person moves to a password, and their link goes.
	restart(bob.ID, inputJSON(map[string]string{"way": "password", "account": ""}), 200)
	if b := mustLookup(t, f.store, "bob"); b.Way != "" || b.ProviderAccount != "" || b.Issuer != "" || b.Subject != "" || !b.Invited {
		t.Fatal("bob kept something of the provider")
	}
	// No way given is a password, as before.
	setAccount(t, f.store, "bob", func(a *durableAccount) {
		a.Way, a.ProviderAccount, a.Invited, a.Issuer, a.Subject = wayProvider, "bob@example.com", false, testIssuer, "sub-bob"
	})
	restart(bob.ID, "{}", 200)
	if b := mustLookup(t, f.store, "bob"); b.Way != "" || b.Subject != "" {
		t.Fatal("Reset access → Both kept the provider without being asked")
	}
	// A provider person given the provider again keeps the way but not the
	// link: the new invite makes a new one, perhaps as another account.
	setAccount(t, f.store, "bob", func(a *durableAccount) {
		a.Way, a.ProviderAccount, a.Invited, a.Issuer, a.Subject = wayProvider, "bob@example.com", false, testIssuer, "sub-bob"
	})
	restart(bob.ID, inputJSON(map[string]string{"way": "provider", "account": "robert@example.com"}), 200)
	if b := mustLookup(t, f.store, "bob"); b.Way != wayProvider || b.ProviderAccount != "robert@example.com" || b.Subject != "" || b.Issuer != "" || !b.Invited {
		t.Fatal("bob's link outlived Reset access → Both")
	}
	restarted := kindOf(t, f.store, "person-restarted")
	if len(restarted) != 4 || restarted[0].Detail["way"] != "provider" || restarted[0].Detail["account"] != "robert@example.com" ||
		restarted[1].Detail["way"] != "password" || restarted[3].Detail["account"] != "carol@example.com" {
		t.Fatalf("Activity recorded %+v", restarted)
	}
	// Malformed ways are refused, and with the provider off nobody moves to
	// it.
	restart(bob.ID, inputJSON(map[string]string{"way": "provider", "account": "two words"}), 400)
	restart(bob.ID, inputJSON(map[string]string{"way": "password", "account": "x"}), 400)
	f.advance(5 * time.Second)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if reasonOf(t, restart(carol.ID, inputJSON(map[string]string{"way": "provider", "account": "carol@example.com"}), 409)) != "no-provider" {
		t.Fatal("the refusal did not say no provider is on")
	}
}

func TestAProviderPersonHasNoPasswordThatSignsThemIn(t *testing.T) {
	f, _ := providerFixture(t)
	providerOn(t, f)
	bob := linkedPerson(t, f, "bob", "sub-bob")

	// Even a password their record holds does not sign them in.
	b := &custodyClient{t: t, l: f.l}
	b.expect("POST", "/api/session", inputJSON(map[string]string{"username": "bob", "password": bobPassword}), 401)
	// Nor is one reset or changed for them.
	w := f.alice.expect("POST", "/api/users/"+bob.ID+"/password", "{}", 409)
	if reasonOf(t, w.Body.Bytes()) != "uses-provider" || len(mustLookup(t, f.store, "bob").PasswordReset) != 0 {
		t.Fatal("a provider person was given a password reset code")
	}
	next, e := HashPassword("a new long passphrase for bob 2026")
	if e != nil {
		t.Fatal("fixture hash failed")
	}
	if f.store.replacePassword(bob.ID, bob.Revision, next) == nil {
		t.Fatal("a provider person changed their password")
	}
	// The same person with a password signs in with it.
	setAccount(t, f.store, "bob", func(a *durableAccount) { dropWay(a) })
	f.l.mu.Lock()
	f.l.refreshLocked("bob")
	f.l.mu.Unlock()
	b.expect("POST", "/api/session", inputJSON(map[string]string{"username": "bob", "password": bobPassword}), 204)
	if f.store.replacePassword(bob.ID, bob.Revision, next) != nil {
		t.Fatal("a password person could not change their password")
	}
}

func TestAPasskeyAloneDoesNotSignInAProviderPerson(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	p := newSoftPasskey(t, passkeyES256, false)
	c.add(p, "Security key")
	handle := mustLookup(t, f.s, "alice").Handle
	c.expect("DELETE", "/api/session", "", 204)
	count := mustLookup(t, f.s, "alice").Passkeys[0].Count
	// alice, made a provider person (and so no administrator).
	setAccount(t, f.s, "alice", func(a *durableAccount) {
		a.Role, a.Way, a.ProviderAccount, a.Issuer, a.Subject = roleUser, wayProvider, "alice@example.com", testIssuer, "sub-alice"
	})
	f.advance(time.Minute)
	d := f.client("192.168.1.8:5000")
	w := d.passkeySignIn(p, handle)
	if w.Code != 409 || reasonOf(t, w.Body.Bytes()) != "provider-first" || d.cookies[cookieName] != nil {
		t.Fatalf("a provider person's passkey alone got %d", w.Code)
	}
	d.expect("GET", "/api/session", "", 401)
	if a := mustLookup(t, f.s, "alice"); a.Passkeys[0].Count != count || a.Passkeys[0].Used != 0 {
		t.Fatal("the refused passkey was spent")
	}
	refused := kindOf(t, f.s, "sign-in-refused")
	if len(refused) != 1 || refused[0].Detail["step"] != "provider-first" || refused[0].Actor != mustLookup(t, f.s, "alice").ID {
		t.Fatalf("Activity recorded %+v", refused)
	}
	if len(kindOf(t, f.s, "signed-in")) != 1 { // the password sign-in above
		t.Fatal("a sign-in was recorded")
	}
	// A wrong signature is still the wrong password's answer, not a hint.
	a := p.next(t, d.signInOptions(), handle)
	a.Signature[len(a.Signature)-1] ^= 1
	if w := d.call("POST", "/api/passkey/sign-in", signedJSON(a)); w.Code != 401 {
		t.Fatalf("a wrong signature for a provider person got %d", w.Code)
	}
}

func TestLinksDropWhenTheProviderChangesWhoItIs(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	linkedPerson(t, f, "bob", "sub-bob")
	relink := func() {
		setAccount(t, f.store, "bob", func(a *durableAccount) { a.Issuer, a.Subject = testIssuer, "sub-bob" })
	}
	linked := func() bool { return mustLookup(t, f.store, "bob").Subject != "" }
	save := func(change map[string]string) {
		t.Helper()
		f.advance(15 * time.Second) // two asks each, ten a minute
		f.alice.expect("POST", "/api/provider", providerBody(change), 204)
	}

	// A new secret, a new name or an end date keeps every link.
	save(map[string]string{"secret": "another secret"})
	save(map[string]string{"name": "Example"})
	save(map[string]string{"secret": "", "secret_ends": "2030-01-01"})
	if !linked() || !summaryOf(t, f, "bob")["linked"].(bool) {
		t.Fatal("a change that keeps the issuer and client dropped a link")
	}
	// Turning off keeps it, unused, and turning on again as before too.
	f.advance(5 * time.Second)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	save(nil)
	if !linked() {
		t.Fatal("turning the provider off and on again dropped a link")
	}
	// Another client ID drops it; the person stays a provider person.
	save(map[string]string{"client_id": "another-client"})
	if b := mustLookup(t, f.store, "bob"); b.Subject != "" || b.Issuer != "" || b.Way != wayProvider || b.ProviderAccount != "bob@example.com" {
		t.Fatal("another client ID kept a link")
	}
	// So does another issuer, even while the provider is off.
	relink()
	f.advance(5 * time.Second)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	other := "https://login.example.org/tenant/v2.0"
	helper.set(func(h *fakeHelper) {
		h.documents[other+"/.well-known/openid-configuration"] = testDocument(func(d map[string]any) { d["issuer"] = other })
	})
	save(map[string]string{"issuer": other, "client_id": "another-client"})
	if linked() {
		t.Fatal("another issuer kept a link")
	}
}

func TestARestoreDropsEveryLink(t *testing.T) {
	f, _ := providerFixture(t)
	providerOn(t, f)
	linkedPerson(t, f, "bob", "sub-bob")
	if f.store.update(func(tx *bolt.Tx) error { _, e := f.store.resetFactors(tx, f.now); return e }) != nil {
		t.Fatal("restore's reset refused")
	}
	if b := mustLookup(t, f.store, "bob"); b.Subject != "" || b.Issuer != "" || b.Way != wayProvider || b.ProviderAccount != "bob@example.com" {
		t.Fatal("a link came back with a restore")
	}
}

func TestTheConsoleMovesAProviderPersonToAPassword(t *testing.T) {
	f, _ := providerFixture(t)
	providerOn(t, f)
	linkedPerson(t, f, "bob", "sub-bob")
	if _, e := f.store.RecoverAccount("bob", "the console chose this passphrase 1", false, true); e != nil {
		t.Fatal("account-recover --admin refused a provider person")
	}
	b := mustLookup(t, f.store, "bob")
	if b.Way != "" || b.ProviderAccount != "" || b.Issuer != "" || b.Subject != "" || b.Role != roleAdmin {
		t.Fatal("the console left something of the provider")
	}
	recovered := kindOf(t, f.store, "console-account-recovered")
	if len(recovered) != 1 || recovered[0].Detail["what"] != "password-admin-provider" {
		t.Fatalf("Activity recorded %+v", recovered)
	}
	// A password person's record says nothing of the provider.
	if _, e := f.store.RecoverAccount("bob", "the console chose this passphrase 2", false, false); e != nil {
		t.Fatal("account-recover refused")
	}
	if recovered = kindOf(t, f.store, "console-account-recovered"); recovered[0].Detail["what"] != "password" {
		t.Fatalf("Activity recorded %+v", recovered[0])
	}
}

func TestProviderRecordsAreCheckedBothWays(t *testing.T) {
	f, _ := providerFixture(t)
	providerOn(t, f)
	good := linkedPerson(t, f, "bob", "sub-bob")
	for name, change := range map[string]func(*durableAccount){
		"another way":                  func(a *durableAccount) { a.Way = "ldap" },
		"a way in another case":        func(a *durableAccount) { a.Way = "Provider" },
		"a password with an account":   func(a *durableAccount) { dropWay(a); a.ProviderAccount = "bob@example.com" },
		"a password with an issuer":    func(a *durableAccount) { dropWay(a); a.Issuer = testIssuer },
		"a password with an ID":        func(a *durableAccount) { dropWay(a); a.Subject = "sub-bob" },
		"an administrator":             func(a *durableAccount) { a.Role = roleAdmin },
		"no account name":              func(a *durableAccount) { a.ProviderAccount = "" },
		"an account name with a space": func(a *durableAccount) { a.ProviderAccount = "bob example" },
		"an account name of 256":       func(a *durableAccount) { a.ProviderAccount = strings.Repeat("b", 256) },
		"an account name not UTF-8":    func(a *durableAccount) { a.ProviderAccount = "bob\xff" },
		"a password reset code":        func(a *durableAccount) { a.PasswordReset, a.PasswordResetEnd = make([]byte, 32), 1 },
		"an issuer without an ID":      func(a *durableAccount) { a.Subject = "" },
		"an ID without an issuer":      func(a *durableAccount) { a.Issuer = "" },
		"an issuer over HTTP":          func(a *durableAccount) { a.Issuer = "http://login.example.com/tenant/v2.0" },
		"an ID with a line break":      func(a *durableAccount) { a.Subject = "sub-bob\n" },
		"an ID of 256":                 func(a *durableAccount) { a.Subject = strings.Repeat("s", 256) },
		"an ID beyond ASCII":           func(a *durableAccount) { a.Subject = "sub-böb" },
		"a link on an invite": func(a *durableAccount) {
			a.Seed, a.LastCounter, a.Recovery, a.Invited = "", -1, nil, true
			_, _ = issueEnrollment(a, f.now)
		},
	} {
		bad := good
		change(&bad)
		bad.Revision++
		if validAccount(bad) || f.store.update(func(tx *bolt.Tx) error { return f.store.saveAccount(tx, bad) }) == nil {
			t.Fatalf("%s: written", name)
		}
		plantAccount(t, f.store, bad)
		if _, e := f.store.lookup("bob"); e == nil {
			t.Fatalf("%s: read", name)
		}
		good.Revision = bad.Revision + 1
		if f.store.update(func(tx *bolt.Tx) error { return f.store.saveAccount(tx, good) }) != nil {
			t.Fatalf("%s: the good record was not written back", name)
		}
	}
	// What a provider person may be: invited and not linked, linked, or
	// neither after a restore; an ID of 255 bytes of any printable ASCII.
	for name, change := range map[string]func(*durableAccount){
		"not linked":          func(a *durableAccount) { a.Issuer, a.Subject = "", "" },
		"an ID of 255":        func(a *durableAccount) { a.Subject = strings.Repeat("~", 254) + " " },
		"an approver":         func(a *durableAccount) { a.Role = roleApprover },
		"an auditor":          func(a *durableAccount) { a.Role = roleAuditor },
		"a name beyond ASCII": func(a *durableAccount) { a.ProviderAccount = "aysəl@example.az" },
		"a name of 255 bytes": func(a *durableAccount) { a.ProviderAccount = strings.Repeat("b", 255) },
		"invited and unlinked": func(a *durableAccount) {
			a.Issuer, a.Subject, a.Seed, a.LastCounter, a.Recovery, a.Invited = "", "", "", -1, nil, true
			_, _ = issueEnrollment(a, f.now)
		},
	} {
		ok := good
		change(&ok)
		ok.Revision++
		if !validAccount(ok) || f.store.update(func(tx *bolt.Tx) error { return f.store.saveAccount(tx, ok) }) != nil {
			t.Fatalf("%s: refused", name)
		}
		if _, e := f.store.lookup("bob"); e != nil {
			t.Fatalf("%s: not read", name)
		}
		good.Revision = ok.Revision
	}
}
