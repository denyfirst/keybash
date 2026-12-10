package identity

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// Changing an account's kind (docs/adr/0018-accounts-across-servers.md):
// a key account to a password at once, a password account to a key only
// through a waiting key and the switch.

func secretField(secret string) string { return inputJSON(map[string]string{"secret": secret}) }

func anyUsed(a serverAccount) bool {
	return slices.ContainsFunc(a.Links, func(l accountLink) bool { return l.Used })
}

// A key account becomes a password account at once, on every server it is
// on: its key is destroyed, with the key waiting to replace it, and a lease
// granted with it is refused. Sessions open stay, and the next one signs in
// with the password. Only a fresh administrator changes it, and nothing
// answered or recorded carries the password.
func TestAKeyAccountUsesAPasswordAtOnce(t *testing.T) {
	x := newAcrossFixture(t)
	const marker = "Synthetic-instead-password-7e21"
	alice := mustLookup(t, x.store, "alice").ID
	deploy := x.make("ssh-key", "deploy", "", []string{x.one, x.two}, x.b.ID)
	first := x.account(deploy)
	if x.store.markAccountUsed(deploy, x.one, first.Current.Fingerprint) != nil {
		t.Fatal("the key was not marked used")
	}
	x.call(x.alice, "POST", "/api/accounts/"+deploy+"/next", "{}", 204)
	waiting := x.account(deploy)
	links := x.links(x.bob)
	_, _, open, e := x.redeem(x.bob, x.open(x.bob, links[x.one].Account, 200))
	if e != nil {
		t.Fatal("fixture session refused")
	}
	granted := x.open(x.bob, links[x.two].Account, 200)
	path := "/api/accounts/" + deploy + "/use-password"
	unchanged := func(stage string) {
		t.Helper()
		if a := x.account(deploy); a.Current.Kind != "ssh-key" || a.Current.Fingerprint != first.Current.Fingerprint || a.Next == nil || a.Generation != waiting.Generation {
			t.Fatalf("%s changed the account", stage)
		}
	}
	// Malformed requests, and anyone but an administrator, change nothing.
	for name, body := range map[string]string{
		"no secret":       "{}",
		"an empty secret": secretField(""),
		"a NUL":           secretField("a\x00b"),
		"a long secret":   secretField(strings.Repeat("p", 4097)),
		"another field":   inputJSON(map[string]string{"secret": marker, "kind": "password"}),
		"not JSON":        "secret=" + marker,
	} {
		if w := x.raw(x.alice, "POST", path, body); w.Code != 400 {
			t.Fatalf("%s: %d", name, w.Code)
		}
	}
	x.call(x.bob, "POST", path, secretField(marker), 403)
	dave, _ := x.person("dave", roleAuditor)
	x.call(dave, "POST", path, secretField(marker), 403)
	x.call(x.alice, "GET", path, "", 404)
	x.call(x.alice, "POST", accountPath(x.three, deploy, "use-password"), secretField(marker), 404)
	x.call(x.alice, "POST", "/api/accounts/"+strings.Repeat("e", 32)+"/use-password", secretField(marker), 404)
	unchanged("a refused request")
	// Through a server's page it is on, it changes on both servers at once.
	answers := []string{x.call(x.alice, "POST", accountPath(x.two, deploy, "use-password"), secretField(marker), 204).Body.String()}
	now := x.account(deploy)
	if now.Current.Kind != "password" || now.Current.Secret != marker || now.Current.Username != "deploy" || now.Next != nil ||
		now.Generation != waiting.Generation+1 || now.SetBy != alice || len(now.Links) != 2 || anyUsed(now) {
		t.Fatal("the account did not change to the password everywhere, its keys destroyed")
	}
	record, _ := json.Marshal(now)
	for _, key := range []Credential{first.Current, *waiting.Next} {
		if strings.Contains(string(record), key.Public) || slices.ContainsFunc(pemLines(t, key.Secret), func(line string) bool { return strings.Contains(string(record), line) }) {
			t.Fatal("a destroyed key is still in the record")
		}
	}
	// The open session stays; the lease granted with the key does not open.
	select {
	case <-open.Done():
		t.Fatal("changing the kind ended an open session")
	default:
	}
	if _, _, _, e := x.redeem(x.bob, granted); e == nil {
		t.Fatal("a lease granted with the destroyed key opened")
	}
	x.closeAll()
	if _, c, _, e := x.redeem(x.bob, x.open(x.bob, x.links(x.bob)[x.one].Account, 200)); e != nil || c.Kind != "password" || c.Secret != marker || c.Used {
		t.Fatal("the next session does not sign in with the password")
	}
	x.closeAll()
	answers = append(answers, x.call(x.alice, "GET", "/api/servers", "", 200).Body.String())
	shown := accountsOn(t, listServersView(t, x.alice), x.one)[0]
	if shown.Kind != "password" || shown.Line != "" || shown.Fingerprint != "" || shown.Next != "" || usedOn(shown, x.one) {
		t.Fatal("the list still shows a key")
	}
	// A password account has no key to destroy; Change password is its way.
	x.call(x.alice, "POST", path, secretField("Another synthetic password"), 403)
	if x.account(deploy).Current.Secret != marker {
		t.Fatal("a second change replaced the password")
	}
	// One entry, naming the account, the server's page and both servers.
	page := x.activity()
	entry, found := findKind(page, "account-kind-password")
	if !found || entry.Account != deploy || entry.AccountName != "deploy" || entry.Actor != alice || entry.Server != x.two || entry.Detail["servers"] != "2" || len(entry.Detail) != 1 {
		t.Fatalf("the change was recorded as %+v", entry)
	}
	journal, _ := json.Marshal(page.Entries)
	for _, answer := range append(answers, string(journal)) {
		if strings.Contains(answer, marker) {
			t.Fatal("an answer or entry carried the password")
		}
	}
	// A stale factor changes nothing.
	solo := x.make("ssh-key", "solo", "", []string{x.three})
	sid, _ := tokenID(x.alice.cookie.Value)
	x.l.mu.Lock()
	x.l.sessions[sid].reauthUntil = time.Time{}
	x.l.mu.Unlock()
	x.call(x.alice, "POST", "/api/accounts/"+solo+"/use-password", secretField(marker), 428)
	if x.account(solo).Current.Kind != "ssh-key" {
		t.Fatal("a stale factor changed the kind")
	}
}

// A password account on SSH servers alone becomes a key account in two
// steps: the key waits while the password stays in use, and the switch
// moves every server to the key and forgets the password. Sessions open
// stay. The record says each step replaced a password. An account on a
// desktop has no key made for it, and one with a key waiting goes on no
// desktop.
func TestAPasswordAccountBecomesAKeyThroughTheSwitch(t *testing.T) {
	x := newAcrossFixture(t)
	const marker = "Synthetic-ops-password-5d02"
	ops := x.make("password", "ops", marker, []string{x.one, x.two}, x.b.ID)
	before := x.account(ops)
	x.call(x.alice, "POST", "/api/accounts/"+ops+"/next", "{}", 204)
	waiting := x.account(ops)
	if waiting.Current.Kind != "password" || waiting.Current.Secret != marker || waiting.Next == nil || waiting.Next.Kind != "ssh-key" ||
		waiting.Next.Username != "ops" || waiting.Generation != before.Generation {
		t.Fatal("making the key changed the password, or made no key")
	}
	answers := []string{x.call(x.alice, "GET", "/api/servers", "", 200).Body.String()}
	shown := accountsOn(t, listServersView(t, x.alice), x.one)[0]
	if shown.Kind != "password" || shown.Line != "" || shown.Next != accountLine(*waiting.Next) || shown.NextFingerprint != waiting.Next.Fingerprint {
		t.Fatal("the list does not show the key waiting beside the password")
	}
	// The password stays in use until the switch.
	links := x.links(x.bob)
	_, c, open, e := x.redeem(x.bob, x.open(x.bob, links[x.one].Account, 200))
	if e != nil || c.Kind != "password" || c.Secret != marker {
		t.Fatal("a session before the switch does not sign in with the password")
	}
	granted := x.open(x.bob, links[x.two].Account, 200)
	// Dropping the key keeps the password; a key made again is a new one.
	x.call(x.alice, "DELETE", "/api/accounts/"+ops+"/next", "{}", 204)
	if a := x.account(ops); a.Next != nil || a.Current.Secret != marker {
		t.Fatal("dropping the key did not keep the password alone")
	}
	x.call(x.alice, "POST", "/api/accounts/"+ops+"/next", "{}", 204)
	again := x.account(ops)
	x.call(x.alice, "POST", "/api/accounts/"+ops+"/switch", keyPrint(waiting.Next.Fingerprint), 409)
	x.call(x.bob, "POST", "/api/accounts/"+ops+"/switch", keyPrint(again.Next.Fingerprint), 403)
	if a := x.account(ops); a.Current.Kind != "password" {
		t.Fatal("a refused switch changed the kind")
	}
	x.call(x.alice, "POST", accountPath(x.two, ops, "switch"), keyPrint(again.Next.Fingerprint), 204)
	switched := x.account(ops)
	if switched.Current.Kind != "ssh-key" || switched.Current.Fingerprint != again.Next.Fingerprint || switched.Next != nil ||
		switched.Generation != before.Generation+1 || len(switched.Links) != 2 || anyUsed(switched) {
		t.Fatal("the switch did not move both servers to the key")
	}
	if record, _ := json.Marshal(switched); strings.Contains(string(record), marker) {
		t.Fatal("the password was kept after the switch")
	}
	select {
	case <-open.Done():
		t.Fatal("the switch ended an open session")
	default:
	}
	if _, _, _, e := x.redeem(x.bob, granted); e == nil {
		t.Fatal("a lease granted with the password opened after the switch")
	}
	x.closeAll()
	if _, c, _, e := x.redeem(x.bob, x.open(x.bob, x.links(x.bob)[x.one].Account, 200)); e != nil || c.Kind != "ssh-key" || c.Fingerprint != switched.Current.Fingerprint {
		t.Fatal("the next session does not sign in with the key")
	}
	x.closeAll()
	page := x.activity()
	for _, kind := range []string{"account-key-made", "account-key-dropped", "account-key-switched"} {
		if entry, found := findKind(page, kind); !found || entry.Account != ops || entry.Detail["from"] != "password" || entry.Detail["servers"] != "2" {
			t.Fatalf("%s was recorded as %+v", kind, entry)
		}
	}
	// Once it is a key account, a new key replaces a key.
	x.call(x.alice, "POST", "/api/accounts/"+ops+"/next", "{}", 204)
	if entry, _ := findKind(x.activity(), "account-key-made"); entry.Account != ops || entry.Detail["from"] != "" {
		t.Fatalf("replacing a key was recorded as %+v", entry)
	}
	// No key is made for an account on a desktop.
	alice := mustLookup(t, x.store, "alice").ID
	desk, e := x.store.addRDPServer(alice, "Desk", "10.20.0.11", 3389, windowsLeaf(t, nil).Raw, false, x.now)
	if e != nil {
		t.Fatal("fixture desktop refused")
	}
	x.l.mu.Lock()
	_ = x.l.reloadServersLocked()
	x.l.mu.Unlock()
	admin := x.make("password", "Administrator", marker, []string{x.three, desk})
	x.call(x.alice, "POST", "/api/accounts/"+admin+"/next", "{}", 403)
	if a := x.account(admin); a.Next != nil || a.Current.Kind != "password" {
		t.Fatal("a key was made for an account on a desktop")
	}
	// One with a key waiting goes on no desktop, until the key is dropped.
	root := x.make("password", "root", marker, []string{x.three})
	x.call(x.alice, "POST", "/api/accounts/"+root+"/next", "{}", 204)
	x.call(x.alice, "POST", "/api/accounts/"+root+"/servers", putOnSet(marker, desk), 403)
	if len(x.account(root).Links) != 1 {
		t.Fatal("an account with a key waiting went on a desktop")
	}
	x.call(x.alice, "DELETE", "/api/accounts/"+root+"/next", "{}", 204)
	x.call(x.alice, "POST", "/api/accounts/"+root+"/servers", putOnSet(marker, desk), 204)
	x.call(x.alice, "POST", "/api/accounts/"+root+"/next", "{}", 403)
	// Nothing answered or recorded carries the password or a private key.
	journal, _ := json.Marshal(x.activity().Entries)
	answers = append(answers, string(journal), x.call(x.alice, "GET", "/api/servers", "", 200).Body.String())
	secrets := []string{marker, "PRIVATE KEY"}
	for _, key := range []Credential{*waiting.Next, *again.Next} {
		secrets = append(secrets, pemLines(t, key.Secret)...)
	}
	for _, answer := range answers {
		for _, secret := range secrets {
			if strings.Contains(answer, secret) {
				t.Fatal("an answer or entry carried a secret")
			}
		}
	}
}
