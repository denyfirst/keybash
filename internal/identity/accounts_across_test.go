package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
)

// Accounts across servers (docs/adr/0018-accounts-across-servers.md).

func newAccountSet(kind, username, secret string, servers []string, people ...string) string {
	return inputJSON(map[string]string{"kind": kind, "username": username, "secret": secret, "people": strings.Join(people, ","), "servers": strings.Join(servers, ",")})
}
func putOnSet(secret string, servers ...string) string {
	return inputJSON(map[string]string{"servers": strings.Join(servers, ","), "secret": secret})
}

// acrossFixture is a servers fixture with three SSH servers and bob, a user.
type acrossFixture struct {
	*adminLab
	one, two, three string
	bob             *custodyClient
	b               durableAccount
}

func newAcrossFixture(t *testing.T) acrossFixture {
	t.Helper()
	f, scans := serversFixture(t)
	x := acrossFixture{adminLab: f}
	x.one, _ = addServerFixture(t, f.alice, scans, "One", "10.20.0.7:22")
	x.two, _ = addServerFixture(t, f.alice, scans, "Two", "10.20.0.8:22")
	x.three, _ = addServerFixture(t, f.alice, scans, "Three", "10.20.0.9:22")
	x.bob, x.b = f.person("bob", roleUser)
	return x
}

// calm forgets every rate window: these tests make more changes in one
// minute of the fixture's clock than an administrator may, and the windows
// are not what they test. The proof limit has its own map, and stays.
func (x acrossFixture) calm() {
	x.l.mu.Lock()
	clear(x.l.attempts)
	x.l.mu.Unlock()
}

func (x acrossFixture) call(c *custodyClient, method, path, body string, status int) *httptest.ResponseRecorder {
	x.t.Helper()
	x.calm()
	return c.expect(method, path, body, status)
}

func (x acrossFixture) raw(c *custodyClient, method, path, body string) *httptest.ResponseRecorder {
	x.calm()
	return c.call(method, path, body)
}

func (x acrossFixture) activity() activityPage {
	x.t.Helper()
	x.calm()
	return readActivityPage(x.t, x.alice, "")
}

// make makes an account through /api/accounts and returns its ID.
func (x acrossFixture) make(kind, username, secret string, servers []string, people ...string) string {
	x.t.Helper()
	var made struct{ ID string }
	if json.Unmarshal(x.call(x.alice, "POST", "/api/accounts", newAccountSet(kind, username, secret, servers, people...), 200).Body.Bytes(), &made) != nil || !validID(made.ID) {
		x.t.Fatal("the account was not made")
	}
	return made.ID
}

// links are the links person c sees on Your servers, by server.
func (x acrossFixture) links(c *custodyClient) map[string]accessRow {
	x.t.Helper()
	var rows []accessRow
	if json.Unmarshal(x.call(c, "GET", "/api/access", "", 200).Body.Bytes(), &rows) != nil {
		x.t.Fatal("access list unreadable")
	}
	out := map[string]accessRow{}
	for _, row := range rows {
		if _, twice := out[row.Server]; twice {
			x.t.Fatal("two cards for one account on one server")
		}
		out[row.Server] = row
	}
	return out
}

func (x acrossFixture) open(c *custodyClient, link string, status int) string {
	x.t.Helper()
	w := x.call(c, "POST", "/api/remote/open", inputJSON(map[string]string{"account": link}), status)
	if status != 200 {
		return ""
	}
	var data struct{ Lease string }
	if json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data.Lease) != 43 {
		x.t.Fatal("lease missing")
	}
	return data.Lease
}

func (x acrossFixture) redeem(c *custodyClient, raw string) (*remoteLease, Credential, context.Context, error) {
	x.t.Helper()
	sid, _ := tokenID(c.cookie.Value)
	x.l.mu.Lock()
	defer x.l.mu.Unlock()
	lease, _, credential, ctx, e := x.l.redeemRemoteLocked(sid, raw)
	return lease, credential, ctx, e
}

func (x acrossFixture) account(id string) serverAccount {
	x.t.Helper()
	a, e := x.store.readServerAccount("", id)
	if e != nil {
		x.t.Fatalf("account %s does not read: %v", id, e)
	}
	return a
}

// closeAll ends bob's sessions, as his pages leaving would: a person has
// only so many open at once.
func (x acrossFixture) closeAll() {
	x.l.mu.Lock()
	defer x.l.mu.Unlock()
	for key, lease := range x.l.remote.leases {
		if lease.owner == x.b.ID {
			if lease.cancel != nil {
				lease.cancel(nil)
			}
			delete(x.l.remote.leases, key)
		}
	}
}

// proofHourAgo moves the start of the account's count of wrong passwords
// back by d, as the hour passing would without ending anyone's sign-in.
func (x acrossFixture) proofHourAgo(account string, d time.Duration) {
	x.l.mu.Lock()
	defer x.l.mu.Unlock()
	x.l.proofs[account].start = x.now.Add(-d)
}

// placesOf is the servers an account's view names, in its order.
func placesOf(a accountView) []string {
	servers := make([]string, 0, len(a.Servers))
	for _, place := range a.Servers {
		servers = append(servers, place.Server)
	}
	return servers
}

// usedOn says whether an account's view shows its key used on server.
func usedOn(a accountView, server string) bool {
	at := slices.IndexFunc(a.Servers, func(p accountPlace) bool { return p.Server == server })
	return at >= 0 && a.Servers[at].Used
}

func linkServers(a serverAccount) []string {
	var servers []string
	for _, link := range a.Links {
		servers = append(servers, link.Server)
	}
	return servers
}

// An account on several servers is one secret with one link per server: a
// person on it reaches exactly those servers, through each link, and nothing
// once it is taken off one, between grant and redeem too. A link taken off
// and put back is a new one. Removing a server or the account takes it away.
func TestAnAccountReachesExactlyTheServersItIsOn(t *testing.T) {
	x := newAcrossFixture(t)
	deploy := x.make("ssh-key", "deploy", "", []string{x.two, x.one}, x.b.ID)
	a := x.account(deploy)
	if !slices.Equal(linkServers(a), slices.Sorted(slices.Values([]string{x.one, x.two}))) {
		t.Fatal("the account is not on the servers named")
	}
	if link, _, _ := a.linkOn(x.two); link.ID != deploy {
		t.Fatal("the link on the server it was made from does not carry the account's ID")
	}
	if link, _, _ := a.linkOn(x.one); link.ID == deploy || !validID(link.ID) {
		t.Fatal("the second server's link has no ID of its own")
	}
	links := x.links(x.bob)
	if len(links) != 2 || links[x.one].Account == links[x.two].Account || links[x.three].Account != "" {
		t.Fatalf("bob sees %d cards", len(links))
	}
	for _, server := range []string{x.one, x.two} {
		if row := links[server]; row.Username != "deploy" || row.Trust != "verified" {
			t.Fatalf("the card on %s: %+v", server, row)
		}
	}
	// One key on both servers.
	_, onOne, _, e := x.redeem(x.bob, x.open(x.bob, links[x.one].Account, 200))
	_, onTwo, _, e2 := x.redeem(x.bob, x.open(x.bob, links[x.two].Account, 200))
	if e != nil || e2 != nil || onOne.Fingerprint != onTwo.Fingerprint || onOne.Secret != a.Current.Secret {
		t.Fatal("the account did not open with its one key on both servers")
	}
	x.closeAll()
	// Each server's page lists it, with both servers.
	// The list holds it once, and names both servers.
	view := listServersView(t, x.alice)
	if len(view.Accounts) != 1 || view.Accounts[0].ID != deploy || !slices.Equal(placesOf(view.Accounts[0]), slices.Sorted(slices.Values([]string{x.one, x.two}))) {
		t.Fatalf("the list holds %+v", view.Accounts)
	}
	for _, server := range []string{x.one, x.two} {
		if row, _ := serverRow(view, server); !slices.Equal(row.Accounts, []string{deploy}) {
			t.Fatalf("the page of %s does not show the account on both", server)
		}
	}
	if row, _ := serverRow(view, x.three); len(row.Accounts) != 0 {
		t.Fatal("a server the account is not on lists it")
	}
	// A key account goes on another server without a password.
	x.call(x.alice, "POST", "/api/accounts/"+deploy+"/servers", putOnSet("", x.three), 204)
	if links = x.links(x.bob); len(links) != 3 {
		t.Fatal("bob does not reach the server it was put on")
	}
	// Taken off between grant and redeem: refused, and the link opens nothing.
	old := links[x.two].Account
	raw := x.open(x.bob, old, 200)
	x.call(x.alice, "DELETE", accountPath(x.two, deploy), "{}", 204)
	if _, _, _, e := x.redeem(x.bob, raw); e == nil {
		t.Fatal("a lease redeemed after its account was taken off its server")
	}
	x.open(x.bob, old, 401)
	if links = x.links(x.bob); len(links) != 2 || links[x.two].Account != "" {
		t.Fatal("bob still sees the server it was taken off")
	}
	if !slices.Equal(linkServers(x.account(deploy)), slices.Sorted(slices.Values([]string{x.one, x.three}))) {
		t.Fatal("taking it off one server changed the others")
	}
	// Taken off and put back in the store alone, before the gateway reads it
	// again: the store must still hold that very link on that server.
	alice := mustLookup(t, x.store, "alice").ID
	raw, later := x.open(x.bob, links[x.three].Account, 200), x.open(x.bob, links[x.three].Account, 200)
	if x.store.takeAccountOff(alice, x.three, deploy) != nil {
		t.Fatal("fixture take-off failed")
	}
	if _, _, _, e := x.redeem(x.bob, raw); e == nil {
		t.Fatal("a lease redeemed through a link the store no longer holds")
	}
	if x.store.putAccountOn(alice, deploy, []string{x.three}, "") != nil {
		t.Fatal("fixture put-on failed")
	}
	if _, _, _, e := x.redeem(x.bob, later); e == nil {
		t.Fatal("a lease redeemed through a link replaced on its server")
	}
	x.l.mu.Lock()
	_ = x.l.reloadServersLocked()
	x.l.mu.Unlock()
	// Put back, it has a new link: the old one still opens nothing.
	x.call(x.alice, "POST", "/api/accounts/"+deploy+"/servers", putOnSet("", x.two), 204)
	if back, _, _ := x.account(deploy).linkOn(x.two); back.ID == old {
		t.Fatal("a link came back with its old ID")
	}
	x.open(x.bob, old, 401)
	// The record names each.
	page := x.activity()
	for kind, server := range map[string]string{"account-put-on": x.two, "account-taken-off": x.two} {
		entry, found := findKind(page, kind)
		if !found || entry.Account != deploy || entry.AccountName != "deploy" || entry.Server != server || entry.ServerName != "Two" || entry.Actor == "" {
			t.Fatalf("%s was not recorded: %+v", kind, entry)
		}
	}
	// Removing a server takes the account off it alone.
	x.call(x.alice, "DELETE", "/api/servers/"+x.one, "{}", 204)
	if !slices.Equal(linkServers(x.account(deploy)), slices.Sorted(slices.Values([]string{x.two, x.three}))) {
		t.Fatal("removing a server did more than take the account off it")
	}
	// Removing the account takes it off every server.
	x.call(x.alice, "DELETE", "/api/accounts/"+deploy, "{}", 204)
	if _, e := x.store.readServerAccount("", deploy); e != errMissing || len(x.links(x.bob)) != 0 {
		t.Fatal("a removed account is still there")
	}
	x.call(x.alice, "DELETE", "/api/accounts/"+deploy, "{}", 404)
	if entry, found := findKind(x.activity(), "account-removed"); !found || entry.Account != deploy || entry.Detail["servers"] != "2" || entry.Server != "" {
		t.Fatalf("the removal was not recorded with its servers: %+v", entry)
	}
	// Taken off its last server, an account is removed, and so is one on a
	// server that is removed.
	ops := x.make("password", "ops", "Synthetic password", []string{x.three}, x.b.ID)
	x.call(x.alice, "DELETE", accountPath(x.three, ops), "{}", 204)
	if _, e := x.store.readServerAccount("", ops); e != errMissing {
		t.Fatal("an account taken off its last server remains")
	}
	if entry, found := findKind(x.activity(), "account-removed"); !found || entry.Account != ops || entry.Server != x.three {
		t.Fatalf("taking it off its last server was not recorded as removing it: %+v", entry)
	}
	solo := x.make("password", "solo", "Synthetic password", []string{x.three}, x.b.ID)
	x.call(x.alice, "DELETE", "/api/servers/"+x.three, "{}", 204)
	if _, e := x.store.readServerAccount("", solo); e != errMissing {
		t.Fatal("an account on a removed server alone remains")
	}
	if list, e := x.store.listServerAccounts(); e != nil || len(list) != 0 {
		t.Fatalf("%d accounts left", len(list))
	}
}

// A password account goes on another server only with its password typed
// again: compared with the one held, never stored, wrong ones limited per
// account and hour and recorded. Everything else that could go wrong is
// refused before anything is written, and no answer or entry carries it.
func TestAPasswordAccountGoesOnOnlyWithItsPassword(t *testing.T) {
	x := newAcrossFixture(t)
	const marker = "Synthetic-shared-password-5e2a"
	ops := x.make("password", "ops", marker, []string{x.one}, x.b.ID)
	var answers []string
	put := func(c *custodyClient, account, secret string, status int, servers ...string) {
		t.Helper()
		answers = append(answers, x.call(c, "POST", "/api/accounts/"+account+"/servers", putOnSet(secret, servers...), status).Body.String())
	}
	unchanged := func(servers ...string) {
		t.Helper()
		a := x.account(ops)
		if !slices.Equal(linkServers(a), slices.Sorted(slices.Values(servers))) || a.Current.Secret != marker || a.Generation != 1 {
			t.Fatal("a refused change was written")
		}
	}
	for _, wrong := range []string{"", marker + "x", strings.ToUpper(marker)} {
		put(x.alice, ops, wrong, 422, x.two)
	}
	unchanged(x.one)
	put(x.alice, ops, marker, 204, x.two)
	if a := x.account(ops); a.Current.Secret != marker || a.Generation != 1 || len(a.Links) != 2 {
		t.Fatal("putting it on stored something new")
	}
	// The wrong ones are recorded, naming who typed them and for which
	// account, and nothing of what was typed.
	page := x.activity()
	wrong := 0
	for _, e := range page.Entries {
		if e.Kind == "account-proof-wrong" {
			if wrong++; e.Account != ops || e.AccountName != "ops" || e.Actor != mustLookup(t, x.store, "alice").ID || len(e.Detail) != 0 {
				t.Fatalf("a wrong password was recorded as %+v", e)
			}
		}
	}
	if wrong != 3 {
		t.Fatalf("%d wrong passwords recorded, want 3", wrong)
	}
	// Five wrong ones an hour: the sixth try, even the right one, waits.
	put(x.alice, ops, "Not it", 422, x.three)
	put(x.alice, ops, "Not it either", 422, x.three)
	put(x.alice, ops, marker, 429, x.three)
	unchanged(x.one, x.two)
	x.proofHourAgo(ops, 59*time.Minute)
	put(x.alice, ops, marker, 429, x.three)
	x.proofHourAgo(ops, time.Hour)
	put(x.alice, ops, marker, 204, x.three)
	// Another account keeps its own count.
	other := x.make("password", "other", marker+"-other", []string{x.one})
	for range proofLimit {
		put(x.alice, other, "Not it", 422, x.two)
	}
	put(x.alice, other, marker+"-other", 429, x.two)
	put(x.alice, x.make("password", "third", marker+"-third", []string{x.one}), marker+"-third", 204, x.two)
	// The account must not be on a server already, nor take a name the
	// server has, nor go past a server's limit; the server must be listed.
	put(x.alice, ops, marker, 409, x.one)
	x.call(x.alice, "DELETE", accountPath(x.two, ops), "{}", 204)
	clash := x.make("ssh-key", "OPS", "", []string{x.two})
	put(x.alice, ops, marker, 409, x.two)
	x.call(x.alice, "DELETE", accountPath(x.two, clash), "{}", 204)
	put(x.alice, ops, marker, 404, strings.Repeat("e", 32))
	put(x.alice, strings.Repeat("e", 32), marker, 404, x.two)
	alice := mustLookup(t, x.store, "alice").ID
	four, e := x.store.addServer(alice, "Four", "10.20.0.10", 22, hostKeyFixture(t).Marshal(), x.now)
	if e != nil {
		t.Fatal("fixture server refused")
	}
	for n := range maxServerAccounts {
		if _, e := x.store.addServerAccount(alice, []string{four}, "password", fmt.Sprintf("user%d", n), "Synthetic password", nil, x.now); e != nil {
			t.Fatal("fixture account refused")
		}
	}
	x.l.mu.Lock()
	_ = x.l.reloadServersLocked()
	x.l.mu.Unlock()
	put(x.alice, ops, marker, 403, four)
	unchanged(x.one, x.three)
	// A key account takes no password, and goes on no desktop.
	deploy := x.make("ssh-key", "deploy", "", []string{x.one})
	put(x.alice, deploy, marker, 403, x.two)
	desk, e := x.store.addRDPServer(alice, "Desk", "10.20.0.11", 3389, windowsLeaf(t, nil).Raw, false, x.now)
	if e != nil {
		t.Fatal("fixture desktop refused")
	}
	put(x.alice, deploy, "", 403, desk)
	if len(x.account(deploy).Links) != 1 {
		t.Fatal("a key account went on a desktop")
	}
	// A password account goes on a desktop with its password.
	put(x.alice, ops, marker, 204, desk)
	// Malformed requests.
	for name, body := range map[string]string{
		"no servers":     putOnSet(marker),
		"a server twice": putOnSet(marker, x.two, x.two),
		"a server name":  putOnSet(marker, "Two"),
		"a NUL":          putOnSet("a\x00b", x.two),
		"a long secret":  putOnSet(strings.Repeat("p", 4097), x.two),
		"no secret":      inputJSON(map[string]string{"servers": x.two}),
		"another field":  inputJSON(map[string]string{"servers": x.two, "secret": marker, "kind": "password"}),
	} {
		if w := x.raw(x.alice, "POST", "/api/accounts/"+ops+"/servers", body); w.Code != 400 {
			t.Fatalf("%s: %d", name, w.Code)
		}
	}
	// Only through the account itself, by a fresh administrator.
	x.call(x.alice, "POST", accountPath(x.one, ops, "servers"), putOnSet(marker, x.two), 404)
	x.call(x.alice, "GET", "/api/accounts/"+ops+"/servers", "", 404)
	put(x.bob, ops, marker, 403, x.two)
	dave, _ := x.person("dave", roleAuditor)
	put(dave, ops, marker, 403, x.two)
	x.call(x.alice, "GET", "/api/accounts", "", 404)
	sid, _ := tokenID(x.alice.cookie.Value)
	x.l.mu.Lock()
	x.l.sessions[sid].reauthUntil = time.Time{}
	x.l.mu.Unlock()
	put(x.alice, ops, marker, 428, x.two)
	unchanged(x.one, x.three, desk)
	// Nothing answered or recorded carries the password, or a wrong one.
	journal, _ := json.Marshal(page.Entries)
	answers = append(answers, string(journal))
	for _, answer := range answers {
		for _, secret := range []string{marker, "Not it", strings.ToUpper(marker)} {
			if strings.Contains(answer, secret) {
				t.Fatal("an answer or entry carried a password")
			}
		}
	}
}

// A change to an account reaches every server it is on at once: one switch
// of its key, a block, an end. Whether its key opened a session is kept per
// server, and the record says how many servers a change reached.
func TestAnAccountChangesOnEveryServerAtOnce(t *testing.T) {
	x := newAcrossFixture(t)
	deploy := x.make("ssh-key", "deploy", "", []string{x.one, x.two}, x.b.ID)
	first := x.account(deploy)
	if x.store.markAccountUsed(deploy, x.one, first.Current.Fingerprint) != nil {
		t.Fatal("the key was not marked used on one server")
	}
	if x.store.markAccountUsed(deploy, x.three, first.Current.Fingerprint) == nil {
		t.Fatal("the key was marked used on a server it is not on")
	}
	view := listServersView(t, x.alice)
	if shown := accountsOn(t, view, x.one)[0]; !usedOn(shown, x.one) || usedOn(shown, x.two) {
		t.Fatal("the key's use was not shown per server")
	}
	// A lease's credential says whether its key opened a session there.
	links := x.links(x.bob)
	if _, c, _, e := x.redeem(x.bob, x.open(x.bob, links[x.one].Account, 200)); e != nil || !c.Used {
		t.Fatal("the lease on the server it was used on does not know it")
	}
	if _, c, _, e := x.redeem(x.bob, x.open(x.bob, links[x.two].Account, 200)); e != nil || c.Used {
		t.Fatal("the lease on the other server thinks it was used there")
	}
	x.closeAll()
	// One new key for both, switched once.
	x.call(x.alice, "POST", "/api/accounts/"+deploy+"/next", "{}", 204)
	waiting := x.account(deploy)
	x.call(x.alice, "POST", accountPath(x.two, deploy, "switch"), keyPrint(waiting.Next.Fingerprint), 204)
	switched := x.account(deploy)
	if switched.Generation != 2 || switched.Current.Fingerprint != waiting.Next.Fingerprint || slices.ContainsFunc(switched.Links, func(l accountLink) bool { return l.Used }) {
		t.Fatal("the switch did not move every server to the new key, unused")
	}
	// A block through the account reaches both servers' sessions.
	links = x.links(x.bob)
	var contexts []context.Context
	for _, server := range []string{x.one, x.two} {
		lease, _, ctx, e := x.redeem(x.bob, x.open(x.bob, links[server].Account, 200))
		if e != nil || lease.accountID != deploy {
			t.Fatal("the lease is not bound to its account")
		}
		contexts = append(contexts, ctx)
	}
	x.call(x.alice, "POST", "/api/accounts/"+deploy+"/block", personField(x.b.ID), 204)
	for _, ctx := range contexts {
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("a block left a session open on one server")
		}
		if context.Cause(ctx) != terminalweb.ReasonBlocked {
			t.Fatalf("the session ended as %v", context.Cause(ctx))
		}
	}
	for _, row := range x.links(x.bob) {
		if !row.Blocked {
			t.Fatal("a card does not say bob is blocked")
		}
	}
	x.call(x.alice, "POST", "/api/accounts/"+deploy+"/unblock", personField(x.b.ID), 204)
	// An end set once passes once: one entry, saying how many servers.
	x.closeAll()
	until := x.now.Add(2 * time.Minute).Unix()
	x.call(x.alice, "POST", "/api/accounts/"+deploy+"/until", inputJSON(map[string]string{"person": x.b.ID, "until": fmt.Sprint(until)}), 204)
	x.advance(3 * time.Minute)
	x.l.mu.Lock()
	x.l.accessEndsLocked()
	x.l.mu.Unlock()
	if a := x.account(deploy); len(a.People) != 0 {
		t.Fatal("the end did not take bob off")
	}
	page := x.activity()
	expired := 0
	for _, e := range page.Entries {
		if e.Kind == "access-expired" {
			if expired++; e.Account != deploy || e.Server != "" || e.Detail["servers"] != "2" {
				t.Fatalf("the end was recorded as %+v", e)
			}
		}
	}
	if expired != 1 {
		t.Fatalf("an end on two servers was recorded %d times", expired)
	}
	// Changes through the account name it alone with its servers; through a
	// server's page, that server too.
	for kind, server := range map[string]string{"access-blocked": "", "account-key-made": "", "account-key-switched": x.two} {
		entry, found := findKind(page, kind)
		if !found || entry.Account != deploy || entry.AccountName != "deploy" || entry.Server != server || entry.Detail["servers"] != "2" {
			t.Fatalf("%s was recorded as %+v", kind, entry)
		}
	}
	// An account on one server is named with it, whichever door.
	solo := x.make("password", "solo", "Synthetic password", []string{x.three})
	x.call(x.alice, "POST", "/api/accounts/"+solo+"/grant", personField(x.b.ID), 204)
	if entry, _ := findKind(x.activity(), "account-person-added"); entry.Account != solo || entry.Server != x.three || entry.ServerName != "Three" || len(entry.Detail) != 0 {
		t.Fatalf("a change to an account on one server was recorded as %+v", entry)
	}
	// Through a server it is not on, nothing changes.
	x.call(x.alice, "POST", accountPath(x.one, solo, "revoke"), personField(x.b.ID), 404)
	if a := x.account(solo); !slices.Equal(a.People, []string{x.b.ID}) {
		t.Fatal("a server's page changed an account not on it")
	}
}

// New accounts across servers: made on every server named at once, or on
// none, with the same refusals as one made from a server's page.
func TestANewAccountGoesOnItsServersAtOnce(t *testing.T) {
	x := newAcrossFixture(t)
	x.make("password", "ops", "Synthetic password", []string{x.two})
	for name, c := range map[string]struct {
		body   string
		status int
	}{
		"a name one server has":   {newAccountSet("ssh-key", "OPS", "", []string{x.one, x.two}), 409},
		"a server that is absent": {newAccountSet("ssh-key", "deploy", "", []string{x.one, strings.Repeat("e", 32)}), 404},
		"no servers":              {newAccountSet("ssh-key", "deploy", "", nil), 400},
		"a server twice":          {newAccountSet("ssh-key", "deploy", "", []string{x.one, x.one}), 400},
		"no servers field":        {accountSet("ssh-key", "deploy", ""), 400},
		"a person who is absent":  {newAccountSet("ssh-key", "deploy", "", []string{x.one}, strings.Repeat("e", 32)), 404},
	} {
		if w := x.raw(x.alice, "POST", "/api/accounts", c.body); w.Code != c.status {
			t.Fatalf("%s: %d, want %d", name, w.Code, c.status)
		}
	}
	if list, _ := x.store.listServerAccounts(); len(list) != 1 {
		t.Fatal("a refused account was made, on some of its servers")
	}
	x.call(x.bob, "POST", "/api/accounts", newAccountSet("ssh-key", "deploy", "", []string{x.one}), 403)
	both := x.make("password", "both", "Synthetic password", []string{x.one, x.two}, x.b.ID)
	if entry, _ := findKind(x.activity(), "account-added"); entry.Account != both || entry.Server != "" || entry.Detail["servers"] != "2" || entry.Detail["kind"] != "password" {
		t.Fatalf("the new account was recorded as %+v", entry)
	}
}

// writeEarlierAccount stores an account as an earlier version did: under its
// server, sealed for it.
func writeEarlierAccount(t *testing.T, s *Store, a serverAccountV1) {
	t.Helper()
	if e := s.update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(serverAccountV1Bucket)
		if e != nil {
			return e
		}
		plain, e := json.Marshal(a)
		if e != nil {
			return e
		}
		sealed, e := s.seal(tx, "server-account", a.Server, a.ID, 3, plain)
		if e != nil {
			return e
		}
		return b.Put([]byte(a.Server+"/"+a.ID), sealed)
	}); e != nil {
		t.Fatal(e)
	}
}

// earlierAccounts are an earlier version's key account, used once and with a
// key waiting, and its password account, on one server.
func earlierAccounts(t *testing.T, s *Store, server, person string, now time.Time) (serverAccountV1, serverAccountV1) {
	t.Helper()
	current, _ := newGeneratedKey("deploy")
	next, _ := newGeneratedKey("deploy")
	current.Used = true
	key := serverAccountV1{ID: strings.Repeat("1", 32), Server: server, Current: current, Next: &next, Generation: 4, People: []string{person},
		Terms: []accessTerm{{Person: person, Until: now.Add(time.Hour).Unix()}}, SetBy: person, Set: now.Unix()}
	password := serverAccountV1{ID: strings.Repeat("2", 32), Server: server, Current: Credential{Kind: "password", Username: "ops", Secret: "Synthetic earlier password"},
		Generation: 1, SetBy: person, Set: now.Unix()}
	if validateCredential(&password.Current) != nil {
		t.Fatal("fixture password refused")
	}
	writeEarlierAccount(t, s, key)
	writeEarlierAccount(t, s, password)
	return key, password
}

// converted checks that an earlier account became an account on its one
// server, the same in everything but where its key's use is kept.
func converted(t *testing.T, s *Store, was serverAccountV1) {
	t.Helper()
	a, e := s.readServerAccount(was.Server, was.ID)
	if e != nil {
		t.Fatalf("the earlier account %s does not read: %v", was.Current.Username, e)
	}
	used := was.Current.Used
	was.Current.Used = false
	if len(a.Links) != 1 || a.Links[0] != (accountLink{ID: was.ID, Server: was.Server, Used: used}) || a.Current != was.Current ||
		(a.Next == nil) != (was.Next == nil) || a.Next != nil && *a.Next != *was.Next || a.Generation != was.Generation ||
		!slices.Equal(a.People, was.People) || !slices.Equal(a.Terms, was.Terms) || a.SetBy != was.SetBy || a.Set != was.Set {
		t.Fatalf("the earlier account %s changed", was.Current.Username)
	}
}

// An earlier version's accounts become accounts on their one server when the
// database opens: the same ID, secret, generation, people and terms, and the
// link on that server with the account's ID, so what named it still does. A
// record that does not read refuses the open and converts nothing.
func TestEarlierAccountsAreConvertedOnOpen(t *testing.T) {
	s, key, dir := bootstrapped(t)
	now := time.Now()
	alice, _ := s.lookup("alice")
	server, e := s.addServer(alice.ID, "Web", "10.20.0.7", 22, hostKeyFixture(t).Marshal(), now)
	if e != nil {
		t.Fatal("fixture server refused")
	}
	keyAccount, password := earlierAccounts(t, s, server, alice.ID, now)
	if e := s.view(func(tx *bolt.Tx) error { _, e := s.verifyAll(tx); return e }); e == nil {
		t.Fatal("a store holding earlier accounts verified")
	}
	_ = s.Close()
	s, e = openStore(dir, key)
	if e != nil {
		t.Fatalf("a store with earlier accounts did not open: %v", e)
	}
	converted(t, s, keyAccount)
	converted(t, s, password)
	if s.view(func(tx *bolt.Tx) error {
		if tx.Bucket(serverAccountV1Bucket) != nil {
			return errRefused
		}
		_, e := s.verifyAll(tx)
		return e
	}) != nil {
		t.Fatal("the earlier records were left, or the store does not verify")
	}
	_ = s.Close()
	// Opening again changes nothing.
	before, _ := os.ReadFile(filepath.Join(dir, "custody.db"))
	if s, e = openStore(dir, key); e != nil {
		t.Fatal("reopen refused")
	}
	converted(t, s, keyAccount)
	_ = s.Close()
	if after, _ := os.ReadFile(filepath.Join(dir, "custody.db")); !bytes.Equal(before, after) {
		t.Fatal("a second open wrote to the database")
	}
	// A record that does not read, or one on a server that is not listed,
	// refuses the open; the earlier records stay as they were. Each case has
	// a store of its own, holding the two earlier accounts on its server.
	for name, change := range map[string]func(s *Store, server string, password serverAccountV1){
		"a broken record": func(s *Store, server string, _ serverAccountV1) {
			if s.update(func(tx *bolt.Tx) error {
				return tx.Bucket(serverAccountV1Bucket).Put([]byte(server+"/"+strings.Repeat("3", 32)), []byte(`{"Version":1}`))
			}) != nil {
				t.Fatal("fixture write failed")
			}
		},
		"no server": func(s *Store, _ string, password serverAccountV1) {
			gone := password
			gone.ID, gone.Server, gone.Current.Username = strings.Repeat("3", 32), strings.Repeat("e", 32), "gone"
			writeEarlierAccount(t, s, gone)
		},
		"another server's record": func(s *Store, server string, password serverAccountV1) {
			if s.update(func(tx *bolt.Tx) error {
				b := tx.Bucket(serverAccountV1Bucket)
				raw := bytes.Clone(b.Get([]byte(server + "/" + password.ID)))
				return b.Put([]byte(strings.Repeat("e", 32)+"/"+password.ID), raw)
			}) != nil {
				t.Fatal("fixture write failed")
			}
		},
	} {
		s, key, dir := bootstrapped(t)
		admin, _ := s.lookup("alice")
		server, e := s.addServer(admin.ID, "Web", "10.20.0.7", 22, hostKeyFixture(t).Marshal(), now)
		if e != nil {
			t.Fatal("fixture server refused")
		}
		_, password := earlierAccounts(t, s, server, admin.ID, now)
		change(s, server, password)
		_ = s.Close()
		if _, e := openStore(dir, key); e == nil {
			t.Fatalf("a store with %s opened", name)
		}
		if s, e = openDB(dir, key, ""); e != nil {
			t.Fatal(e)
		}
		if s.view(func(tx *bolt.Tx) error {
			if tx.Bucket(serverAccountV1Bucket) == nil || tx.Bucket(serverAccountBucket) != nil {
				return errRefused
			}
			return nil
		}) != nil {
			t.Fatalf("a refused conversion (%s) changed the store", name)
		}
		_ = s.Close()
	}
}

// A backup an earlier version made, with its accounts under their servers,
// restores, and its accounts are converted in the restore's own transaction.
func TestEarlierBackupConvertsItsAccounts(t *testing.T) {
	s, key, _ := bootstrapped(t)
	now := time.Now()
	alice, _ := s.lookup("alice")
	server, e := s.addServer(alice.ID, "Web", "10.20.0.7", 22, hostKeyFixture(t).Marshal(), now)
	if e != nil {
		t.Fatal("fixture server refused")
	}
	header, _, _ := openBackup(t, s, backupOf(t, s, now))
	keyAccount, password := earlierAccounts(t, s, server, alice.ID, now)
	var entries []backupEntry
	if s.view(func(tx *bolt.Tx) error {
		for _, bucket := range backupBuckets {
			b := tx.Bucket(bucket.name)
			if b == nil {
				continue
			}
			if e := b.ForEach(func(k, v []byte) error {
				entries = append(entries, backupEntry{Bucket: bucket.id, Key: bytes.Clone(k), Value: bytes.Clone(v)})
				return nil
			}); e != nil {
				return e
			}
		}
		return nil
	}) != nil {
		t.Fatal("fixture body failed")
	}
	if !slices.ContainsFunc(entries, func(e backupEntry) bool { return e.Bucket == 9 }) || slices.ContainsFunc(entries, func(e backupEntry) bool { return e.Bucket == 12 }) {
		t.Fatal("the fixture is not an earlier version's body")
	}
	restored, _, summary, e := restoreStore(emptyDataDir(t), key, sealBackup(t, s, header, encodeBody(backupSchema, "keybash earlier", entries)), now)
	if e != nil {
		t.Fatalf("an earlier backup was refused: %v", e)
	}
	defer restored.Close()
	if summary.ServerAccounts != 2 {
		t.Fatalf("restore summary %+v", summary)
	}
	converted(t, restored, keyAccount)
	converted(t, restored, password)
	if restored.view(func(tx *bolt.Tx) error {
		if tx.Bucket(serverAccountV1Bucket) != nil {
			return errRefused
		}
		return nil
	}) != nil {
		t.Fatal("the restore kept the earlier records")
	}
	// Its own next backup carries the converted accounts only.
	_, _, again := openBackup(t, restored, backupOf(t, restored, now))
	if slices.ContainsFunc(again, func(e backupEntry) bool { return e.Bucket == 9 }) || !slices.ContainsFunc(again, func(e backupEntry) bool { return e.Bucket == 12 }) {
		t.Fatal("a backup after the restore still carries earlier records")
	}
	// An earlier record that does not read refuses the restore.
	broken := slices.Clone(entries)
	for i := range broken {
		if broken[i].Bucket == 9 {
			broken[i].Value = []byte(`{"Version":1}`)
			break
		}
	}
	refuseRestore(t, "a broken earlier account", key, sealBackup(t, s, header, encodeBody(backupSchema, "keybash earlier", broken)))
}
