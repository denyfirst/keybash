package identity

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"
)

// twoAdminLab is serversFixture's alice and a second administrator, frank,
// with a user (bob), an approver (carol) and an auditor (dave), and a web
// server with an account nobody is on (ADR 0019, part 2).
type twoAdminLab struct {
	*adminLab
	scans                                    *fixtureScans
	frank, bob, carol, dave                  *custodyClient
	aliceID, frankID, bobID, carolID, daveID string
	server, account                          string
	key                                      ssh.PublicKey
}

func twoAdminFixture(t *testing.T) *twoAdminLab {
	t.Helper()
	f, scans := serversFixture(t)
	x := &twoAdminLab{adminLab: f, scans: scans}
	var p durableAccount
	x.frank, p = f.person("frank", roleAdmin)
	x.frankID = p.ID
	x.bob, p = f.person("bob", roleUser)
	x.bobID = p.ID
	x.carol, p = f.person("carol", roleApprover)
	x.carolID = p.ID
	x.dave, p = f.person("dave", roleAuditor)
	x.daveID = p.ID
	x.aliceID = mustLookup(t, f.store, "alice").ID
	x.server, x.key = addServerFixture(t, f.alice, scans, "Web box", "10.20.0.7:22")
	x.account = accountFixture(t, f.l, x.server, "deploy", "Synthetic remote password")
	return x
}

// on turns Two administrators on, as alice.
func (x *twoAdminLab) on() {
	x.t.Helper()
	x.alice.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 204)
}

func (x *twoAdminLab) path(action string) string { return accountPath(x.server, x.account, action) }

func personBody(id string) string { return inputJSON(map[string]string{"person": id}) }

// gatedBody puts someone on an account needing approval (ADR 0019).
func gatedBody(id string) string {
	return inputJSON(map[string]string{"person": id, "needs_approval": "yes"})
}

// asks is c making a change that waits: 202 and its ID, nothing changed.
func asks(t *testing.T, c *custodyClient, method, path, body string) string {
	t.Helper()
	var got struct{ Waiting string }
	w := c.expect(method, path, body, 202)
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || !validID(got.Waiting) || w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("%s %s did not wait: %s", method, path, w.Body.String())
	}
	return got.Waiting
}

func changesOf(t *testing.T, c *custodyClient) changeList {
	t.Helper()
	var list changeList
	if json.Unmarshal(c.expect("GET", "/api/changes", "", 200).Body.Bytes(), &list) != nil {
		t.Fatal("the changes did not read")
	}
	return list
}

func changeOf(list changeList, id string) (changeView, bool) {
	for _, v := range list.Changes {
		if v.ID == id {
			return v, true
		}
	}
	return changeView{}, false
}

func approveChange(c *custodyClient, id string, status int) *httptest.ResponseRecorder {
	c.t.Helper()
	return c.expect("POST", "/api/changes/"+id+"/approve", "{}", status)
}

// shownTo checks what a waiting change shows: to its asker as their own, to
// the other administrator to answer, and to the auditor to read. Neither
// the asker nor the auditor may approve it.
func (x *twoAdminLab) shownTo(id, kind string, asker, other *custodyClient) changeView {
	x.t.Helper()
	mine, ok := changeOf(changesOf(x.t, asker), id)
	if !ok || !mine.Own || mine.Answer || mine.Kind != kind {
		x.t.Fatalf("the asker's view of %s: %+v", kind, mine)
	}
	theirs, ok := changeOf(changesOf(x.t, other), id)
	if !ok || theirs.Own || !theirs.Answer || theirs.Kind != kind || theirs.Expires != theirs.Asked+int64(changeWait/time.Second) {
		x.t.Fatalf("the other administrator's view of %s: %+v", kind, theirs)
	}
	if read, ok := changeOf(changesOf(x.t, x.dave), id); !ok || read.Answer || read.Own {
		x.t.Fatalf("the auditor's view of %s: %+v", kind, read)
	}
	approveChange(asker, id, 403)
	approveChange(x.dave, id, 403)
	return theirs
}

// madeBy checks the newest entry of kind: made by approver, asked by asker.
func madeBy(t *testing.T, s *Store, kind, approver, asker string) activityEntry {
	t.Helper()
	list := entries(t, s, kinds(kind))
	if len(list) == 0 || list[0].ActorName != approver || list[0].Detail["asked"] != asker {
		t.Fatalf("the %s entry: %+v", kind, list)
	}
	return list[0]
}

func storedAccountOf(t *testing.T, x *twoAdminLab) serverAccount {
	t.Helper()
	a, e := x.store.readServerAccount(x.server, x.account)
	if e != nil {
		t.Fatal("the account does not read")
	}
	return a
}

// Turning it on needs a fresh factor and two administrators who can sign
// in: not invited, not blocked, with a phone. It is an administrator's alone,
// and recorded.
func TestTwoAdministratorsNeedsTwoWhoCanSignIn(t *testing.T) {
	f, _ := serversFixture(t)
	f.alice.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 409)
	f.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": "frank", "role": "admin"}), 200)
	f.alice.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 409)
	_, g := f.person("gina", roleAdmin)
	f.alice.expect("POST", "/api/users/"+g.ID+"/block", "{}", 204)
	f.alice.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 409)
	f.alice.expect("POST", "/api/users/"+g.ID+"/unblock", "{}", 204)
	gina, _ := f.signIn("gina")
	for _, body := range []string{`{}`, `[]`, `{"two_admins":"yes"}`, `{"two_admins":true}`, `{"two_admins":"on","x":"1"}`, `{"two_admins":"ON"}`} {
		f.alice.expect("POST", "/api/two-admins", body, 400)
	}
	f.alice.expect("GET", "/api/two-admins", "", 404)
	dave, _ := f.person("dave", roleAuditor)
	carol, _ := f.person("carol", roleApprover)
	dave.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 403)
	carol.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 403)
	f.advance(freshProof)
	f.alice.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 428)
	if f.store.TwoAdmins() {
		t.Fatal("it turned on without a fresh factor")
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 204)
	f.alice.expect("POST", "/api/two-admins", `{"two_admins":"on"}`, 409)
	if !f.store.TwoAdmins() {
		t.Fatal("it did not turn on")
	}
	var view installationView
	if json.Unmarshal(f.alice.expect("GET", "/api/installation", "", 200).Body.Bytes(), &view) != nil || !view.TwoAdmins || view.Admins != 2 {
		t.Fatalf("the Installation page: %+v", view)
	}
	for c, told := range map[*custodyClient]bool{f.alice: true, gina: true, dave: false, carol: false} {
		var s struct {
			TwoAdmins bool `json:"two_admins"`
		}
		if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &s) != nil || s.TwoAdmins != told {
			t.Fatalf("the session tells %v", s)
		}
	}
	if list := entries(t, f.store, kinds("two-admins-on")); len(list) != 1 || list[0].ActorName != "alice" {
		t.Fatalf("turning it on was recorded as %+v", list)
	}
}

// Each change to an account that gives access waits, unchanged, until the
// other administrator approves it; then it is made, recorded as itself by
// the one who approved it, naming the one who asked.
func TestAccountChangesThatGiveAccessWait(t *testing.T) {
	x := twoAdminFixture(t)
	until := x.now.Add(time.Hour).Unix()
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 204)
	x.alice.expect("POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": strconv.FormatInt(until, 10)}), 204)
	x.alice.expect("POST", x.path("block"), personBody(x.bobID), 204)
	x.on()

	// Putting someone on.
	id := asks(t, x.alice, "POST", x.path("grant"), personBody(x.carolID))
	if slices.Contains(storedAccountOf(t, x).People, x.carolID) || mayUse(x.adminLab, x.carolID, x.account) {
		t.Fatal("asking put carol on")
	}
	view := x.shownTo(id, "account-person-added", x.alice, x.frank)
	x.carol.expect("GET", "/api/changes", "", 403)
	x.bob.expect("GET", "/api/changes", "", 403)
	approveChange(x.carol, id, 403)
	approveChange(x.bob, id, 403)
	if view.PersonName != "carol" || view.AccountName != "deploy" || view.ByName != "alice" {
		t.Fatalf("the view: %+v", view)
	}
	approveChange(x.frank, id, 204)
	if !slices.Contains(storedAccountOf(t, x).People, x.carolID) {
		t.Fatal("approving did not put carol on")
	}
	madeBy(t, x.store, "account-person-added", "frank", "alice")
	approveChange(x.frank, id, 404)
	if len(changesOf(t, x.frank).Changes) != 0 {
		t.Fatal("an approved change still waits")
	}

	// Unblocking, a later end, and no end.
	id = asks(t, x.frank, "POST", x.path("unblock"), personBody(x.bobID))
	if term := x.term(x.bobID); !term.Blocked {
		t.Fatal("asking unblocked bob")
	}
	x.shownTo(id, "access-unblocked", x.frank, x.alice)
	approveChange(x.alice, id, 204)
	if term := x.term(x.bobID); term.Blocked {
		t.Fatal("approving did not unblock bob")
	}
	madeBy(t, x.store, "access-unblocked", "alice", "frank")
	later := until + 3600
	id = asks(t, x.alice, "POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": strconv.FormatInt(later, 10)}))
	if view := x.shownTo(id, "access-until", x.alice, x.frank); view.Until != later || view.WasUntil != until {
		t.Fatalf("the later end's view: %+v", view)
	}
	approveChange(x.frank, id, 204)
	if term := x.term(x.bobID); term.Until != later {
		t.Fatalf("the end is %d", term.Until)
	}
	if e := madeBy(t, x.store, "access-until", "frank", "alice"); e.Detail["until"] != strconv.FormatInt(later, 10) {
		t.Fatalf("the end recorded: %+v", e)
	}
	id = asks(t, x.alice, "POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": ""}))
	if view := x.shownTo(id, "access-until", x.alice, x.frank); view.Until != 0 || view.WasUntil != later {
		t.Fatalf("no end's view: %+v", view)
	}
	approveChange(x.frank, id, 204)
	if term := x.term(x.bobID); term.Until != 0 {
		t.Fatal("approving left an end")
	}

	// Putting someone on needing approval, letting them connect directly, a
	// named approver, and a longer longest time (ADR 0019). Carol is taken
	// off first, which never waits.
	x.alice.expect("POST", x.path("revoke"), personBody(x.carolID), 204)
	x.alice.expect("POST", x.path("grant"), gatedBody(x.daveID), 403) // checked before it waits: an auditor is on no account
	id = asks(t, x.alice, "POST", x.path("grant"), gatedBody(x.carolID))
	x.alice.expect("POST", x.path("grant"), gatedBody(x.carolID), 409) // the same change waits already
	x.shownTo(id, "may-ask-added", x.alice, x.frank)
	approveChange(x.frank, id, 204)
	if a := storedAccountOf(t, x); !slices.Contains(a.People, x.carolID) || !a.needsApproval(x.carolID) || mayUse(x.adminLab, x.carolID, x.account) {
		t.Fatalf("carol after approval: %+v", a)
	}
	madeBy(t, x.store, "may-ask-added", "frank", "alice")
	id = asks(t, x.alice, "POST", x.path("approval-lift"), personBody(x.carolID))
	x.shownTo(id, "approval-lifted", x.alice, x.frank)
	if mayUse(x.adminLab, x.carolID, x.account) {
		t.Fatal("connecting directly did not wait")
	}
	approveChange(x.frank, id, 204)
	madeBy(t, x.store, "approval-lifted", "frank", "alice")
	id = asks(t, x.alice, "POST", x.path("approver-grant"), personBody(x.carolID))
	x.shownTo(id, "approver-added", x.alice, x.frank)
	approveChange(x.frank, id, 204)
	id = asks(t, x.alice, "POST", x.path("longest"), `{"seconds":"86400"}`)
	if view := x.shownTo(id, "longest-changed", x.alice, x.frank); view.Seconds != 86400 || view.WasSeconds != defaultLongest {
		t.Fatalf("the longest time's view: %+v", view)
	}
	approveChange(x.frank, id, 204)
	a := storedAccountOf(t, x)
	if !slices.Contains(a.People, x.carolID) || a.needsApproval(x.carolID) || !mayUse(x.adminLab, x.carolID, x.account) || !slices.Contains(a.Approvers, x.carolID) || a.longest() != 86400 {
		t.Fatalf("the account after approvals: %+v", a)
	}
	madeBy(t, x.store, "longest-changed", "frank", "alice")
	if got := len(entries(t, x.store, kinds("change-asked"))); got != 8 {
		t.Fatalf("%d changes asked were recorded", got)
	}
}

// Nothing that takes access away waits: in an incident one administrator
// still acts alone, at once.
func TestWhatTakesAccessAwayNeverWaits(t *testing.T) {
	x := twoAdminFixture(t)
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 204)
	x.alice.expect("POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": strconv.FormatInt(x.now.Add(48*time.Hour).Unix(), 10)}), 204)
	x.alice.expect("POST", x.path("grant"), gatedBody(x.carolID), 204)
	x.alice.expect("POST", x.path("approver-grant"), personBody(x.carolID), 204)
	x.alice.expect("POST", x.path("longest"), `{"seconds":"86400"}`, 204)
	other := accountFixture(t, x.l, x.server, "backup", "Synthetic remote password")
	x.on()

	x.alice.expect("POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": strconv.FormatInt(x.now.Add(time.Hour).Unix(), 10)}), 204)
	x.alice.expect("POST", x.path("approval-require"), personBody(x.bobID), 204)
	if mayUse(x.adminLab, x.bobID, x.account) {
		t.Fatal("needing approval waited")
	}
	x.alice.expect("POST", x.path("block"), personBody(x.bobID), 204)
	x.alice.expect("POST", x.path("revoke"), personBody(x.bobID), 204)
	x.alice.expect("POST", x.path("revoke"), personBody(x.carolID), 204)
	x.alice.expect("POST", x.path("approver-revoke"), personBody(x.carolID), 204)
	x.alice.expect("POST", x.path("longest"), `{"seconds":"3600"}`, 204)
	x.alice.expect("DELETE", accountPath(x.server, other), "{}", 204)
	x.alice.expect("POST", "/api/users/"+x.carolID+"/role", `{"role":"user"}`, 204)
	x.alice.expect("POST", "/api/users/"+x.bobID+"/role", `{"role":"auditor"}`, 204)
	x.alice.expect("POST", "/api/users/"+x.bobID+"/block", "{}", 204)
	x.alice.expect("DELETE", "/api/users/"+x.daveID, "{}", 204)
	x.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": "erin", "role": "user"}), 200)
	x.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": "gail", "role": "auditor"}), 200)
	x.alice.expect("DELETE", "/api/servers/"+x.server, "{}", 204)
	a, e := x.store.readServerAccount("", x.account)
	if e == nil && (len(a.People) != 0 || len(a.NeedsApproval) != 0 || len(a.Approvers) != 0) {
		t.Fatalf("the account kept people: %+v", a)
	}
	if got := len(entries(t, x.store, kinds("change-asked"))); got != 0 {
		t.Fatalf("%d changes waited", got)
	}
}

// Making someone an administrator or an approver, any change to an
// administrator's say, unblocking anyone and a new invite for anyone wait.
// The one who approves an invite receives its code; an administrator may
// approve giving up their own say.
func TestChangesToPeopleThatGiveASayWait(t *testing.T) {
	x := twoAdminFixture(t)
	_, g := x.person("gina", roleAdmin)
	x.on()

	id := asks(t, x.alice, "POST", "/api/users", inputJSON(map[string]string{"username": "henry", "role": "approver"}))
	if _, e := x.store.lookup("henry"); e == nil {
		t.Fatal("asking invited henry")
	}
	if view := x.shownTo(id, "person-invited", x.alice, x.frank); view.Name != "henry" || view.Role != "approver" {
		t.Fatalf("the invite's view: %+v", view)
	}
	var invite struct{ ID, Code string }
	if json.Unmarshal(approveChange(x.frank, id, 200).Body.Bytes(), &invite) != nil || !validID(invite.ID) || invite.Code == "" {
		t.Fatal("the approver received no invite code")
	}
	if h, e := x.store.lookup("henry"); e != nil || h.Role != roleApprover || !h.Invited {
		t.Fatal("approving did not invite henry")
	}
	madeBy(t, x.store, "person-invited", "frank", "alice")
	x.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": "henry", "role": "admin"}), 409)

	id = asks(t, x.alice, "POST", "/api/users/"+x.bobID+"/role", `{"role":"admin"}`)
	if view := x.shownTo(id, "role-changed", x.alice, x.frank); view.Role != "admin" || view.WasRole != "user" || view.PersonName != "bob" {
		t.Fatalf("the role's view: %+v", view)
	}
	approveChange(x.frank, id, 204)
	if mustLookup(t, x.store, "bob").Role != roleAdmin {
		t.Fatal("approving did not make bob an administrator")
	}

	id = asks(t, x.alice, "POST", "/api/users/"+g.ID+"/block", "{}")
	x.shownTo(id, "person-blocked", x.alice, x.frank)
	approveChange(x.frank, id, 204)
	if !mustLookup(t, x.store, "gina").Disabled {
		t.Fatal("approving did not block gina")
	}
	id = asks(t, x.alice, "POST", "/api/users/"+g.ID+"/unblock", "{}")
	approveChange(x.frank, id, 204)
	x.alice.expect("POST", "/api/users/"+x.carolID+"/block", "{}", 204)
	id = asks(t, x.alice, "POST", "/api/users/"+x.carolID+"/unblock", "{}")
	if view := x.shownTo(id, "person-unblocked", x.alice, x.frank); view.WasRole != "approver" {
		t.Fatalf("the unblock's view: %+v", view)
	}
	approveChange(x.frank, id, 204)

	id = asks(t, x.alice, "POST", "/api/users/"+x.carolID+"/restart", "{}")
	var restart struct{ Code string }
	if json.Unmarshal(approveChange(x.frank, id, 200).Body.Bytes(), &restart) != nil || restart.Code == "" || !mustLookup(t, x.store, "carol").Invited {
		t.Fatal("the approver received no new invite")
	}
	madeBy(t, x.store, "person-restarted", "frank", "alice")

	// Gina gives up her own say: the change waits, and she approves it.
	gina, _ := x.signIn("gina")
	id = asks(t, x.alice, "POST", "/api/users/"+g.ID+"/role", `{"role":"user"}`)
	approveChange(gina, id, 204)
	if mustLookup(t, x.store, "gina").Role != roleUser {
		t.Fatal("gina is still an administrator")
	}
	id = asks(t, x.alice, "DELETE", "/api/users/"+x.bobID, "{}")
	x.shownTo(id, "person-deleted", x.alice, x.frank)
	approveChange(x.frank, id, 204)
	if _, e := x.store.lookup("bob"); e == nil {
		t.Fatal("approving did not delete bob")
	}
}

// Moving a server to a different identity waits, and approving it reads the
// server again: it goes ahead only if the server still shows the identity
// compared. The same identity at a new address does not wait.
func TestANewServerIdentityWaitsAndIsReadAgain(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	next := hostKeyFixture(t)
	x.scans.set("10.20.0.7:22", next)
	id := asks(t, x.alice, "POST", "/api/servers/"+x.server+"/key", inputJSON(map[string]string{"fingerprint": ssh.FingerprintSHA256(next)}))
	if w, _ := x.store.listedServer(x.server); string(w.HostKey) != string(x.key.Marshal()) {
		t.Fatal("asking pinned the new key")
	}
	view := x.shownTo(id, "server-identity", x.alice, x.frank)
	if view.Fingerprint != ssh.FingerprintSHA256(next) || view.Was != ssh.FingerprintSHA256(x.key) || view.ServerName != "Web box" || view.Protocol != "ssh" {
		t.Fatalf("the identity's view: %+v", view)
	}
	// The server shows another key by the time frank looks: refused, closed.
	x.scans.set("10.20.0.7:22", hostKeyFixture(t))
	approveChange(x.frank, id, 409)
	if w, _ := x.store.listedServer(x.server); string(w.HostKey) != string(x.key.Marshal()) {
		t.Fatal("a key the server no longer shows was pinned")
	}
	if list := entries(t, x.store, kinds("change-expired")); len(list) != 1 || list[0].Detail["why"] != "lapsed" || list[0].Actor != "" {
		t.Fatalf("the closed change: %+v", list)
	}
	x.scans.set("10.20.0.7:22", next)
	id = asks(t, x.alice, "POST", "/api/servers/"+x.server+"/key", inputJSON(map[string]string{"fingerprint": ssh.FingerprintSHA256(next)}))
	approveChange(x.frank, id, 204)
	if w, _ := x.store.listedServer(x.server); string(w.HostKey) != string(next.Marshal()) {
		t.Fatal("approving did not pin the new key")
	}
	if e := madeBy(t, x.store, "server-identity", "frank", "alice"); e.Detail["fingerprint"] != ssh.FingerprintSHA256(next) {
		t.Fatalf("the entry: %+v", e)
	}

	moved := hostKeyFixture(t)
	x.scans.set("10.20.0.8:22", moved)
	id = asks(t, x.alice, "POST", "/api/servers/"+x.server+"/address", inputJSON(map[string]string{"address": "10.20.0.8", "port": "22", "fingerprint": ssh.FingerprintSHA256(moved)}))
	if view := x.shownTo(id, "server-address", x.alice, x.frank); view.To != "10.20.0.8:22" || view.Fingerprint != ssh.FingerprintSHA256(moved) {
		t.Fatalf("the move's view: %+v", view)
	}
	approveChange(x.frank, id, 204)
	if w, _ := x.store.listedServer(x.server); w.Address != "10.20.0.8" || string(w.HostKey) != string(moved.Marshal()) {
		t.Fatalf("approving did not move the server: %+v", w)
	}
	x.scans.set("10.20.0.9:22", moved)
	x.alice.expect("POST", "/api/servers/"+x.server+"/address", inputJSON(map[string]string{"address": "10.20.0.9", "port": "22", "fingerprint": ssh.FingerprintSHA256(moved)}), 204)
}

// An approved change is made as if made then: when what it depends on
// changed meanwhile, or its asker can no longer administer, it is refused and
// closes. One asked a day ago has expired.
func TestAnApprovedChangeIsCheckedAgain(t *testing.T) {
	x := twoAdminFixture(t)
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 204)
	x.alice.expect("POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": strconv.FormatInt(x.now.Add(2*time.Hour).Unix(), 10)}), 204)
	x.on()

	put := asks(t, x.alice, "POST", x.path("grant"), personBody(x.carolID))
	x.alice.expect("POST", "/api/users/"+x.carolID+"/role", `{"role":"auditor"}`, 204)
	approveChange(x.frank, put, 409)
	if slices.Contains(storedAccountOf(t, x).People, x.carolID) {
		t.Fatal("an auditor was put on")
	}
	later := asks(t, x.alice, "POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": strconv.FormatInt(x.now.Add(5*time.Hour).Unix(), 10)}))
	x.alice.expect("POST", x.path("until"), inputJSON(map[string]string{"person": x.bobID, "until": strconv.FormatInt(x.now.Add(time.Hour).Unix(), 10)}), 204)
	approveChange(x.frank, later, 409)
	if term := x.term(x.bobID); term.Until != x.now.Add(time.Hour).Unix() {
		t.Fatal("an end changed meanwhile was replaced")
	}
	if list := entries(t, x.store, kinds("change-expired")); len(list) != 2 || list[0].Detail["why"] != "lapsed" {
		t.Fatalf("the closed changes: %+v", list)
	}

	// The asker can no longer administer. Bob is taken off first, so the
	// change is one that could still be made.
	x.alice.expect("POST", x.path("revoke"), personBody(x.bobID), 204)
	asker := asks(t, x.frank, "POST", x.path("grant"), gatedBody(x.bobID))
	disable(t, x.store, "frank")
	approveChange(x.alice, asker, 409)
	if slices.Contains(storedAccountOf(t, x).People, x.bobID) {
		t.Fatal("a blocked administrator's change was made")
	}

	// A day on, an unanswered change has expired: gone from the page, refused,
	// and recorded with no actor.
	expiring := asks(t, x.alice, "POST", x.path("grant"), gatedBody(x.bobID))
	x.advance(changeWait)
	dave, _ := x.signIn("dave")
	if _, shown := changeOf(changesOf(t, dave), expiring); shown {
		t.Fatal("an expired change is shown")
	}
	x.l.mu.Lock()
	x.l.changesDueLocked()
	x.l.mu.Unlock()
	if list := entries(t, x.store, kinds("change-expired")); list[0].Detail["why"] != "unanswered" || list[0].Actor != "" || list[0].Detail["change"] != expiring {
		t.Fatalf("the expiry: %+v", list[0])
	}
	if _, e := x.store.waitingChange(expiring); e != errMissing {
		t.Fatal("the expired change stayed")
	}
}

// How someone connects holds when a waiting change is approved too (ADR
// 0019): someone put on one way meanwhile is not put on again the other way,
// and a change to connect directly does not apply once they were taken off,
// or to their new place when put on again. Each closes as lapsed.
func TestHowSomeoneConnectsHoldsWhenAChangeIsApproved(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	put := asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID))
	gated := asks(t, x.alice, "POST", x.path("grant"), gatedBody(x.bobID))
	approveChange(x.frank, gated, 204)
	approveChange(x.frank, put, 409)
	if a := storedAccountOf(t, x); !slices.Contains(a.People, x.bobID) || !a.needsApproval(x.bobID) || mayUse(x.adminLab, x.bobID, x.account) {
		t.Fatalf("bob was made to connect directly: %+v", a)
	}

	lift := asks(t, x.alice, "POST", x.path("approval-lift"), personBody(x.bobID))
	x.alice.expect("POST", x.path("revoke"), personBody(x.bobID), 204) // taking off never waits
	approveChange(x.frank, lift, 409)
	if slices.Contains(storedAccountOf(t, x).People, x.bobID) {
		t.Fatal("a change to connect directly put bob back on")
	}
	approveChange(x.frank, asks(t, x.alice, "POST", x.path("grant"), gatedBody(x.carolID)), 204)
	lift = asks(t, x.alice, "POST", x.path("approval-lift"), personBody(x.carolID))
	x.alice.expect("POST", x.path("revoke"), personBody(x.carolID), 204)
	approveChange(x.frank, asks(t, x.alice, "POST", x.path("grant"), personBody(x.carolID)), 204)
	approveChange(x.frank, lift, 409)
	if list := entries(t, x.store, kinds("change-expired")); len(list) != 3 || slices.ContainsFunc(list, func(e activityEntry) bool { return e.Detail["why"] != "lapsed" }) {
		t.Fatalf("the closed changes: %+v", list)
	}
	if len(changesOf(t, x.frank).Changes) != 0 {
		t.Fatal("a lapsed change still waits")
	}
}

// disable blocks an account in the store, as the operator could.
func disable(t *testing.T, s *Store, name string) {
	t.Helper()
	a := mustLookup(t, s, name)
	if s.update(func(tx *bolt.Tx) error { a.Disabled = true; a.Revision++; return s.saveAccount(tx, a) }) != nil {
		t.Fatal("fixture block failed")
	}
}

// Its asker withdraws a change and another administrator denies one; neither
// may do the other's. Approving, denying and withdrawing need a fresh factor.
func TestWithdrawingAndDenyingAChange(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	id := asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID))
	x.frank.expect("POST", "/api/changes/"+id+"/withdraw", "{}", 404)
	x.alice.expect("POST", "/api/changes/"+id+"/deny", "{}", 404)
	x.dave.expect("POST", "/api/changes/"+id+"/deny", "{}", 403)
	for _, path := range []string{"/api/changes/" + id, "/api/changes/" + id + "/other", "/api/changes/x/approve", "/api/changes/" + id + "/approve/x"} {
		x.frank.expect("POST", path, "{}", 404)
	}
	x.frank.expect("POST", "/api/changes/"+id+"/approve", `{"x":"1"}`, 400)
	x.alice.expect("POST", "/api/changes/"+id+"/withdraw", "{}", 204)
	x.alice.expect("POST", "/api/changes/"+id+"/withdraw", "{}", 404)
	approveChange(x.frank, id, 404)

	id = asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID))
	x.advance(freshProof)
	x.frank.expect("POST", "/api/changes/"+id+"/deny", "{}", 428)
	approveChange(x.frank, id, 428)
	frank, _ := x.signIn("frank")
	frank.expect("POST", "/api/changes/"+id+"/deny", "{}", 204)
	approveChange(frank, id, 404)
	if slices.Contains(storedAccountOf(t, x).People, x.bobID) {
		t.Fatal("a denied change was made")
	}
	for kind, actor := range map[string]string{"change-withdrawn": "alice", "change-denied": "frank"} {
		if list := entries(t, x.store, kinds(kind)); len(list) != 1 || list[0].ActorName != actor || list[0].Detail["kind"] != "account-person-added" || list[0].PersonName != "bob" {
			t.Fatalf("%s: %+v", kind, list)
		}
	}
}

// Turning it off waits for another administrator like any change that
// gives a say. Off, nothing waits.
func TestTurningItOffWaits(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	id := asks(t, x.alice, "POST", "/api/two-admins", `{"two_admins":"off"}`)
	if !x.store.TwoAdmins() {
		t.Fatal("asking turned it off")
	}
	x.shownTo(id, "two-admins-off", x.alice, x.frank)
	approveChange(x.frank, id, 204)
	if x.store.TwoAdmins() {
		t.Fatal("approving did not turn it off")
	}
	madeBy(t, x.store, "two-admins-off", "frank", "alice")
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 204)
	if list := changesOf(t, x.alice); list.On || len(list.Changes) != 0 {
		t.Fatalf("off: %+v", list)
	}
}

// The host's way out when no second administrator can sign in: it turns the
// setting off, recorded, even from a record that does not read.
func TestTheHostTurnsTwoAdministratorsOff(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	waiting := asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID))
	if e := x.store.TurnOffTwoAdmins(); e != nil || x.store.TwoAdmins() {
		t.Fatal("the host could not turn it off")
	}
	if list := entries(t, x.store, kinds("console-two-admins-off")); len(list) != 1 || list[0].Actor != "" {
		t.Fatalf("the host's change: %+v", list)
	}
	if e := x.store.TurnOffTwoAdmins(); e != nil || len(entries(t, x.store, kinds("console-two-admins-off"))) != 1 {
		t.Fatal("turning it off again did something")
	}
	if _, e := x.store.waitingChange(waiting); e != nil {
		t.Fatal("a waiting change went with the setting")
	}
	approveChange(x.frank, waiting, 204)

	if x.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Put(twoAdminsKey, []byte("{}")) }) != nil {
		t.Fatal("fixture write failed")
	}
	if !x.store.TwoAdmins() {
		t.Fatal("a record that does not read reads as off")
	}
	x.alice.expect("POST", x.path("revoke"), personBody(x.bobID), 204)
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 403)
	if e := x.store.TurnOffTwoAdmins(); e != nil || x.store.TwoAdmins() {
		t.Fatal("the host could not replace a record that does not read")
	}
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 204)
}

// Keybash sweeps waiting changes at every start. With nothing past its wait
// the sweep only reads, so the store's file is as it was; the install lab
// checks that an upgrade refused at once changes nothing.
func TestASweepWithNothingDueOnlyReads(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	written := func() int {
		var id int
		if x.store.db.View(func(tx *bolt.Tx) error { id = tx.ID(); return nil }) != nil {
			t.Fatal("fixture read failed")
		}
		return id
	}
	before := written()
	if next, e := x.store.sweepChanges(x.now); e != nil || !next.IsZero() || written() != before {
		t.Fatal("a sweep with nothing waiting wrote the store")
	}
	waiting := asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID))
	w, e := x.store.waitingChange(waiting)
	if e != nil {
		t.Fatal("the change does not wait")
	}
	due := time.Unix(w.Asked, 0).Add(changeWait)
	before = written()
	if next, e := x.store.sweepChanges(due.Add(-time.Second)); e != nil || !next.Equal(due) || written() != before {
		t.Fatal("a sweep with nothing due wrote the store, or lost when the next is due")
	}
	if next, e := x.store.sweepChanges(due); e != nil || !next.IsZero() || written() == before {
		t.Fatal("a sweep with a change due did not expire it")
	}
	if _, e := x.store.waitingChange(waiting); e != errMissing {
		t.Fatal("the change past its wait stayed")
	}
	if list := entries(t, x.store, kinds("change-expired")); len(list) != 1 || list[0].Detail["change"] != waiting {
		t.Fatalf("the expiry: %+v", list)
	}
}

// People are not put on a new account while it waits: it is made with
// nobody, and each person then waits on their own.
func TestPeopleOnANewAccountWaitEachOnTheirOwn(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	body := map[string]string{"kind": "password", "username": "ops", "secret": "Synthetic remote password", "people": x.bobID}
	x.alice.expect("POST", accountPath(x.server), inputJSON(body), 409)
	body["servers"] = x.server
	x.alice.expect("POST", "/api/accounts", inputJSON(body), 409)
	body["people"] = ""
	var made struct{ ID string }
	if json.Unmarshal(x.alice.expect("POST", "/api/accounts", inputJSON(body), 200).Body.Bytes(), &made) != nil || !validID(made.ID) {
		t.Fatal("the account with nobody on it was not made")
	}
	asks(t, x.alice, "POST", "/api/accounts/"+made.ID+"/grant", personBody(x.bobID))
}

// Putting an account on more servers waits while anyone is on it or may ask
// for it: they would reach those servers too. Its password is compared when
// asked; approving carries none, and closes the change if the password
// changed meanwhile. An account nobody reaches goes on at once.
func TestPuttingAnAccountOnMoreServersWaits(t *testing.T) {
	x := twoAdminFixture(t)
	const secret = "Synthetic remote password"
	side, _ := addServerFixture(t, x.alice, x.scans, "Side box", "10.20.0.8:22")
	back, _ := addServerFixture(t, x.alice, x.scans, "Back box", "10.20.0.9:22")
	four, _ := addServerFixture(t, x.frank, x.scans, "Four box", "10.20.0.10:22")
	five, _ := addServerFixture(t, x.frank, x.scans, "Five box", "10.20.0.11:22")
	six, _ := addServerFixture(t, x.frank, x.scans, "Six box", "10.20.0.12:22")
	// (Frank adds three: scans are limited per administrator and minute.)
	put := "/api/accounts/" + x.account + "/servers"
	on := func(server string) bool {
		_, _, linked := storedAccountOf(t, x).linkOn(server)
		return linked
	}
	x.on()

	// Nobody reaches it: at once.
	x.alice.expect("POST", put, putOnSet(secret, side), 204)
	if !on(side) || len(changesOf(t, x.frank).Changes) != 0 {
		t.Fatal("an account nobody reaches did not go on at once")
	}

	// Someone on it: it waits, with the password compared first.
	approveChange(x.frank, asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID)), 204)
	x.alice.expect("POST", put, putOnSet(secret+"-wrong", back), 422)
	if len(changesOf(t, x.frank).Changes) != 0 {
		t.Fatal("a wrong password was asked for")
	}
	id := asks(t, x.alice, "POST", put, putOnSet(secret, back))
	if on(back) {
		t.Fatal("asking put it on")
	}
	view := x.shownTo(id, "account-put-on", x.alice, x.frank)
	if view.AccountName != "deploy" || !slices.Equal(view.ServerNames, []string{"Back box"}) || view.Server != "" || view.Person != "" {
		t.Fatalf("the view: %+v", view)
	}
	if list := entries(t, x.store, kinds("change-asked")); len(list) == 0 || list[0].Detail["kind"] != "account-put-on" || list[0].Detail["adding"] != "1" {
		t.Fatalf("the asked entry: %+v", list)
	}
	x.alice.expect("POST", put, putOnSet(secret, back), 409) // waits already
	approveChange(x.frank, id, 204)
	if !on(back) {
		t.Fatal("approving did not put it on")
	}
	if entry := madeBy(t, x.store, "account-put-on", "frank", "alice"); entry.Server != back || entry.Account != x.account {
		t.Fatalf("the entry: %+v", entry)
	}

	// Someone who needs approval: it waits too, for two servers at once, kept
	// sorted. Approving makes what was asked even if nobody reaches it by
	// then, recorded once for each server.
	x.alice.expect("POST", x.path("revoke"), personBody(x.bobID), 204)
	approveChange(x.frank, asks(t, x.alice, "POST", x.path("grant"), gatedBody(x.bobID)), 204)
	id = asks(t, x.frank, "POST", put, putOnSet(secret, five, four))
	w, e := x.store.waitingChange(id)
	if e != nil || !slices.Equal(w.Change.Servers, slices.Sorted(slices.Values([]string{five, four}))) || w.Change.Generation != storedAccountOf(t, x).Generation {
		t.Fatalf("the waiting change: %+v", w)
	}
	x.frank.expect("POST", x.path("revoke"), personBody(x.bobID), 204)
	before := len(entries(t, x.store, kinds("account-put-on")))
	approveChange(x.alice, id, 204)
	if !on(four) || !on(five) || len(entries(t, x.store, kinds("account-put-on"))) != before+2 {
		t.Fatal("approving did not put it on both, once each")
	}
	madeBy(t, x.store, "account-put-on", "alice", "frank")

	// The password changes before it is approved: the change closes.
	approveChange(x.frank, asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID)), 204)
	id = asks(t, x.alice, "POST", put, putOnSet(secret, six))
	x.alice.expect("POST", x.path("password"), inputJSON(map[string]string{"secret": secret + "-2"}), 204)
	approveChange(x.frank, id, 409)
	if on(six) {
		t.Fatal("it went on with a password nobody compared")
	}
	if list := entries(t, x.store, kinds("change-expired")); len(list) == 0 || list[0].Detail["why"] != "lapsed" || list[0].Detail["kind"] != "account-put-on" {
		t.Fatalf("the closed change: %+v", list)
	}
	// Asked again with the new password, it waits and goes on.
	approveChange(x.frank, asks(t, x.alice, "POST", put, putOnSet(secret+"-2", six)), 204)
	if !on(six) {
		t.Fatal("asked again, it did not go on")
	}
}

// At most maxChanges wait, and the same change waits once.
func TestTheLimitsOfWaitingChanges(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	for i := range maxChanges {
		name := "p" + strconv.Itoa(i)
		if _, e := x.store.CreateAccount(name, bobPassword); e != nil {
			t.Fatal("fixture account failed")
		}
		x.l.mu.Lock()
		clear(x.l.attempts)
		x.l.mu.Unlock()
		asks(t, x.alice, "POST", x.path("grant"), personBody(mustLookup(t, x.store, name).ID))
	}
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 429)
	if got := len(changesOf(t, x.frank).Changes); got != maxChanges || changesOf(t, x.frank).Waiting != maxChanges {
		t.Fatalf("%d changes wait", got)
	}
}

// The store makes a waiting change only through its own gate, in the
// transaction that takes it: a store function that would make anything else,
// or nothing, with its ID rolls back.
func TestApprovingTakesTheChangeOrNothing(t *testing.T) {
	x := twoAdminFixture(t)
	x.alice.expect("POST", x.path("grant"), personBody(x.bobID), 204)
	x.on()
	id := asks(t, x.alice, "POST", x.path("grant"), personBody(x.carolID))
	a := act{actor: x.frankID, change: id, now: x.now}
	for name, e := range map[string]error{
		"another kind":   x.store.setAccountPersonAct(a, x.server, x.account, x.carolID, true, true, x.now),
		"another person": x.store.setAccountPersonAct(a, x.server, x.account, x.daveID, true, false, x.now),
		"nothing to do":  x.store.setAccountPersonAct(a, x.server, x.account, x.bobID, true, false, x.now),
		"taking off":     x.store.setAccountPersonAct(a, x.server, x.account, x.bobID, false, false, x.now),
		"needing it":     x.store.setApprovalAct(a, x.server, x.account, x.bobID, true, x.now),
		"its asker":      x.store.setAccountPersonAct(act{actor: x.aliceID, change: id, now: x.now}, x.server, x.account, x.carolID, true, false, x.now),
		"too late":       x.store.setAccountPersonAct(act{actor: x.frankID, change: id, now: x.now.Add(changeWait)}, x.server, x.account, x.carolID, true, false, x.now),
	} {
		if e == nil {
			t.Fatalf("%s was made", name)
		}
	}
	acc := storedAccountOf(t, x)
	if slices.Contains(acc.People, x.carolID) || acc.needsApproval(x.bobID) || !slices.Contains(acc.People, x.bobID) {
		t.Fatalf("a refused approval wrote: %+v", acc)
	}
	if _, e := x.store.waitingChange(id); e != nil {
		t.Fatal("a refused approval took the change")
	}
	if e := x.store.setAccountPersonAct(a, x.server, x.account, x.carolID, true, false, x.now); e != nil || !slices.Contains(storedAccountOf(t, x).People, x.carolID) {
		t.Fatal("the change itself was not made")
	}
	if _, e := x.store.waitingChange(id); e != errMissing {
		t.Fatal("the change was made and still waits")
	}
}

// A change's shape is checked when it is kept and when it is read: each
// kind's own fields and nothing else.
func TestTheStoreChecksWaitingChanges(t *testing.T) {
	id := strings.Repeat("a", 32)
	key := hostKeyFixture(t).Marshal()
	other := hostKeyFixture(t).Marshal()
	good := []change{
		{Kind: "account-person-added", Account: id, Person: id},
		{Kind: "account-person-added", Server: id, Account: id, Person: id},
		{Kind: "access-until", Account: id, Person: id, Until: 0, WasUntil: 100},
		{Kind: "access-until", Account: id, Person: id, Until: 200, WasUntil: 100},
		{Kind: "longest-changed", Account: id, Seconds: 86400, WasSeconds: 3600},
		{Kind: "person-invited", Name: "gina", Role: roleAdmin},
		{Kind: "role-changed", Person: id, Role: roleApprover, WasRole: roleUser},
		{Kind: "role-changed", Person: id, Role: roleUser, WasRole: roleAdmin},
		{Kind: "person-blocked", Person: id, WasRole: roleAdmin},
		{Kind: "person-restarted", Person: id, WasRole: roleAuditor},
		{Kind: "server-identity", Server: id, Identity: key, WasIdentity: other},
		{Kind: "server-address", Server: id, Address: "10.20.0.8", Port: 22, Identity: key, WasIdentity: other},
		{Kind: "account-put-on", Account: id, Servers: []string{id}, Generation: 1},
		{Kind: "account-put-on", Account: id, Servers: []string{id, strings.Repeat("b", 32)}, Generation: 7},
		{Kind: "two-admins-off"},
	}
	bad := []change{
		{Kind: "nothing"},
		{Kind: "account-person-added", Account: id},
		{Kind: "account-person-added", Account: id, Person: id, Role: roleAdmin},
		{Kind: "access-until", Account: id, Person: id, Until: 50, WasUntil: 100},
		{Kind: "access-until", Account: id, Person: id, Until: 100, WasUntil: 0},
		{Kind: "longest-changed", Account: id, Seconds: 3600, WasSeconds: 86400},
		{Kind: "longest-changed", Account: id, Seconds: 7200, WasSeconds: 3600},
		{Kind: "person-invited", Name: "gina", Role: roleUser},
		{Kind: "person-invited", Name: "Gina!", Role: roleAdmin},
		{Kind: "role-changed", Person: id, Role: roleAuditor, WasRole: roleUser},
		{Kind: "role-changed", Person: id, Role: roleAdmin, WasRole: roleAdmin},
		{Kind: "person-blocked", Person: id, WasRole: roleUser},
		{Kind: "person-deleted", Person: id, WasRole: roleApprover},
		{Kind: "server-identity", Server: id, Identity: key, WasIdentity: key},
		{Kind: "server-identity", Server: id, Identity: key},
		{Kind: "server-address", Server: id, Address: "host.invalid", Port: 22, Identity: key, WasIdentity: other},
		{Kind: "server-address", Server: id, Address: "10.20.0.8", Identity: key, WasIdentity: other},
		{Kind: "account-put-on", Account: id, Generation: 1},
		{Kind: "account-put-on", Account: id, Servers: []string{id}},
		{Kind: "account-put-on", Servers: []string{id}, Generation: 1},
		{Kind: "account-put-on", Account: id, Servers: []string{strings.Repeat("b", 32), id}, Generation: 1},
		{Kind: "account-put-on", Account: id, Servers: []string{id, id}, Generation: 1},
		{Kind: "account-put-on", Account: id, Servers: []string{"x"}, Generation: 1},
		{Kind: "account-put-on", Account: id, Servers: slices.Repeat([]string{id}, maxAccountServers+1), Generation: 1},
		{Kind: "account-put-on", Account: id, Person: id, Servers: []string{id}, Generation: 1},
		{Kind: "account-person-added", Account: id, Person: id, Servers: []string{id}},
		{Kind: "account-person-added", Account: id, Person: id, Generation: 1},
		{Kind: "two-admins-off", Person: id},
		{Kind: "two-admins-off", Unchecked: true},
	}
	for _, c := range good {
		if !c.valid() {
			t.Fatalf("refused: %+v", c)
		}
	}
	for _, c := range bad {
		if c.valid() {
			t.Fatalf("accepted: %+v", c)
		}
	}
	// same compares every field: a change in any one is another change.
	base := change{Kind: "server-address", Server: id, Address: "10.20.0.8", Port: 22, Identity: key, WasIdentity: other}
	v := reflect.ValueOf(&base).Elem()
	for i := range v.NumField() {
		c := base
		c.Identity, c.WasIdentity = slices.Clone(key), slices.Clone(other)
		field := reflect.ValueOf(&c).Elem().Field(i)
		switch field.Kind() {
		case reflect.String:
			field.SetString(field.String() + "x")
		case reflect.Int64:
			field.SetInt(field.Int() + 1)
		case reflect.Uint16, reflect.Uint64:
			field.SetUint(field.Uint() + 1)
		case reflect.Bool:
			field.SetBool(!field.Bool())
		case reflect.Slice:
			if field.Type().Elem().Kind() == reflect.String {
				field.Set(reflect.Append(field, reflect.ValueOf(id)))
			} else {
				field.SetBytes(append(slices.Clone(field.Bytes()), 1))
			}
		default:
			t.Fatalf("a field same does not know: %s", v.Type().Field(i).Name)
		}
		if c.same(base) || base.same(c) {
			t.Fatalf("same misses %s", v.Type().Field(i).Name)
		}
	}

	// A record that does not read refuses the list, the page and a backup.
	x := twoAdminFixture(t)
	x.on()
	asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID))
	if _, e := x.store.Backup(new(strings.Builder), x.now); e != nil {
		t.Fatal("a backup refused a waiting change")
	}
	bogus := waitingChange{ID: strings.Repeat("b", 32), By: x.aliceID, Asked: x.now.Unix(), Change: change{Kind: "account-person-added", Account: x.account}}
	if x.store.update(func(tx *bolt.Tx) error {
		plain, _ := json.Marshal(bogus)
		sealed, e := x.store.seal(tx, "admin-change", bogus.ID, bogus.ID, 1, plain)
		if e != nil {
			return e
		}
		return tx.Bucket(changeBucket).Put([]byte(bogus.ID), sealed)
	}) != nil {
		t.Fatal("fixture write failed")
	}
	x.frank.expect("GET", "/api/changes", "", 503)
	if _, e := x.store.Backup(new(strings.Builder), x.now); e == nil {
		t.Fatal("a backup took a change that does not read")
	}
}

// Changes need the page's request header and CSRF token, like every change.
func TestChangesNeedTheCSRFHeader(t *testing.T) {
	x := twoAdminFixture(t)
	x.on()
	id := asks(t, x.alice, "POST", x.path("grant"), personBody(x.bobID))
	csrf := x.frank.csrf
	x.frank.csrf = "wrong"
	x.frank.expect("POST", "/api/changes/"+id+"/approve", "{}", 403)
	x.frank.csrf = csrf
	approveChange(x.frank, id, 204)
}

// term is person's term on the lab's account, and whether they are on it.
func (x *twoAdminLab) term(person string) accessTerm {
	x.t.Helper()
	return storedAccountOf(x.t, x).term(person)
}
