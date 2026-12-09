package identity

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// requestLab is an administrator (alice), a user (bob), two approvers (carol
// and erin) and an auditor (dave), with an account on the server that nobody
// is on and bob may ask for (ADR 0019).
type requestLab struct {
	*adminLab
	bob, carol, erin, dave          *custodyClient
	aliceID, bobID, carolID, erinID string
	daveID, account                 string
}

func requestFixture(t *testing.T) *requestLab {
	t.Helper()
	r := &requestLab{adminLab: adminFixture(t)}
	var p durableAccount
	r.bob, p = r.person("bob", roleUser)
	r.bobID = p.ID
	r.carol, p = r.person("carol", roleApprover)
	r.carolID = p.ID
	r.erin, p = r.person("erin", roleApprover)
	r.erinID = p.ID
	r.dave, p = r.person("dave", roleAuditor)
	r.daveID = p.ID
	r.aliceID = mustLookup(t, r.store, "alice").ID
	r.account = accountFixture(t, r.l, r.target.ID, "deploy", "Synthetic remote password")
	r.list(r.account, "ask-grant", r.bobID, 204)
	return r
}

// list is alice changing one of an account's lists for one person.
func (r *requestLab) list(account, action, person string, status int) {
	r.t.Helper()
	r.alice.expect("POST", accountPath(r.target.ID, account, action), inputJSON(map[string]string{"person": person}), status)
}

// standingBeside puts person on account directly, beside its May ask, as a
// store from before ADR 0019's rule, or a backup of then, could hold.
func standingBeside(t *testing.T, f *adminLab, account, person string) {
	t.Helper()
	if f.store.update(func(tx *bolt.Tx) error {
		a, revision, e := f.store.serverAccount(tx, account)
		if e != nil {
			return e
		}
		at, _ := slices.BinarySearch(a.People, person)
		a.People = slices.Insert(a.People, at, person)
		return f.store.putServerAccount(tx, a, revision)
	}) != nil {
		t.Fatal("fixture write failed")
	}
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	if f.l.reloadServersLocked() != nil {
		t.Fatal("fixture reload failed")
	}
}

func askFor(c *custodyClient, account string, seconds int64, reason string, status int) {
	c.t.Helper()
	c.expect("POST", "/api/requests", inputJSON(map[string]string{"account": account, "seconds": strconv.FormatInt(seconds, 10), "reason": reason}), status)
}

func requestsOf(t *testing.T, c *custodyClient) requestList {
	t.Helper()
	var list requestList
	if json.Unmarshal(c.expect("GET", "/api/requests", "", 200).Body.Bytes(), &list) != nil {
		t.Fatal("the requests did not read")
	}
	return list
}

func viewOf(list requestList, id string) (requestView, bool) {
	for _, v := range list.Requests {
		if v.ID == id {
			return v, true
		}
	}
	return requestView{}, false
}

// waitingID is the ID of the request c's card for account says waits.
func waitingID(t *testing.T, c *custodyClient, account string) string {
	t.Helper()
	row, shown := rowFor(rowsOf(t, c), account)
	if !shown || row.Ask != "waiting" || !validID(row.Request) {
		t.Fatalf("no waiting card: %+v", row)
	}
	return row.Request
}

func storedRequest(t *testing.T, s *Store, id string) accessRequest {
	t.Helper()
	var q accessRequest
	if s.view(func(tx *bolt.Tx) error { var e error; q, _, e = s.readRequest(tx, id); return e }) != nil {
		t.Fatal("the request does not read")
	}
	return q
}

func kinds(names ...string) activityFilter {
	filter := activityFilter{Kinds: map[string]bool{}}
	for _, name := range names {
		filter.Kinds[name] = true
	}
	return filter
}

// sweep runs what the gateway runs every second for requests.
func sweep(f *adminLab) {
	f.l.mu.Lock()
	f.l.requestsDueLocked()
	f.l.mu.Unlock()
}

// May ask shows the account's server with Ask for access and opens
// nothing. Sending a request gives nothing either: it waits, recorded, for
// someone else to answer it, and only its asker sees it on their card.
func TestAskingGivesNothingAndWaitsForAnApprover(t *testing.T) {
	r := requestFixture(t)
	row, shown := rowFor(rowsOf(t, r.bob), r.account)
	if !shown || row.Ask != "ask" || row.Longest != defaultLongest || row.Reaches != 1 || row.Request != "" || row.Denied != "" || row.Alone || row.Files != "" || row.Until != 0 || row.Blocked {
		t.Fatalf("the card: %+v", row)
	}
	if mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("May ask opened the account")
	}
	r.bob.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": r.account}), 401)
	if _, shown := rowFor(rowsOf(t, r.erin), r.account); shown {
		t.Fatal("someone not on May ask sees the account")
	}
	r.dave.expect("GET", "/api/access", "", 403)

	good := map[string]string{"account": r.account, "seconds": "3600", "reason": "Deploy release 4.2"}
	with := func(key, value string) string {
		body := map[string]string{}
		for k, v := range good {
			body[k] = v
		}
		body[key] = value
		return inputJSON(body)
	}
	for _, body := range []string{`{}`, `[]`, `{"account":"` + r.account + `","seconds":"3600"}`, with("extra", "1"), with("account", "x"),
		with("seconds", "7200"), with("seconds", "03600"), with("seconds", "3600 "), with("seconds", "-1"), with("seconds", "abc"), with("seconds", ""),
		with("reason", "ok"), with("reason", strings.Repeat("a", 201)), with("reason", " Deploy"), with("reason", "Deploy\nnow"), with("reason", "Deploy\tnow"),
		with("reason", "Deploy\u200bnow"), with("reason", "Deploy \ufffd"), with("reason", "Deploy\u202enow")} {
		r.bob.expect("POST", "/api/requests", body, 400)
	}
	r.bob.expect("POST", "/api/requests", with("account", strings.Repeat("0", 32)), 404)
	r.erin.expect("POST", "/api/requests", inputJSON(good), 404)
	r.dave.expect("POST", "/api/requests", inputJSON(good), 403)
	(&custodyClient{t: t, l: r.l}).expect("POST", "/api/requests", inputJSON(good), 401)
	// The longest time is the account's: 4 hours unless set.
	askFor(r.bob, r.account, 86400, "Deploy release 4.2", 403)
	if got := len(entries(t, r.store, kinds("access-requested"))); got != 0 {
		t.Fatalf("refused requests recorded %d entries", got)
	}

	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, r.bob, r.account)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 409)
	if mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("a request opened the account")
	}
	asked := entries(t, r.store, kinds("access-requested"))
	if len(asked) != 1 || asked[0].Actor != r.bobID || asked[0].Person != r.bobID || asked[0].Account != r.account || asked[0].Server != r.target.ID ||
		asked[0].Detail["request"] != id || asked[0].Detail["seconds"] != "3600" || asked[0].Detail["reason"] != "Deploy release 4.2" {
		t.Fatalf("recorded %+v", asked)
	}
	q := storedRequest(t, r.store, id)
	if q.State != requestWaiting || q.Person != r.bobID || q.Account != r.account || q.Seconds != 3600 || q.Asked != r.now.Unix() {
		t.Fatalf("stored %+v", q)
	}

	// Approvers and administrators may answer it; the auditor reads it; the
	// person who sent it sees no Requests page.
	for _, c := range []*custodyClient{r.alice, r.carol, r.erin, r.dave} {
		v, seen := viewOf(requestsOf(t, c), id)
		answers := c != r.dave
		if !seen || v.Answer != answers || v.End || v.Running || v.Own || v.State != requestWaiting || v.PersonName != "bob" || v.Username != "deploy" || v.Reaches != 1 ||
			len(v.Servers) != 1 || v.Reason != "Deploy release 4.2" || v.Expires != r.now.Add(requestWait).Unix() {
			t.Fatalf("seen %v: %+v", seen, v)
		}
	}
	if list := requestsOf(t, r.carol); list.Waiting != 1 || list.More != 0 {
		t.Fatalf("the count: %+v", list)
	}
	if list := requestsOf(t, r.dave); list.Waiting != 0 {
		t.Fatal("the auditor is counted as answering")
	}
	r.bob.expect("GET", "/api/requests", "", 403)
	r.erin.expect("POST", "/api/requests/"+id+"/withdraw", "{}", 404)
}

// Approving puts the person on the account until the moment of approval plus
// the time asked; from there the end is ADR 0016's. It is an approver's or
// an administrator's, with a fresh factor, and is recorded with the end.
func TestApprovingPutsThePersonOnForTheTimeAsked(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, r.bob, r.account)
	path := "/api/requests/" + id
	r.bob.expect("POST", path+"/approve", "{}", 403)
	r.dave.expect("POST", path+"/approve", "{}", 403)
	r.carol.expect("POST", "/api/requests/"+strings.Repeat("0", 32)+"/approve", "{}", 404)
	r.carol.expect("POST", "/api/requests/x/approve", "{}", 404)
	r.carol.expect("POST", path+"/frob", "{}", 404)
	r.carol.expect("POST", path, "{}", 404)
	r.carol.expect("GET", path+"/approve", "", 404)
	r.carol.expect("POST", path+"/approve", `{"x":"1"}`, 400)
	r.advance(freshProof)
	r.carol.expect("POST", path+"/approve", "{}", 428)
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed {
		t.Fatal("an approval without a fresh factor put bob on")
	}
	carol, _ := r.signIn("carol")
	approved := r.now
	carol.expect("POST", path+"/approve", "{}", 204)
	term, listed := termOf(t, r.adminLab, r.account, r.bobID)
	if !listed || term.Until != approved.Add(time.Hour).Unix() || term.Blocked {
		t.Fatalf("after approval: listed %v, %+v", listed, term)
	}
	if !mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("the approved account does not open")
	}
	if row, _ := rowFor(rowsOf(t, r.bob), r.account); row.Ask != "" || row.Until != term.Until || row.Trust != "verified" {
		t.Fatalf("the card after approval: %+v", row)
	}
	// Newest first: the end, then the approval, in one transaction.
	said := entries(t, r.store, kinds("request-approved", "access-until"))
	if len(said) != 2 {
		t.Fatalf("recorded %+v", said)
	}
	said[0], said[1] = said[1], said[0]
	for _, e := range said {
		if e.Actor != r.carolID || e.Person != r.bobID || e.Account != r.account || e.PersonName != "bob" {
			t.Fatalf("recorded %+v", e)
		}
	}
	if d := said[0].Detail; said[0].Kind != "request-approved" || d["request"] != id || d["seconds"] != "3600" || d["until"] != strconv.FormatInt(term.Until, 10) {
		t.Fatalf("recorded %+v", said[0])
	}
	if said[1].Kind != "access-until" || said[1].Detail["until"] != strconv.FormatInt(term.Until, 10) {
		t.Fatalf("recorded %+v", said[1])
	}
	carol.expect("POST", path+"/approve", "{}", 409)
	carol.expect("POST", path+"/deny", `{"reason":""}`, 409)
	if v, _ := viewOf(requestsOf(t, carol), id); v.State != requestApproved || !v.Running || !v.End || v.Answer || v.ByName != "carol" || v.Until != term.Until {
		t.Fatalf("the approved request: %+v", v)
	}
	if v, _ := viewOf(requestsOf(t, r.erin), id); v.End || !v.Running {
		t.Fatalf("to another approver: %+v", v)
	}
	// The store itself says it runs until its last second, and not at its
	// end, before anything takes bob off.
	for _, at := range []struct {
		when    int64
		running bool
	}{{term.Until - 1, true}, {term.Until, false}} {
		list, e := r.store.requestsFor(r.carolID, time.Unix(at.when, 0))
		if v, _ := viewOf(list, id); e != nil || v.Running != at.running || v.End != at.running {
			t.Fatalf("at %d: %+v", at.when-term.Until, v)
		}
	}

	// At the end, ADR 0016 takes bob off; he stays on May ask.
	r.advance(time.Hour)
	carol, _ = r.signIn("carol") // the hour outlived her sign-in
	if v, _ := viewOf(requestsOf(t, carol), id); v.Running || v.End {
		t.Fatalf("at its end, before the sweep: %+v", v)
	}
	expire(r.adminLab)
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("the access outlived the time asked")
	}
	if v, _ := viewOf(requestsOf(t, carol), id); v.Running || v.End || v.State != requestApproved {
		t.Fatalf("after its end: %+v", v)
	}
	if got := entries(t, r.store, kinds("access-expired")); len(got) != 1 || got[0].Person != r.bobID {
		t.Fatalf("the end recorded %+v", got)
	}
	a, e := r.store.readServerAccount(r.target.ID, r.account)
	if e != nil || !a.mayAsk(r.bobID) {
		t.Fatal("the end took bob off May ask")
	}
}

// Nobody approves their own request, whatever their role: it goes to the
// others. When nobody else could, the card says so and none is sent.
func TestNobodyApprovesTheirOwnRequest(t *testing.T) {
	r := requestFixture(t)
	r.list(r.account, "ask-grant", r.carolID, 204)
	askFor(r.carol, r.account, 900, "Read the deploy logs", 204)
	id := waitingID(t, r.carol, r.account)
	if v, _ := viewOf(requestsOf(t, r.carol), id); !v.Own || v.Answer {
		t.Fatalf("carol's own request: %+v", v)
	}
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 403)
	r.carol.expect("POST", "/api/requests/"+id+"/deny", `{"reason":""}`, 403)
	r.erin.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	if _, listed := termOf(t, r.adminLab, r.account, r.carolID); !listed {
		t.Fatal("erin's approval did not put carol on")
	}

	// An administrator's own request goes to the approvers.
	r.list(r.account, "ask-grant", r.aliceID, 204)
	askFor(r.alice, r.account, 900, "Check the release", 204)
	id = waitingID(t, r.alice, r.account)
	r.alice.expect("POST", "/api/requests/"+id+"/approve", "{}", 403)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
}

// Each waiting request says who besides the administrators may answer it
// now: the account's named approvers who still can, by name, or any
// approver, and never the person who asked. An answered one says neither.
func TestARequestSaysWhoMayAnswerIt(t *testing.T) {
	r := requestFixture(t)
	r.list(r.account, "ask-grant", r.carolID, 204)
	askFor(r.bob, r.account, 900, "Read the deploy logs", 204)
	bobs := waitingID(t, r.bob, r.account)
	askFor(r.carol, r.account, 900, "Check the release", 204)
	carols := waitingID(t, r.carol, r.account)
	seen := func(id string) requestView {
		t.Helper()
		v, shown := viewOf(requestsOf(t, r.alice), id)
		if !shown {
			t.Fatal("the request is not shown")
		}
		return v
	}
	says := func(id string, to []string, any bool) {
		t.Helper()
		if v := seen(id); !slices.Equal(v.To, to) || v.AnyApprover != any {
			t.Fatalf("request %s says %v/%v, not %v/%v", id, v.To, v.AnyApprover, to, any)
		}
	}
	// None named: any approver. With erin blocked, carol is the only one,
	// so her own request goes to an administrator alone.
	says(bobs, nil, true)
	says(carols, nil, true)
	r.alice.expect("POST", "/api/users/"+r.erinID+"/block", "{}", 204)
	says(bobs, nil, true)
	says(carols, nil, false)
	r.alice.expect("POST", "/api/users/"+r.erinID+"/unblock", "{}", 204)
	// Named: those who still answer, sorted; the person who asked is not.
	r.list(r.account, "approver-grant", r.erinID, 204)
	r.list(r.account, "approver-grant", r.carolID, 204)
	says(bobs, []string{"carol", "erin"}, false)
	says(carols, []string{"erin"}, false)
	r.alice.expect("POST", "/api/users/"+r.erinID+"/block", "{}", 204)
	says(bobs, []string{"carol"}, false)
	says(carols, nil, false)
	r.alice.expect("POST", "/api/requests/"+bobs+"/approve", "{}", 204)
	says(bobs, nil, false)
}

// With one administrator and no approver, nobody but that administrator
// could approve their own request: the card says so, and it cannot be sent.
func TestARequestNobodyElseCouldApproveIsNotSent(t *testing.T) {
	f := adminFixture(t)
	alice := mustLookup(t, f.store, "alice").ID
	account := accountFixture(t, f.l, f.target.ID, "deploy", "Synthetic remote password")
	f.alice.expect("POST", accountPath(f.target.ID, account, "ask-grant"), inputJSON(map[string]string{"person": alice}), 204)
	if row, _ := rowFor(rowsOf(t, f.alice), account); row.Ask != "ask" || !row.Alone {
		t.Fatalf("the card: %+v", row)
	}
	askFor(f.alice, account, 900, "Check the release", 422)
	if got := len(entries(t, f.store, kinds("access-requested"))); got != 0 {
		t.Fatal("a request nobody else could approve was recorded")
	}
	f.person("carol", roleApprover)
	if row, _ := rowFor(rowsOf(t, f.alice), account); row.Alone {
		t.Fatal("the card stays alone with an approver")
	}
	askFor(f.alice, account, 900, "Check the release", 204)
}

// An account that names its approvers is answered by them and by
// administrators alone. Only approvers are named, and only by an
// administrator with a fresh factor; each change is recorded once.
func TestNamedApproversAloneAnswerTheirAccounts(t *testing.T) {
	r := requestFixture(t)
	for _, c := range []*custodyClient{r.bob, r.carol, r.dave} {
		c.expect("POST", accountPath(r.target.ID, r.account, "approver-grant"), inputJSON(map[string]string{"person": r.erinID}), 403)
	}
	r.list(r.account, "approver-grant", r.bobID, 403)
	r.list(r.account, "approver-grant", r.daveID, 403)
	r.list(r.account, "approver-grant", strings.Repeat("0", 32), 404)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "approver-grant"), `{"person":"x"}`, 400)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "approver-grant"), `{}`, 400)
	r.advance(freshProof)
	r.list(r.account, "approver-grant", r.erinID, 428)
	r.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": r.codes[0]}), 204)
	r.list(r.account, "approver-grant", r.erinID, 204)
	r.list(r.account, "approver-grant", r.erinID, 204)
	named := entries(t, r.store, kinds("approver-added"))
	if len(named) != 1 || named[0].Actor != r.aliceID || named[0].Person != r.erinID || named[0].Account != r.account {
		t.Fatalf("recorded %+v", named)
	}

	carol, _ := r.signIn("carol")
	erin, _ := r.signIn("erin")
	bob, _ := r.signIn("bob")
	askFor(bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, bob, r.account)
	if _, seen := viewOf(requestsOf(t, carol), id); seen {
		t.Fatal("an approver not named sees the request")
	}
	carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 403)
	if v, _ := viewOf(requestsOf(t, erin), id); !v.Answer {
		t.Fatal("the named approver may not answer")
	}
	if v, _ := viewOf(requestsOf(t, r.alice), id); !v.Answer {
		t.Fatal("an administrator may not answer")
	}

	// Erin stops being an approver: she leaves the list, and her account's
	// requests go back to every approver.
	r.alice.expect("POST", "/api/users/"+r.erinID+"/role", `{"role":"user"}`, 204)
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || len(a.Approvers) != 0 {
		t.Fatal("a former approver is still named")
	}
	if v, _ := viewOf(requestsOf(t, carol), id); !v.Answer {
		t.Fatal("the request did not go back to every approver")
	}
	carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
}

// May ask and the longest time are an administrator's, with a fresh factor,
// recorded once per change; auditors cannot ask, so they are not listed.
func TestTheListsAndTheLongestTimeAreAnAdministrators(t *testing.T) {
	r := requestFixture(t)
	for _, c := range []*custodyClient{r.bob, r.carol, r.dave} {
		c.expect("POST", accountPath(r.target.ID, r.account, "ask-grant"), inputJSON(map[string]string{"person": r.erinID}), 403)
		c.expect("POST", accountPath(r.target.ID, r.account, "longest"), `{"seconds":"3600"}`, 403)
	}
	r.list(r.account, "ask-grant", r.daveID, 403)
	r.list(r.account, "ask-grant", strings.Repeat("0", 32), 404)
	r.list(r.account, "ask-grant", r.bobID, 204)
	r.alice.expect("POST", "/api/accounts/"+r.account+"/ask-grant", inputJSON(map[string]string{"person": r.erinID}), 204)
	r.list(r.account, "ask-revoke", r.erinID, 204)
	r.list(r.account, "ask-revoke", r.erinID, 204)
	if got := entries(t, r.store, kinds("may-ask-added", "may-ask-removed")); len(got) != 3 || got[0].Kind != "may-ask-removed" || got[1].Person != r.erinID || got[2].Person != r.bobID {
		t.Fatalf("recorded %+v", got)
	}

	for _, body := range []string{`{}`, `{"seconds":"7200"}`, `{"seconds":"abc"}`, `{"seconds":"03600"}`, `{"seconds":3600}`, `{"seconds":"3600","x":"1"}`} {
		r.alice.expect("POST", accountPath(r.target.ID, r.account, "longest"), body, 400)
	}
	r.advance(freshProof)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "longest"), `{"seconds":"86400"}`, 428)
	r.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": r.codes[0]}), 204)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "longest"), `{"seconds":"86400"}`, 204)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "longest"), `{"seconds":"86400"}`, 204)
	if got := entries(t, r.store, kinds("longest-changed")); len(got) != 1 || got[0].Detail["seconds"] != "86400" || got[0].Actor != r.aliceID {
		t.Fatalf("recorded %+v", got)
	}
	bob, _ := r.signIn("bob")
	if row, _ := rowFor(rowsOf(t, bob), r.account); row.Longest != 86400 {
		t.Fatalf("the card's longest time: %+v", row)
	}
	askFor(bob, r.account, 86400, "Migrate the database", 204)
	askFor(bob, r.account, 604800, "Migrate the database", 403)
	askFor(bob, r.account, 3600, "Migrate the database", 409)

	// Both lists and the time show on the account, to administrators and
	// auditors alike.
	var data struct{ Accounts []accountView }
	for _, c := range []*custodyClient{r.alice, r.dave} {
		if json.Unmarshal(c.expect("GET", "/api/servers", "", 200).Body.Bytes(), &data) != nil {
			t.Fatal("the servers did not read")
		}
		i := slices.IndexFunc(data.Accounts, func(a accountView) bool { return a.ID == r.account })
		if i < 0 || !slices.Equal(data.Accounts[i].MayAsk, []string{r.bobID}) || len(data.Accounts[i].Approvers) != 0 || data.Accounts[i].Longest != 86400 {
			t.Fatalf("the account shows %+v", data.Accounts)
		}
	}
}

// Someone on an account's May ask reaches it only through a request approved
// for it, until that request's end (ADR 0019). An administrator cannot put
// them on directly, give that access a later end or none, or unblock them
// with no end; nor put someone who is on the account on May ask. Each
// refusal changes and records nothing. Access a store from before the rule
// holds is shown beside the rule, to administrators and auditors, until it
// is taken off.
func TestMayAskIsTheOnlyWayInForItsPeople(t *testing.T) {
	r := requestFixture(t) // bob is on May ask
	// Standing follows May ask, which is kept sorted by ID.
	shown := func(want ...string) {
		t.Helper()
		for _, c := range []*custodyClient{r.alice, r.dave} {
			var data struct{ Accounts []accountView }
			if json.Unmarshal(c.expect("GET", "/api/servers", "", 200).Body.Bytes(), &data) != nil {
				t.Fatal("the servers did not read")
			}
			i := slices.IndexFunc(data.Accounts, func(a accountView) bool { return a.ID == r.account })
			if i < 0 || data.Accounts[i].Standing == nil || !slices.Equal(data.Accounts[i].Standing, slices.Sorted(slices.Values(want))) {
				t.Fatalf("shown beside the rule, want %v: %+v", want, data.Accounts)
			}
		}
	}
	refused := func(action string, body map[string]string) {
		t.Helper()
		before := len(entries(t, r.store, activityFilter{}))
		r.alice.expect("POST", accountPath(r.target.ID, r.account, action), inputJSON(body), 409)
		if len(entries(t, r.store, activityFilter{})) != before {
			t.Fatalf("a refused %s was recorded", action)
		}
	}
	at := func(d time.Duration) string { return strconv.FormatInt(r.now.Add(d).Unix(), 10) }
	shown()

	// Not put on directly while on May ask.
	refused("grant", map[string]string{"person": r.bobID})
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("bob was put on beside May ask")
	}

	// Access a request gave ends at its end or sooner, never later.
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	end := storedRequest(t, r.store, id).Until
	shown()
	refused("until", map[string]string{"person": r.bobID, "until": strconv.FormatInt(end+60, 10)})
	refused("until", map[string]string{"person": r.bobID, "until": ""})
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Until != end {
		t.Fatalf("the end moved: %+v", term)
	}
	r.list(r.account, "block", r.bobID, 204)
	r.list(r.account, "unblock", r.bobID, 204) // the end it had still holds
	sooner := end - 600
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "until"), inputJSON(map[string]string{"person": r.bobID, "until": strconv.FormatInt(sooner, 10)}), 204)
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Until != sooner {
		t.Fatalf("the sooner end: %+v", term)
	}
	shown() // still the request's access, ending sooner
	r.list(r.account, "revoke", r.bobID, 204)

	// Someone on the account is not put on May ask.
	r.list(r.account, "grant", r.carolID, 204)
	refused("ask-grant", map[string]string{"person": r.carolID})
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || slices.Contains(a.MayAsk, r.carolID) {
		t.Fatal("carol was put on May ask beside her access")
	}
	r.list(r.account, "revoke", r.carolID, 204)
	r.list(r.account, "ask-grant", r.carolID, 204)

	// Access from before the rule: shown, refused more, and gone once taken
	// off. Taking someone off May ask leaves the access, and it is no longer
	// shown beside a rule they are not in.
	standingBeside(t, r.adminLab, r.account, r.bobID)
	standingBeside(t, r.adminLab, r.account, r.carolID)
	shown(r.bobID, r.carolID)
	r.list(r.account, "block", r.bobID, 204)
	refused("unblock", map[string]string{"person": r.bobID})
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "until"), inputJSON(map[string]string{"person": r.carolID, "until": at(time.Hour)}), 204)
	refused("until", map[string]string{"person": r.carolID, "until": at(2 * time.Hour)})
	shown(r.bobID, r.carolID) // an end set by hand is not a request's
	r.list(r.account, "revoke", r.bobID, 204)
	shown(r.carolID)
	r.list(r.account, "ask-revoke", r.carolID, 204)
	shown()
	if _, listed := termOf(t, r.adminLab, r.account, r.carolID); !listed {
		t.Fatal("taking carol off May ask took her access")
	}
}

// A denial says its reason on the card for a day; a request can be
// withdrawn by its asker alone; one nobody answers expires after a day, and
// one settled leaves after 30 days. Activity keeps them all.
func TestDenyingWithdrawingAndExpiring(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, r.bob, r.account)
	for _, body := range []string{`{}`, `{"reason":"no"}`, `{"reason":"No\u0007"}`, `{"reason":" No thanks"}`, `{"reason":"No","x":"1"}`} {
		r.carol.expect("POST", "/api/requests/"+id+"/deny", body, 400)
	}
	r.carol.expect("POST", "/api/requests/"+id+"/deny", `{"reason":"Not this week"}`, 204)
	r.advance(time.Second)
	if row, _ := rowFor(rowsOf(t, r.bob), r.account); row.Ask != "ask" || row.Denied != "Not this week" {
		t.Fatalf("the card after a denial: %+v", row)
	}
	if got := entries(t, r.store, kinds("request-denied")); len(got) != 1 || got[0].Actor != r.carolID || got[0].Person != r.bobID || got[0].Detail["reason"] != "Not this week" {
		t.Fatalf("recorded %+v", got)
	}
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed {
		t.Fatal("a denial put bob on")
	}

	askFor(r.bob, r.account, 3600, "Deploy release 4.2, again", 204)
	id = waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+id+"/withdraw", "{}", 404)
	r.bob.expect("POST", "/api/requests/"+id+"/withdraw", `{"x":"1"}`, 400)
	r.bob.expect("POST", "/api/requests/"+id+"/withdraw", "{}", 204)
	r.advance(time.Second)
	r.bob.expect("POST", "/api/requests/"+id+"/withdraw", "{}", 409)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 409)
	if row, _ := rowFor(rowsOf(t, r.bob), r.account); row.Ask != "ask" || row.Denied != "" {
		t.Fatalf("the card after withdrawing: %+v", row)
	}
	if got := entries(t, r.store, kinds("request-withdrawn")); len(got) != 1 || got[0].Actor != r.bobID || got[0].Detail["request"] != id {
		t.Fatalf("recorded %+v", got)
	}

	askFor(r.bob, r.account, 3600, "Deploy release 4.2, third", 204)
	id = waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+id+"/deny", `{"reason":""}`, 204)
	if row, _ := rowFor(rowsOf(t, r.bob), r.account); row.Denied != "-" {
		t.Fatalf("a denial without a reason: %+v", row)
	}

	askFor(r.bob, r.account, 3600, "Deploy release 4.2, fourth", 204)
	id = waitingID(t, r.bob, r.account)
	r.advance(requestWait - time.Second)
	sweep(r.adminLab)
	if storedRequest(t, r.store, id).State != requestWaiting {
		t.Fatal("a request expired early")
	}
	r.advance(time.Second)
	sweep(r.adminLab)
	if q := storedRequest(t, r.store, id); q.State != requestExpired || q.Answered != r.now.Unix() {
		t.Fatalf("after its wait: %+v", q)
	}
	expired := entries(t, r.store, kinds("request-expired"))
	if len(expired) != 1 || expired[0].Actor != "" || expired[0].Person != r.bobID || expired[0].Account != r.account || expired[0].Detail["why"] != "" {
		t.Fatalf("recorded %+v", expired)
	}
	bob, _ := r.signIn("bob")
	if row, _ := rowFor(rowsOf(t, bob), r.account); row.Ask != "ask" || row.Denied != "" {
		t.Fatalf("the card a day on: %+v", row)
	}

	r.advance(requestKeep)
	sweep(r.adminLab)
	if list, e := r.store.listRequests(); e != nil || len(list) != 0 {
		t.Fatalf("settled requests stayed: %d, %v", len(list), e)
	}
	if got := len(entries(t, r.store, kinds("access-requested"))); got != 4 {
		t.Fatalf("Activity keeps %d requests", got)
	}
}

// Approved, ended, asked again and denied, all in one second: the card
// shows the denial, since that request was asked after the other.
func TestADenialInTheSecondOfAnEarlierApprovalShows(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	first := waitingID(t, r.bob, r.account)
	r.advance(time.Second)
	r.carol.expect("POST", "/api/requests/"+first+"/approve", "{}", 204)
	r.carol.expect("POST", "/api/requests/"+first+"/end", "{}", 204)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2, again", 204)
	again := waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+again+"/deny", `{"reason":"Not this week"}`, 204)
	if a, b := storedRequest(t, r.store, first), storedRequest(t, r.store, again); a.Answered != b.Answered || a.Asked >= b.Asked {
		t.Fatalf("not the same second: %+v %+v", a, b)
	}
	if row, _ := rowFor(rowsOf(t, r.bob), r.account); row.Ask != "ask" || row.Denied != "Not this week" {
		t.Fatalf("the card after a denial in the same second: %+v", row)
	}
}

// A request that no longer applies when answered closes, recorded with no
// actor: here its asker became an auditor, who reaches no server.
func TestARequestThatNoLongerAppliesCloses(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, r.bob, r.account)
	r.list(r.account, "ask-revoke", r.bobID, 204)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 409)
	q := storedRequest(t, r.store, id)
	if q.State != requestExpired || q.By != "" {
		t.Fatalf("stored %+v", q)
	}
	if v, _ := viewOf(requestsOf(t, r.carol), id); !v.Lapsed || v.Answer {
		t.Fatalf("shown %+v", v)
	}
	lapsed := entries(t, r.store, kinds("request-expired"))
	if len(lapsed) != 1 || lapsed[0].Actor != "" || lapsed[0].Detail["why"] != "lapsed" || lapsed[0].Person != r.bobID {
		t.Fatalf("recorded %+v", lapsed)
	}
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed {
		t.Fatal("a request that no longer applied put bob on")
	}

	// An administrator cannot put someone on May ask on the account directly.
	// Nor is a request approved for someone on it already, as a store from
	// before that rule could hold: not on top of that access.
	r.list(r.account, "ask-grant", r.bobID, 204)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id = waitingID(t, r.bob, r.account)
	r.list(r.account, "grant", r.bobID, 409)
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed {
		t.Fatal("bob was put on beside May ask")
	}
	standingBeside(t, r.adminLab, r.account, r.bobID)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 409)
	if q := storedRequest(t, r.store, id); q.State != requestExpired || q.By != "" || q.Until != 0 {
		t.Fatalf("stored %+v", q)
	}
	if term, listed := termOf(t, r.adminLab, r.account, r.bobID); !listed || term.Until != 0 {
		t.Fatalf("bob's standing access changed: %+v", term)
	}
	r.list(r.account, "revoke", r.bobID, 204)

	// A request that still applies stays open after a refused answer.
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id = waitingID(t, r.bob, r.account)
	r.dave.expect("POST", "/api/requests/"+id+"/approve", "{}", 403)
	if storedRequest(t, r.store, id).State != requestWaiting {
		t.Fatal("a refused answer closed the request")
	}
}

// The store checks who answers on its own, whatever the gateway in front of
// it let through: a user, an auditor and the asker are refused, and the
// request still waits for someone who may answer it.
func TestTheStoreRefusesAnswersItself(t *testing.T) {
	r := requestFixture(t)
	r.list(r.account, "ask-grant", r.carolID, 204)
	askFor(r.carol, r.account, 900, "Read the deploy logs", 204)
	id := waitingID(t, r.carol, r.account)
	for _, actor := range []string{r.bobID, r.daveID, r.carolID} {
		for _, approve := range []bool{true, false} {
			if e := r.store.answerRequest(actor, id, approve, "", r.now); e != errRefused {
				t.Fatalf("an answer by %s (approve %v): %v", actor, approve, e)
			}
		}
	}
	if q := storedRequest(t, r.store, id); q.State != requestWaiting || q.By != "" {
		t.Fatalf("a refused answer changed the request: %+v", q)
	}
	if r.store.answerRequest(r.erinID, id, true, "", r.now) != nil {
		t.Fatal("the store refused an approver's answer")
	}
	if q := storedRequest(t, r.store, id); q.State != requestApproved || q.By != r.erinID {
		t.Fatalf("stored %+v", q)
	}
}

// End now is the approver's own: it takes the person off at once and ends
// their sessions through the account, recorded. Nobody else ends it, and
// access changed meanwhile is not theirs to end.
func TestEndNowIsTheApproversOwn(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	// Everyone who sees it sees it running; only carol may end it.
	running := func(want bool) {
		t.Helper()
		for _, c := range []*custodyClient{r.alice, r.carol, r.erin, r.dave} {
			if v, _ := viewOf(requestsOf(t, c), id); v.Running != want || v.End != (want && c == r.carol) {
				t.Fatalf("running %v: %+v", want, v)
			}
		}
	}
	running(true)
	lease, raw, ctx, started := openLive(t, r.l, r.bob, r.account, "terminal")
	defer closeLive(r.l, lease, raw, ctx, started)
	// Users and auditors end nothing; to another approver or an
	// administrator, carol's approval is not there to end.
	for _, c := range []*custodyClient{r.bob, r.dave} {
		c.expect("POST", "/api/requests/"+id+"/end", "{}", 403)
	}
	for _, c := range []*custodyClient{r.erin, r.alice} {
		c.expect("POST", "/api/requests/"+id+"/end", "{}", 404)
	}
	if ctx.Err() != nil {
		t.Fatal("a refused end ended the session")
	}
	r.carol.expect("POST", "/api/requests/"+id+"/end", `{"x":"1"}`, 400)
	r.carol.expect("POST", "/api/requests/"+id+"/end", "{}", 204)
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("ending the access left its session open")
	}
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("End now left bob on")
	}
	if got := entries(t, r.store, kinds("request-ended")); len(got) != 1 || got[0].Actor != r.carolID || got[0].Person != r.bobID || got[0].Detail["request"] != id {
		t.Fatalf("recorded %+v", got)
	}
	r.carol.expect("POST", "/api/requests/"+id+"/end", "{}", 404)
	ended := storedRequest(t, r.store, id)
	if ended.State != requestEnded || ended.EndedBy != r.carolID {
		t.Fatalf("stored %+v", ended)
	}
	running(false)
	// Put on again by hand with the very end it had, once off May ask, bob's
	// access is not the ended request's.
	r.list(r.account, "ask-revoke", r.bobID, 204)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "grant"), inputJSON(map[string]string{"person": r.bobID}), 204)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "until"), inputJSON(map[string]string{"person": r.bobID, "until": strconv.FormatInt(ended.Until, 10)}), 204)
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Until != ended.Until {
		t.Fatalf("the hand-set end: %+v", term)
	}
	running(false)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "revoke"), inputJSON(map[string]string{"person": r.bobID}), 204)
	r.list(r.account, "ask-grant", r.bobID, 204)

	// Access an administrator changed since is not the approval's to end: an
	// earlier end, the one change it may take while bob is on May ask.
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id = waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	running(true)
	sooner := storedRequest(t, r.store, id).Until - 600
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "until"), inputJSON(map[string]string{"person": r.bobID, "until": strconv.FormatInt(sooner, 10)}), 204)
	running(false)
	r.carol.expect("POST", "/api/requests/"+id+"/end", "{}", 409)
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); !listed {
		t.Fatal("End now took off access it did not give")
	}

	// Taken off by an administrator, it no longer runs either.
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "revoke"), inputJSON(map[string]string{"person": r.bobID}), 204)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id = waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	running(true)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "revoke"), inputJSON(map[string]string{"person": r.bobID}), 204)
	running(false)
}

// One request waits per account, eight per person, and twenty go out per
// person in an hour, counted whether or not each is accepted.
func TestAskingHasItsLimits(t *testing.T) {
	r := requestFixture(t)
	accounts := []string{r.account}
	for i := 1; i <= maxOpenRequests; i++ {
		account := accountFixture(t, r.l, r.target.ID, fmt.Sprintf("deploy%d", i), "Synthetic remote password")
		r.list(account, "ask-grant", r.bobID, 204)
		accounts = append(accounts, account)
	}
	for _, account := range accounts[:maxOpenRequests] {
		askFor(r.bob, account, 900, "Rotate the logs", 204)
	}
	askFor(r.bob, accounts[maxOpenRequests], 900, "Rotate the logs", 429)
	id := waitingID(t, r.bob, accounts[0])
	r.bob.expect("POST", "/api/requests/"+id+"/withdraw", "{}", 204)
	askFor(r.bob, accounts[maxOpenRequests], 900, "Rotate the logs", 204)
	for sent := maxOpenRequests + 2; sent < requestAsks; sent++ {
		askFor(r.bob, accounts[1], 900, "Rotate the logs", 409)
	}
	askFor(r.bob, accounts[0], 900, "Rotate the logs", 429)
	if got := len(entries(t, r.store, kinds("access-requested"))); got != maxOpenRequests+1 {
		t.Fatalf("%d requests recorded", got)
	}
	r.advance(requestAskWindow)
	bob, _ := r.signIn("bob")
	bob.expect("POST", "/api/requests/"+waitingID(t, bob, accounts[1])+"/withdraw", "{}", 204)
	askFor(bob, accounts[0], 900, "Rotate the logs", 204)
}

// The Approver role is given and taken like the others. An approver connects
// like a user, through the accounts they are on, and is the only role
// besides administrators who answers.
func TestTheApproverRoleIsAUserWhoAnswers(t *testing.T) {
	r := requestFixture(t)
	invite(t, r.alice, "frank", "approver", 200)
	if _, people := listUsers(t, r.alice); people["frank"].Role != "approver" || people["carol"].Role != "approver" {
		t.Fatalf("the roles: %+v", people)
	}
	if roleOf(t, r.carol) != "approver" {
		t.Fatal("carol's session does not say approver")
	}
	r.list(r.account, "grant", r.carolID, 204)
	grantFixture(t, r.carol, r.account)
	requestsOf(t, r.carol)

	r.list(r.account, "approver-grant", r.carolID, 204)
	r.alice.expect("POST", "/api/users/"+r.carolID+"/role", `{"role":"user"}`, 204)
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || len(a.Approvers) != 0 || !slices.Contains(a.People, r.carolID) {
		t.Fatal("the role change did not take carol off Approvers alone")
	}
	if got := len(entries(t, r.store, kinds("approver-removed"))); got != 0 {
		t.Fatal("the role change recorded a list change of its own")
	}
	carol, _ := r.signIn("carol")
	carol.expect("GET", "/api/requests", "", 403)
	r.alice.expect("POST", "/api/users/"+r.carolID+"/role", `{"role":"approver"}`, 204)
	r.advance(time.Minute) // a code works once
	carol, _ = r.signIn("carol")
	requestsOf(t, carol)

	// Deleting a person takes them off May ask and Approvers.
	r.list(r.account, "approver-grant", r.erinID, 204)
	r.list(r.account, "ask-grant", r.erinID, 204)
	r.alice.expect("DELETE", "/api/users/"+r.erinID, "{}", 204)
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || a.mayAsk(r.erinID) || slices.Contains(a.Approvers, r.erinID) {
		t.Fatal("a deleted person stayed on a list")
	}
}

// Every change to a request needs the CSRF header, as every change does.
func TestRequestsNeedTheCSRFHeader(t *testing.T) {
	r := requestFixture(t)
	csrf := r.bob.csrf
	r.bob.csrf = "x"
	askFor(r.bob, r.account, 900, "Rotate the logs", 403)
	r.bob.csrf = csrf
	askFor(r.bob, r.account, 900, "Rotate the logs", 204)
	id := waitingID(t, r.bob, r.account)
	r.carol.csrf, csrf = "", r.carol.csrf
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 403)
	r.carol.csrf = csrf
	if storedRequest(t, r.store, id).State != requestWaiting {
		t.Fatal("a request without the header changed it")
	}
}

// The store checks a request's shape itself: each state with the fields it
// has, a reason of one clean line, and a time among the choices.
func TestTheStoreChecksRequestsItself(t *testing.T) {
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	ok := accessRequest{ID: a, Account: b, Person: c, Seconds: 3600, Reason: "Deploy", Asked: 1000, State: requestWaiting}
	approved := ok
	approved.State, approved.By, approved.Answered, approved.Until = requestApproved, a, 1100, 4700
	for name, q := range map[string]accessRequest{"waiting": ok, "approved": approved} {
		if !q.valid() {
			t.Fatalf("a good %s request is refused", name)
		}
	}
	bad := map[string]func(*accessRequest){
		"time":          func(q *accessRequest) { q.Seconds = 7200 },
		"reason":        func(q *accessRequest) { q.Reason = "no" },
		"control":       func(q *accessRequest) { q.Reason = "Deploy\x7f" },
		"state":         func(q *accessRequest) { q.State = "maybe" },
		"waiting by":    func(q *accessRequest) { q.By = a },
		"approved self": func(q *accessRequest) { *q = approved; q.By = c },
		"approved end":  func(q *accessRequest) { *q = approved; q.Until++ },
		"approved note": func(q *accessRequest) { *q = approved; q.Note = "Fine" },
		"denied until":  func(q *accessRequest) { *q = approved; q.State = requestDenied },
		"withdrawn by":  func(q *accessRequest) { q.State, q.By, q.Answered = requestWithdrawn, a, 1100 },
		"expired by":    func(q *accessRequest) { q.State, q.By, q.Answered = requestExpired, a, 1100 },
		"ended late":    func(q *accessRequest) { *q = approved; q.State, q.EndedBy, q.Ended = requestEnded, a, 4700 },
		"answered past": func(q *accessRequest) { *q = approved; q.Answered, q.Until = 900, 4500 },
		"id":            func(q *accessRequest) { q.ID = "x" },
	}
	for name, change := range bad {
		q := ok
		change(&q)
		if q.valid() {
			t.Fatalf("a request with a bad %s is accepted", name)
		}
	}
	for _, text := range []string{"ab", " abc", "abc ", "a\nbc", "a\u00adbc", "a\ufeffbc", strings.Repeat("é", 201), "ab\xff"} {
		if reasonText(text) {
			t.Fatalf("%q is taken as a reason", text)
		}
	}
	for _, text := range []string{"abc", strings.Repeat("é", 200), "Deploy “4.2” – now"} {
		if !reasonText(text) {
			t.Fatalf("%q is refused as a reason", text)
		}
	}

	// An account's lists: IDs, each once, in order, within their limits.
	list := func(n int) []string {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("%032x", i+1)
		}
		return ids
	}
	for name, account := range map[string]serverAccount{
		"may ask":   {MayAsk: list(maxAccountAskers + 1)},
		"approvers": {Approvers: list(maxApprovers + 1)},
		"order":     {MayAsk: []string{b, a}},
		"twice":     {Approvers: []string{a, a}},
		"id":        {MayAsk: []string{"x"}},
		"longest":   {Longest: 7200},
	} {
		if account.listsValid() {
			t.Fatalf("an account with bad %s is accepted", name)
		}
	}
	if !(serverAccount{MayAsk: list(maxAccountAskers), Approvers: list(maxApprovers), Longest: 604800}).listsValid() {
		t.Fatal("full lists are refused")
	}
}

// A stored request that does not read stops the list, the page and a
// backup's check, rather than being skipped.
func TestAStoredBadRequestIsRefused(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 900, "Rotate the logs", 204)
	id := waitingID(t, r.bob, r.account)
	verify := func() error { return r.store.view(func(tx *bolt.Tx) error { _, e := r.store.verifyAll(tx); return e }) }
	if verify() != nil {
		t.Fatal("a good request fails the check")
	}
	if r.store.update(func(tx *bolt.Tx) error {
		q, revision, e := r.store.readRequest(tx, id)
		if e != nil {
			return e
		}
		q.By = r.carolID // a waiting request answered by nobody
		plain, _ := json.Marshal(q)
		sealed, e := r.store.seal(tx, "access-request", id, id, revision+1, plain)
		if e != nil {
			return e
		}
		return tx.Bucket(requestBucket).Put([]byte(id), sealed)
	}) != nil {
		t.Fatal("fixture write failed")
	}
	if _, e := r.store.listRequests(); e == nil {
		t.Fatal("a bad request read")
	}
	r.carol.expect("GET", "/api/requests", "", 503)
	if verify() == nil {
		t.Fatal("a bad request passed the backup's check")
	}
}
