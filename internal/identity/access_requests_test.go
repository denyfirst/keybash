package identity

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
)

// requestLab is an administrator (alice), a user (bob), two approvers (carol
// and erin) and an auditor (dave), with an account on the server that bob
// alone is on, needing approval (ADR 0019).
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
	r.onNeedingApproval(r.account, r.bobID, 204)
	return r
}

// onNeedingApproval is alice putting person on account, needing approval.
func (r *requestLab) onNeedingApproval(account, person string, status int) {
	r.t.Helper()
	r.alice.expect("POST", accountPath(r.target.ID, account, "grant"), inputJSON(map[string]string{"person": person, "needs_approval": "yes"}), status)
}

// list is alice changing one of an account's lists for one person.
func (r *requestLab) list(account, action, person string, status int) {
	r.t.Helper()
	r.alice.expect("POST", accountPath(r.target.ID, account, action), inputJSON(map[string]string{"person": person}), status)
}

// keptBefore writes account as a record from before Needs approval kept it
// (ADR 0019): its people and terms as given, and May ask as its own list,
// under its old name. Written raw, as an older Keybash or a backup of then
// left it, without the checks a write makes now. The gateway then reads its
// accounts again, and says whether they read.
func keptBefore(t *testing.T, f *adminLab, account string, people, mayAsk []string, terms []accessTerm) error {
	t.Helper()
	if f.store.update(func(tx *bolt.Tx) error {
		a, revision, e := f.store.serverAccount(tx, account)
		if e != nil {
			return e
		}
		a.People, a.Terms, a.NeedsApproval, a.OldMayAsk = people, terms, nil, mayAsk
		plain, e := json.Marshal(a)
		if e != nil {
			return e
		}
		sealed, e := f.store.seal(tx, "server-account-v2", account, account, revision+1, plain)
		if e != nil {
			return e
		}
		return tx.Bucket(serverAccountBucket).Put([]byte(account), sealed)
	}) != nil {
		t.Fatal("fixture write failed")
	}
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	return f.l.reloadServersLocked()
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

// Needing approval shows the account's server with Ask for access and opens
// nothing. Sending a request gives nothing either: it waits, recorded, for
// someone else to answer it, and only its asker sees it on their card.
func TestAskingGivesNothingAndWaitsForAnApprover(t *testing.T) {
	r := requestFixture(t)
	row, shown := rowFor(rowsOf(t, r.bob), r.account)
	if !shown || row.Ask != "ask" || row.Longest != defaultLongest || row.Reaches != 1 || row.Request != "" || row.Denied != "" || row.Alone || row.Files != "" || row.Until != 0 || row.Blocked {
		t.Fatalf("the card: %+v", row)
	}
	if mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("needing approval opened the account")
	}
	r.bob.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": r.account}), 401)
	if _, shown := rowFor(rowsOf(t, r.erin), r.account); shown {
		t.Fatal("someone not on the account sees it")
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
		with("reason", "Deploy\u200bnow"), with("reason", "Deploy \ufffd"), with("reason", "Deploy\u202enow"), with("reason", "Deploy\u00adnow"), with("reason", "Deploy\u3164now"), with("reason", "Deploy\U000E0041now")} {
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

// Approving opens a time on the account from the moment of approval for the
// time asked; it puts nobody on. It is an approver's or an administrator's,
// with a fresh factor, and is recorded with its end. When the time is up,
// the person stays on the account and asks again.
// The end of an approved time ends a session opened through it within a
// second of the expirer, and leaves the person on the account (ADR 0019).
func TestTheEndOfAnApprovedTimeEndsItsSessions(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 900, "Read one log line", 204)
	r.carol.expect("POST", "/api/requests/"+waitingID(t, r.bob, r.account)+"/approve", "{}", 204)
	r.advance(15*time.Minute - time.Second)
	bob, _ := r.signIn("bob") // the idle limit outlived his sign-in
	lease, raw, ctx, started := openLive(t, r.l, bob, r.account, "terminal")
	defer closeLive(r.l, lease, raw, ctx, started)
	r.advance(time.Second)
	expire(r.adminLab)
	endedWith(t, ctx, terminalweb.ReasonAccessEnded)
	if term, listed := termOf(t, r.adminLab, r.account, r.bobID); !listed || term.Open != 0 || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatalf("after the time: listed %v, %+v", listed, term)
	}
}

func TestApprovingOpensTheTimeAsked(t *testing.T) {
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
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Open != 0 || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("an approval without a fresh factor opened the account")
	}
	carol, _ := r.signIn("carol")
	approved := r.now
	carol.expect("POST", path+"/approve", "{}", 204)
	term, listed := termOf(t, r.adminLab, r.account, r.bobID)
	if !listed || term.Open != approved.Add(time.Hour).Unix() || term.Until != 0 || term.Blocked {
		t.Fatalf("after approval: listed %v, %+v", listed, term)
	}
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || !slices.Equal(a.People, []string{r.bobID}) || !a.needsApproval(r.bobID) {
		t.Fatal("approving changed who is on the account, or their mark")
	}
	if !mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("the approved account does not open")
	}
	if row, _ := rowFor(rowsOf(t, r.bob), r.account); row.Ask != "" || row.Until != term.Open || row.Trust != "verified" {
		t.Fatalf("the card after approval: %+v", row)
	}
	// One entry, with the end of the time it gave.
	said := entries(t, r.store, kinds("request-approved", "access-until"))
	if len(said) != 1 || said[0].Kind != "request-approved" || said[0].Actor != r.carolID || said[0].Person != r.bobID || said[0].Account != r.account || said[0].PersonName != "bob" {
		t.Fatalf("recorded %+v", said)
	}
	if d := said[0].Detail; d["request"] != id || d["seconds"] != "3600" || d["until"] != strconv.FormatInt(term.Open, 10) {
		t.Fatalf("recorded %+v", said[0])
	}
	carol.expect("POST", path+"/approve", "{}", 409)
	carol.expect("POST", path+"/deny", `{"reason":""}`, 409)
	askFor(r.bob, r.account, 3600, "Deploy release 4.3", 403) // nothing to ask while the time runs
	if v, _ := viewOf(requestsOf(t, carol), id); v.State != requestApproved || !v.Running || !v.End || v.Answer || v.ByName != "carol" || v.Until != term.Open {
		t.Fatalf("the approved request: %+v", v)
	}
	if v, _ := viewOf(requestsOf(t, r.erin), id); v.End || !v.Running {
		t.Fatalf("to another approver: %+v", v)
	}
	// The store itself says it runs until its last second, and not at its
	// end, before anything closes it.
	for _, at := range []struct {
		when    int64
		running bool
	}{{term.Open - 1, true}, {term.Open, false}} {
		list, e := r.store.requestsFor(r.carolID, time.Unix(at.when, 0))
		if v, _ := viewOf(list, id); e != nil || v.Running != at.running || v.End != at.running {
			t.Fatalf("at %d: %+v", at.when-term.Open, v)
		}
	}
	if untilFirst(r.adminLab) != term.Open {
		t.Fatalf("the expirer waits for %d, not the approved time's end", untilFirst(r.adminLab))
	}

	// At the end the time closes, recorded with no actor. Bob stays on the
	// account, needing approval, and his card asks again.
	r.advance(time.Hour)
	carol, _ = r.signIn("carol") // the hour outlived her sign-in
	if v, _ := viewOf(requestsOf(t, carol), id); v.Running || v.End {
		t.Fatalf("at its end, before the sweep: %+v", v)
	}
	if mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("the access outlived the time asked, before the sweep")
	}
	expire(r.adminLab)
	if term, listed := termOf(t, r.adminLab, r.account, r.bobID); !listed || term.Open != 0 || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatalf("after the time asked: listed %v, %+v", listed, term)
	}
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || !a.needsApproval(r.bobID) {
		t.Fatal("the end took bob's mark")
	}
	// Its access over, it has left Requests; Activity keeps it.
	if v, seen := viewOf(requestsOf(t, carol), id); seen {
		t.Fatalf("after its end: %+v", v)
	}
	if got := entries(t, r.store, kinds("approved-time-ended", "access-expired")); len(got) != 1 || got[0].Kind != "approved-time-ended" || got[0].Actor != "" ||
		got[0].Person != r.bobID || got[0].Account != r.account || got[0].Detail["until"] != strconv.FormatInt(term.Open, 10) {
		t.Fatalf("the end recorded %+v", got)
	}
	if untilFirst(r.adminLab) != 0 {
		t.Fatal("the expirer still waits for a closed time")
	}
	bob, _ := r.signIn("bob")
	if row, _ := rowFor(rowsOf(t, bob), r.account); row.Ask != "ask" || row.Until != 0 {
		t.Fatalf("the card after the time asked: %+v", row)
	}
	askFor(bob, r.account, 3600, "Deploy release 4.3", 204)
}

// Nobody approves their own request, whatever their role: it goes to the
// others. When nobody else could, the card says so and none is sent.
func TestNobodyApprovesTheirOwnRequest(t *testing.T) {
	r := requestFixture(t)
	r.onNeedingApproval(r.account, r.carolID, 204)
	askFor(r.carol, r.account, 900, "Read the deploy logs", 204)
	id := waitingID(t, r.carol, r.account)
	if v, _ := viewOf(requestsOf(t, r.carol), id); !v.Own || v.Answer {
		t.Fatalf("carol's own request: %+v", v)
	}
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 403)
	r.carol.expect("POST", "/api/requests/"+id+"/deny", `{"reason":""}`, 403)
	r.erin.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	if !mayUse(r.adminLab, r.carolID, r.account) {
		t.Fatal("erin's approval did not open carol's time")
	}

	// An administrator's own request goes to the approvers.
	r.onNeedingApproval(r.account, r.aliceID, 204)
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
	r.onNeedingApproval(r.account, r.carolID, 204)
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
	f.alice.expect("POST", accountPath(f.target.ID, account, "grant"), inputJSON(map[string]string{"person": alice, "needs_approval": "yes"}), 204)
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

// Who needs approval, and the longest time, are an administrator's, with a
// fresh factor, recorded once per change; auditors reach no server, so they
// are put on no account.
func TestTheMarksAndTheLongestTimeAreAnAdministrators(t *testing.T) {
	r := requestFixture(t)
	gated := inputJSON(map[string]string{"person": r.erinID, "needs_approval": "yes"})
	for _, c := range []*custodyClient{r.bob, r.carol, r.dave} {
		c.expect("POST", accountPath(r.target.ID, r.account, "grant"), gated, 403)
		c.expect("POST", accountPath(r.target.ID, r.account, "approval-lift"), inputJSON(map[string]string{"person": r.bobID}), 403)
		c.expect("POST", accountPath(r.target.ID, r.account, "approval-require"), inputJSON(map[string]string{"person": r.bobID}), 403)
		c.expect("POST", accountPath(r.target.ID, r.account, "longest"), `{"seconds":"3600"}`, 403)
	}
	for _, body := range []string{inputJSON(map[string]string{"person": r.erinID, "needs_approval": "maybe"}), inputJSON(map[string]string{"person": r.erinID, "needs_approval": ""}),
		inputJSON(map[string]string{"person": r.erinID, "needs_approval": "yes", "x": "1"}), `{"needs_approval":"yes"}`} {
		r.alice.expect("POST", accountPath(r.target.ID, r.account, "grant"), body, 400)
	}
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "revoke"), gated, 400) // taking off says nothing of approval
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "approval-lift"), `{}`, 400)
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "approval-require"), `{"person":"x"}`, 400)
	r.onNeedingApproval(r.account, r.daveID, 403)
	r.onNeedingApproval(r.account, strings.Repeat("0", 32), 404)
	r.onNeedingApproval(r.account, r.bobID, 204) // as he is: nothing changes, nothing recorded
	r.list(r.account, "grant", r.bobID, 409)     // the other way: that is its own change
	r.list(r.account, "approval-lift", r.erinID, 404)
	r.alice.expect("POST", "/api/accounts/"+r.account+"/grant", gated, 204)
	r.list(r.account, "approval-lift", r.erinID, 204)
	r.list(r.account, "approval-lift", r.erinID, 204)
	r.list(r.account, "approval-require", r.erinID, 204)
	r.list(r.account, "revoke", r.erinID, 204)
	got := entries(t, r.store, kinds("may-ask-added", "account-person-added", "approval-lifted", "approval-required", "account-person-removed"))
	if len(got) != 5 || got[0].Kind != "account-person-removed" || got[1].Kind != "approval-required" || got[2].Kind != "approval-lifted" || got[3].Kind != "may-ask-added" || got[4].Kind != "may-ask-added" ||
		got[4].Person != r.bobID || slices.ContainsFunc(got[:4], func(e activityEntry) bool {
		return e.Person != r.erinID || e.Actor != r.aliceID || e.Account != r.account
	}) {
		t.Fatalf("recorded %+v", got)
	}
	// So many changes reach the servers change limit: the rest starts a new
	// count.
	r.l.mu.Lock()
	delete(r.l.attempts, "servers:alice")
	r.l.mu.Unlock()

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

	// Who needs approval, the approvers and the time show on the account,
	// to administrators and auditors alike.
	var data struct{ Accounts []accountView }
	for _, c := range []*custodyClient{r.alice, r.dave} {
		if json.Unmarshal(c.expect("GET", "/api/servers", "", 200).Body.Bytes(), &data) != nil {
			t.Fatal("the servers did not read")
		}
		i := slices.IndexFunc(data.Accounts, func(a accountView) bool { return a.ID == r.account })
		if i < 0 || !slices.Equal(data.Accounts[i].NeedsApproval, []string{r.bobID}) || !slices.Equal(data.Accounts[i].People, []string{r.bobID}) ||
			len(data.Accounts[i].Approvers) != 0 || data.Accounts[i].Longest != 86400 {
			t.Fatalf("the account shows %+v", data.Accounts)
		}
	}
}

// Needing approval is a mark on someone on an account (ADR 0019): within a
// time a request approved they connect, and without one they ask. Coming to
// need approval takes direct access away at once and ends their sessions;
// connecting directly gives it. A changed mark, a block or taking them off
// closes an approved time, and their own end on the account bounds it.
// Nothing refuses an end or an unblock any more: there are no two lists to
// keep apart.
func TestNeedsApprovalIsAMarkOnThePeopleOfAnAccount(t *testing.T) {
	r := requestFixture(t) // bob is on it, needing approval
	card := func(c *custodyClient, ask string) accessRow {
		t.Helper()
		row, shown := rowFor(rowsOf(t, c), r.account)
		if !shown || row.Ask != ask {
			t.Fatalf("the card, want %q: %+v", ask, row)
		}
		return row
	}
	approve := func() string {
		t.Helper()
		askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
		id := waitingID(t, r.bob, r.account)
		r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
		return id
	}
	running := func(id string) bool {
		t.Helper()
		v, _ := viewOf(requestsOf(t, r.alice), id)
		return v.Running
	}
	until := func(person string, at int64) {
		t.Helper()
		value := ""
		if at != 0 {
			value = strconv.FormatInt(at, 10)
		}
		r.alice.expect("POST", accountPath(r.target.ID, r.account, "until"), inputJSON(map[string]string{"person": person, "until": value}), 204)
	}

	// Carol connects directly. Coming to need approval ends her session
	// through the account at once, and her card asks.
	r.list(r.account, "grant", r.carolID, 204)
	lease, raw, ctx, started := openLive(t, r.l, r.carol, r.account, "terminal")
	defer closeLive(r.l, lease, raw, ctx, started)
	r.list(r.account, "approval-require", r.carolID, 204)
	endedWith(t, ctx, terminalweb.ReasonAccessEnded)
	if mayUse(r.adminLab, r.carolID, r.account) {
		t.Fatal("needing approval left carol's direct access")
	}
	card(r.carol, "ask")
	if got := entries(t, r.store, kinds("approval-required")); len(got) != 1 || got[0].Person != r.carolID || got[0].Actor != r.aliceID || got[0].Account != r.account {
		t.Fatalf("recorded %+v", got)
	}

	// Connecting directly gives access, with no request.
	r.list(r.account, "approval-lift", r.bobID, 204)
	if !mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("connecting directly did not open the account")
	}
	card(r.bob, "")
	r.list(r.account, "approval-require", r.bobID, 204)
	card(r.bob, "ask")

	// An approved time closes when the mark changes, when bob is blocked,
	// and when he is taken off; unblocking brings none back.
	id := approve()
	r.list(r.account, "approval-lift", r.bobID, 204)
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Open != 0 || running(id) {
		t.Fatalf("connecting directly kept the approved time: %+v", term)
	}
	r.list(r.account, "approval-require", r.bobID, 204)
	id = approve()
	r.list(r.account, "block", r.bobID, 204)
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Open != 0 || !term.Blocked || running(id) {
		t.Fatalf("blocking kept the approved time: %+v", term)
	}
	if row := card(r.bob, ""); !row.Blocked { // blocked: the card says so, and offers no request
		t.Fatalf("the blocked card: %+v", row)
	}
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 403)
	r.list(r.account, "unblock", r.bobID, 204)
	if mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("unblocking brought the approval back")
	}
	card(r.bob, "ask")
	id = approve()
	r.list(r.account, "revoke", r.bobID, 204)
	if running(id) || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("taking bob off kept the approved time")
	}
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || slices.Contains(a.People, r.bobID) || a.needsApproval(r.bobID) || a.term(r.bobID) != (accessTerm{Person: r.bobID}) {
		t.Fatal("taking bob off left his mark or his term")
	}
	if _, shown := rowFor(rowsOf(t, r.bob), r.account); shown {
		t.Fatal("bob sees an account he is off")
	}

	// His own end on the account bounds an approved time. A later end, or
	// none, is an administrator's to give. When his end comes, ADR 0016
	// takes him off, mark and all.
	r.onNeedingApproval(r.account, r.bobID, 204)
	soon := r.now.Add(30 * time.Minute).Unix()
	until(r.bobID, soon)
	id = approve()
	if q := storedRequest(t, r.store, id); q.Until != soon {
		t.Fatalf("the approved time outlasts bob's end: %+v", q)
	}
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Open != soon || term.Until != soon {
		t.Fatalf("the term: %+v", term)
	}
	if row := card(r.bob, ""); row.Until != soon {
		t.Fatalf("the card: %+v", row)
	}
	until(r.bobID, r.now.Add(2*time.Hour).Unix())
	until(r.bobID, 0)
	until(r.bobID, soon)
	r.advance(30 * time.Minute)
	expire(r.adminLab)
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("bob's end did not take him off")
	}
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || a.needsApproval(r.bobID) {
		t.Fatal("bob's mark outlived him on the account")
	}
	if got := entries(t, r.store, kinds("access-expired", "approved-time-ended")); len(got) != 1 || got[0].Kind != "access-expired" || got[0].Person != r.bobID {
		t.Fatalf("recorded %+v", got)
	}
}

// storedJSON is an account's record as stored, its fields by name.
func storedJSON(t *testing.T, s *Store, account string) map[string]json.RawMessage {
	t.Helper()
	var raw map[string]json.RawMessage
	if s.view(func(tx *bolt.Tx) error {
		plain, _, e := s.unseal("server-account-v2", account, account, tx.Bucket(serverAccountBucket).Get([]byte(account)))
		if e != nil {
			return e
		}
		defer clear(plain)
		return json.Unmarshal(plain, &raw)
	}) != nil {
		t.Fatal("the record does not read")
	}
	return raw
}

// A record from before Needs approval kept May ask as its own list (ADR
// 0019). Reading it puts each person on May ask on the account, needing
// approval; an end someone on both had becomes their approved time; and
// someone on both with no end, who connected without asking, now needs
// approval. The next write keeps the new form alone. One whose May ask is
// not in order is refused, as any bad record is.
func TestRecordsFromBeforeNeedsApprovalAreRead(t *testing.T) {
	r := requestFixture(t)
	end := r.now.Add(time.Hour).Unix()
	sorted := func(ids ...string) []string { return slices.Sorted(slices.Values(ids)) }
	// Bob may ask; carol was approved until end; erin was put on directly
	// beside May ask; alice is on it, and on no May ask.
	asking := sorted(r.bobID, r.carolID, r.erinID)
	if keptBefore(t, r.adminLab, r.account, sorted(r.aliceID, r.carolID, r.erinID), asking, []accessTerm{{Person: r.carolID, Until: end}}) != nil {
		t.Fatal("the record from before did not read")
	}
	a, e := r.store.readServerAccount(r.target.ID, r.account)
	if e != nil || !slices.Equal(a.People, sorted(r.aliceID, r.bobID, r.carolID, r.erinID)) || !slices.Equal(a.NeedsApproval, asking) || a.OldMayAsk != nil {
		t.Fatalf("read %v: %+v", e, a)
	}
	if got := a.term(r.carolID); got.Open != end || got.Until != 0 || got.Blocked {
		t.Fatalf("carol's term: %+v", got)
	}
	for person, may := range map[string]bool{r.aliceID: true, r.bobID: false, r.carolID: true, r.erinID: false} {
		if mayUse(r.adminLab, person, r.account) != may {
			t.Fatalf("%s may use it: %v", person, !may)
		}
	}
	if row, _ := rowFor(rowsOf(t, r.erin), r.account); row.Ask != "ask" {
		t.Fatalf("erin's card: %+v", row)
	}
	if row, _ := rowFor(rowsOf(t, r.carol), r.account); row.Ask != "" || row.Until != end {
		t.Fatalf("carol's card: %+v", row)
	}
	// Carol's time ends as one approved now does, and the write that closes
	// it keeps the new form.
	r.advance(time.Hour)
	expire(r.adminLab)
	if term, listed := termOf(t, r.adminLab, r.account, r.carolID); !listed || term.Open != 0 || mayUse(r.adminLab, r.carolID, r.account) {
		t.Fatalf("carol after her time: listed %v, %+v", listed, term)
	}
	raw := storedJSON(t, r.store, r.account)
	if _, old := raw["may_ask"]; old || raw["needs_approval"] == nil {
		t.Fatalf("the written record: %s", raw["needs_approval"])
	}

	if keptBefore(t, r.adminLab, r.account, nil, []string{asking[2], asking[0]}, nil) == nil {
		t.Fatal("a May ask out of order read")
	}
	if _, e := r.store.readServerAccount(r.target.ID, r.account); e == nil {
		t.Fatal("a May ask out of order was taken")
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
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Open != 0 || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatal("a denial opened the account")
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
// actor: here its asker was taken off the account, then blocked on it, then
// came to connect directly.
func TestARequestThatNoLongerAppliesCloses(t *testing.T) {
	r := requestFixture(t)
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id := waitingID(t, r.bob, r.account)
	r.list(r.account, "revoke", r.bobID, 204)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 409)
	q := storedRequest(t, r.store, id)
	if q.State != requestExpired || q.By != "" {
		t.Fatalf("stored %+v", q)
	}
	if v, seen := viewOf(requestsOf(t, r.carol), id); seen {
		t.Fatalf("shown %+v", v)
	}
	lapsed := entries(t, r.store, kinds("request-expired"))
	if len(lapsed) != 1 || lapsed[0].Actor != "" || lapsed[0].Detail["why"] != "lapsed" || lapsed[0].Person != r.bobID {
		t.Fatalf("recorded %+v", lapsed)
	}
	if _, listed := termOf(t, r.adminLab, r.account, r.bobID); listed {
		t.Fatal("a request that no longer applied put bob on")
	}

	// Blocked on it, or connecting directly, nothing is left to approve.
	for _, change := range []string{"block", "approval-lift"} {
		r.onNeedingApproval(r.account, r.bobID, 204)
		askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
		id = waitingID(t, r.bob, r.account)
		r.list(r.account, change, r.bobID, 204)
		r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 409)
		if q := storedRequest(t, r.store, id); q.State != requestExpired || q.By != "" || q.Until != 0 {
			t.Fatalf("after %s, stored %+v", change, q)
		}
		if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Open != 0 {
			t.Fatalf("after %s, an approved time: %+v", change, term)
		}
		r.list(r.account, "revoke", r.bobID, 204)
	}
	r.onNeedingApproval(r.account, r.bobID, 204)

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
	r.onNeedingApproval(r.account, r.carolID, 204)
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

// End now is the approver's own: it closes the approved time at once and
// ends the person's sessions through the account, recorded; they stay on
// it, and ask again. Nobody else ends it, and access changed meanwhile is not
// theirs to end.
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
	if term, listed := termOf(t, r.adminLab, r.account, r.bobID); !listed || term.Open != 0 || mayUse(r.adminLab, r.bobID, r.account) {
		t.Fatalf("End now: listed %v, %+v", listed, term)
	}
	if row, _ := rowFor(rowsOf(t, r.bob), r.account); row.Ask != "ask" {
		t.Fatalf("the card after End now: %+v", row)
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

	// An earlier end on the account, set since, ends the approved time
	// sooner: the request says so, and End now still ends it.
	askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
	id = waitingID(t, r.bob, r.account)
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	running(true)
	sooner := storedRequest(t, r.store, id).Until - 600
	r.alice.expect("POST", accountPath(r.target.ID, r.account, "until"), inputJSON(map[string]string{"person": r.bobID, "until": strconv.FormatInt(sooner, 10)}), 204)
	running(true)
	if v, _ := viewOf(requestsOf(t, r.carol), id); v.Until != sooner {
		t.Fatalf("the request's end, with an earlier one on the account: %+v", v)
	}
	r.carol.expect("POST", "/api/requests/"+id+"/end", "{}", 204)
	running(false)

	// Access an administrator changed since is not the approval's to end:
	// connecting directly, or taken off.
	for _, change := range []string{"approval-lift", "revoke"} {
		askFor(r.bob, r.account, 3600, "Deploy release 4.2", 204)
		id = waitingID(t, r.bob, r.account)
		r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
		running(true)
		r.list(r.account, change, r.bobID, 204)
		running(false)
		r.carol.expect("POST", "/api/requests/"+id+"/end", "{}", 409)
		if change == "approval-lift" {
			if !mayUse(r.adminLab, r.bobID, r.account) {
				t.Fatal("End now took access it did not give")
			}
			r.list(r.account, "approval-require", r.bobID, 204)
		}
	}
}

// One request waits per account, eight per person, and twenty go out per
// person in an hour, counted whether or not each is accepted.
func TestAskingHasItsLimits(t *testing.T) {
	r := requestFixture(t)
	accounts := []string{r.account}
	for i := 1; i <= maxOpenRequests; i++ {
		account := accountFixture(t, r.l, r.target.ID, fmt.Sprintf("deploy%d", i), "Synthetic remote password")
		r.onNeedingApproval(account, r.bobID, 204)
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

	// Deleting a person takes them off the account, with their mark, and off
	// Approvers.
	r.list(r.account, "approver-grant", r.erinID, 204)
	r.onNeedingApproval(r.account, r.erinID, 204)
	r.alice.expect("DELETE", "/api/users/"+r.erinID, "{}", 204)
	if a, e := r.store.readServerAccount(r.target.ID, r.account); e != nil || slices.Contains(a.People, r.erinID) || a.needsApproval(r.erinID) || slices.Contains(a.Approvers, r.erinID) {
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
	shorter := approved
	shorter.Until -= 600 // the person's own end on the account came first
	for name, q := range map[string]accessRequest{"waiting": ok, "approved": approved, "shorter": shorter} {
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
		"approved none": func(q *accessRequest) { *q = approved; q.Until = q.Answered },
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
		"not on it": {People: []string{a}, NeedsApproval: []string{b}},
		"approvers": {Approvers: list(maxApprovers + 1)},
		"order":     {People: []string{a, b}, NeedsApproval: []string{b, a}},
		"twice":     {Approvers: []string{a, a}},
		"id":        {People: []string{"x"}, NeedsApproval: []string{"x"}},
		"longest":   {Longest: 7200},
		"may ask":   {People: []string{a}, OldMayAsk: []string{a}},
	} {
		if account.listsValid() {
			t.Fatalf("an account with bad %s is accepted", name)
		}
	}
	if !(serverAccount{People: list(maxAccountPeople), NeedsApproval: list(maxAccountPeople), Approvers: list(maxApprovers), Longest: 604800}).listsValid() {
		t.Fatal("full lists are refused")
	}
	// An approved time is for someone who needs approval, and in range.
	open := serverAccount{People: []string{a}, NeedsApproval: []string{a}, Terms: []accessTerm{{Person: a, Open: 5000}}}
	if !open.termsValid() {
		t.Fatal("an approved time is refused")
	}
	for name, change := range map[string]func(*serverAccount){
		"direct":   func(x *serverAccount) { x.NeedsApproval = nil },
		"negative": func(x *serverAccount) { x.Terms[0].Open = -1 },
		"far":      func(x *serverAccount) { x.Terms[0].Open = 1 << 40 },
	} {
		x := open
		x.Terms = slices.Clone(open.Terms)
		change(&x)
		if x.termsValid() {
			t.Fatalf("a %s approved time is accepted", name)
		}
	}

	// May ask from before: its people are put on, needing approval, unless
	// the account is full; one not in order is left for the checks to refuse.
	full := serverAccount{People: list(maxAccountPeople), OldMayAsk: []string{a}}
	full.convertMayAsk()
	if len(full.People) != maxAccountPeople || slices.Contains(full.People, a) || full.NeedsApproval != nil || full.OldMayAsk != nil || !full.listsValid() {
		t.Fatalf("a full account converted to %d people, %v", len(full.People), full.NeedsApproval)
	}
	mixed := serverAccount{People: []string{b}, OldMayAsk: []string{b, c}, Terms: []accessTerm{{Person: b, Until: 4700, Blocked: true}}}
	mixed.convertMayAsk()
	if !slices.Equal(mixed.People, []string{b, c}) || !slices.Equal(mixed.NeedsApproval, []string{b, c}) || mixed.term(b) != (accessTerm{Person: b, Blocked: true, Open: 4700}) || !mixed.listsValid() || !mixed.termsValid() {
		t.Fatalf("converted to %+v", mixed)
	}
	unordered := serverAccount{OldMayAsk: []string{b, a}}
	unordered.convertMayAsk()
	if unordered.listsValid() {
		t.Fatal("a May ask out of order converted")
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

// Requests shows only what is open (ADR 0019, 17 December 2026): a request
// waiting for an answer, and the access an approved one gives now, to
// everyone who saw them before. A denied, withdrawn, expired or ended one
// leaves the page for everyone, its reason and who ended it with it, even
// before the sweep records it; Activity keeps each.
func TestRequestsShowOnlyWhatIsOpen(t *testing.T) {
	r := requestFixture(t)
	// Each look reads what the page is sent, for the administrator, both
	// approvers and the auditor: the times below outlive a sign-in, so it is
	// read from the store and encoded as the page's answer is.
	shownTo := func(id string, want bool) {
		t.Helper()
		for name, viewer := range map[string]string{"alice": r.aliceID, "carol": r.carolID, "erin": r.erinID, "dave": r.daveID} {
			list, e := r.store.requestsFor(viewer, r.now)
			encoded, _ := json.Marshal(list)
			body := string(encoded)
			v, seen := viewOf(list, id)
			if e != nil || seen != want || seen && v.State == requestApproved && (!v.Running || v.ByName != "carol" || v.Answered == 0 || v.Until == 0) {
				t.Fatalf("to %s: shown %v, want %v: %s %v", name, seen, want, body, e)
			}
			for _, gone := range []string{`"note"`, `"ended_name"`, `"ended"`, `"lapsed"`, "Not this week", `"denied"`, `"withdrawn"`, `"expired"`} {
				if strings.Contains(body, gone) {
					t.Fatalf("%s was sent to %s: %s", gone, name, body)
				}
			}
		}
	}
	bob, carol := r.bob, r.carol
	ask := func(reason string) string {
		t.Helper()
		askFor(bob, r.account, 3600, reason, 204)
		return waitingID(t, bob, r.account)
	}
	answer := func(id, how, body string) {
		t.Helper()
		carol.expect("POST", "/api/requests/"+id+"/"+how, body, 204)
	}
	// After a wait longer than a sign-in, they sign in again.
	again := func() { bob, _ = r.signIn("bob"); carol, _ = r.signIn("carol") }

	// Denied, with a reason: gone from the page's own answer too.
	id := ask("Deploy release 4.2")
	shownTo(id, true)
	if v, seen := viewOf(requestsOf(t, r.dave), id); !seen || v.State != requestWaiting {
		t.Fatalf("the auditor's page: %+v", v)
	}
	answer(id, "deny", `{"reason":"Not this week"}`)
	shownTo(id, false)
	if body := r.dave.expect("GET", "/api/requests", "", 200).Body.String(); strings.Contains(body, id) || strings.Contains(body, "Not this week") {
		t.Fatalf("the page was sent the denial: %s", body)
	}

	// Withdrawn.
	r.advance(time.Second)
	id = ask("Deploy release 4.2, again")
	bob.expect("POST", "/api/requests/"+id+"/withdraw", "{}", 204)
	shownTo(id, false)

	// Expired: gone at its end, before the sweep records it.
	r.advance(time.Second)
	id = ask("Deploy release 4.2, third")
	r.advance(requestWait - time.Second)
	shownTo(id, true)
	r.advance(time.Second)
	shownTo(id, false)
	sweep(r.adminLab)
	shownTo(id, false)

	// Approved: shown while its access runs, then gone at its end, before
	// the sweep closes it.
	again()
	id = ask("Deploy release 4.2, fourth")
	answer(id, "approve", "{}")
	shownTo(id, true)
	r.advance(time.Hour)
	shownTo(id, false)
	expire(r.adminLab)

	// Ended early by its approver.
	again()
	id = ask("Deploy release 4.2, fifth")
	answer(id, "approve", "{}")
	shownTo(id, true)
	answer(id, "end", "{}")
	shownTo(id, false)

	if got := len(entries(t, r.store, kinds("access-requested"))); got != 5 {
		t.Fatalf("Activity keeps %d requests", got)
	}
	if got := entries(t, r.store, kinds("request-denied", "request-withdrawn", "request-expired", "request-ended", "approved-time-ended")); len(got) != 5 {
		t.Fatalf("Activity keeps %d answers and ends: %+v", len(got), got)
	}
}

// The server's clock is set back behind the moment a request was asked or
// approved: it is still withdrawn, denied and ended, and an approval says that
// the clock is wrong instead of that the request is gone.
func TestAClockSetBackKeepsNoRequestOpen(t *testing.T) {
	r := requestFixture(t)
	ask := func(why string) string {
		askFor(r.bob, r.account, 3600, why, 204)
		return waitingID(t, r.bob, r.account)
	}
	note := func(kind string) activityEntry { return activityEntry{Time: r.now.Unix(), Kind: kind} }
	settled := func(id, state string) {
		t.Helper()
		if q := storedRequest(t, r.store, id); q.State != state || q.Answered < q.Asked || q.Ended != 0 && q.Ended < q.Answered {
			t.Fatalf("it is %+v, want %s", q, state)
		}
		r.advance(time.Second)
	}
	before := r.now.Add(-time.Hour)

	id := ask("Deploy release 4.2")
	if e := r.store.answerRequest(r.carolID, id, true, "", before, note("request-approved")); e != errClockBack {
		t.Fatalf("approved an hour before it was asked: %v", e)
	}
	if q := storedRequest(t, r.store, id); q.State != requestWaiting || q.By != "" || len(entries(t, r.store, kinds("request-approved"))) != 0 {
		t.Fatalf("the refused approval left %+v", q)
	}
	if e := r.store.answerRequest(r.carolID, id, false, "Not this week", before, note("request-denied")); e != nil {
		t.Fatal(e)
	}
	settled(id, requestDenied)

	id = ask("Deploy release 4.2, again")
	if e := r.store.withdrawRequest(r.bobID, id, before, note("request-withdrawn")); e != nil {
		t.Fatal(e)
	}
	settled(id, requestWithdrawn)

	id = ask("Deploy release 4.2, third")
	r.carol.expect("POST", "/api/requests/"+id+"/approve", "{}", 204)
	if e := r.store.endRequest(r.carolID, id, before, note("request-ended")); e != nil {
		t.Fatal(e)
	}
	settled(id, requestEnded)
	r.l.mu.Lock()
	reloaded := r.l.reloadServersLocked()
	r.l.mu.Unlock()
	if reloaded != nil {
		t.Fatal(reloaded)
	}
	if term, _ := termOf(t, r.adminLab, r.account, r.bobID); term.Open != 0 {
		t.Fatal("the access an approver ended goes on")
	}

	// The person who asks may lose the account while the clock is wrong.
	id = ask("Deploy release 4.2, fourth")
	r.list(r.account, "revoke", r.bobID, 204)
	if e := r.store.lapseRequest(id, before); e != nil {
		t.Fatal(e)
	}
	settled(id, requestExpired)
	if requestStatus(errClockBack) != 422 {
		t.Fatalf("the page is told %d", requestStatus(errClockBack))
	}
}
