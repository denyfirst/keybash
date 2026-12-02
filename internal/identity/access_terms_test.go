package identity

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
)

// termPath is a server account's action on one listed person (ADR 0016).
func termPath(f *adminLab, account, action string) string {
	return accountPath(f.target.ID, account, action)
}

func endedWith(t *testing.T, ctx context.Context, want terminalweb.Reason) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("the session did not end (want %s)", want)
	}
	if context.Cause(ctx) != want {
		t.Fatalf("the session ended with %v, want %s", context.Cause(ctx), want)
	}
}

func rowsOf(t *testing.T, c *custodyClient) []accessRow {
	t.Helper()
	var rows []accessRow
	if json.Unmarshal(c.expect("GET", "/api/access", "", 200).Body.Bytes(), &rows) != nil {
		t.Fatal("access unreadable")
	}
	return rows
}

func rowFor(rows []accessRow, account string) (accessRow, bool) {
	for _, r := range rows {
		if r.Account == account {
			return r, true
		}
	}
	return accessRow{}, false
}

func termOf(t *testing.T, f *adminLab, account, person string) (accessTerm, bool) {
	t.Helper()
	a, e := f.store.readServerAccount(f.target.ID, account)
	if e != nil {
		t.Fatal(e)
	}
	return a.term(person), slices.Contains(a.People, person)
}

// mayUse is whether the gateway lets person through account now.
func mayUse(f *adminLab, person, account string) bool {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	_, ok := f.l.mayUseLocked(person, account)
	return ok
}

// untilFirst is the moment the expirer waits for.
func untilFirst(f *adminLab) int64 {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	return f.l.remote.untilFirst
}

// expire runs what the expirer runs every second for access.
func expire(f *adminLab) {
	f.l.mu.Lock()
	f.l.accessEndsLocked()
	f.l.mu.Unlock()
}

// Blocking a person on one account ends their sessions through it at once,
// with its own reason, keeps them listed, shows the card blocked, and opens
// nothing until they are unblocked. Their other accounts go on.
func TestBlockingOnAnAccountEndsItsSessionsAndKeepsThePersonListed(t *testing.T) {
	f, dave, bob, account, bobID := liveFixture(t)
	other := accountFixture(t, f.l, f.target.ID, "bob-other", "Synthetic remote password", bobID)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "terminal")
	defer closeLive(f.l, lease, raw, ctx, started)
	kept, keptRaw, keptCtx, keptStarted := openLive(t, f.l, bob, other, "terminal")
	defer closeLive(f.l, kept, keptRaw, keptCtx, keptStarted)
	person := inputJSON(map[string]string{"person": bobID})

	dave.expect("POST", termPath(f, account, "block"), person, 403)
	bob.expect("POST", termPath(f, account, "block"), person, 403)
	f.alice.expect("POST", termPath(f, account, "block"), `{"person":"x"}`, 400)
	f.alice.expect("POST", termPath(f, account, "block"), `{}`, 400)
	f.alice.expect("POST", termPath(f, account, "block"), inputJSON(map[string]string{"person": mustLookup(t, f.store, "dave").ID}), 404)
	f.advance(freshProof)
	f.alice.expect("POST", termPath(f, account, "block"), person, 428)
	if ctx.Err() != nil {
		t.Fatal("a refused block ended the session")
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.expect("POST", termPath(f, account, "block"), person, 204)
	endedWith(t, ctx, terminalweb.ReasonBlocked)
	if keptCtx.Err() != nil {
		t.Fatal("blocking one account ended a session through another")
	}
	if term, listed := termOf(t, f, account, bobID); !listed || !term.Blocked {
		t.Fatalf("after the block: listed %v, %+v", listed, term)
	}
	row, shown := rowFor(rowsOf(t, bob), account)
	if !shown || !row.Blocked {
		t.Fatalf("the blocked card: %+v", row)
	}
	bob.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": account}), 401)
	if !mayUse(f, bobID, other) {
		t.Fatal("blocking one account closed another")
	}
	// Blocking again changes and records nothing.
	f.alice.expect("POST", termPath(f, account, "block"), person, 204)
	blocks := entries(t, f.store, activityFilter{Kinds: map[string]bool{"access-blocked": true}})
	alice := mustLookup(t, f.store, "alice").ID
	if len(blocks) != 1 || blocks[0].Actor != alice || blocks[0].Person != bobID || blocks[0].Account != account || blocks[0].Server != f.target.ID {
		t.Fatalf("recorded %+v", blocks)
	}

	f.alice.expect("POST", termPath(f, account, "unblock"), person, 204)
	if term, listed := termOf(t, f, account, bobID); !listed || term.Blocked {
		t.Fatalf("after the unblock: listed %v, %+v", listed, term)
	}
	if row, _ := rowFor(rowsOf(t, bob), account); row.Blocked {
		t.Fatal("the card is still blocked")
	}
	grantFixture(t, bob, account)
	if got := len(entries(t, f.store, activityFilter{Kinds: map[string]bool{"access-unblocked": true}})); got != 1 {
		t.Fatalf("%d unblocks recorded", got)
	}
}

// End and block ends the session and blocks its person on its account, in
// one recorded change. It is an administrator's, with a fresh factor, and
// nothing changes when it cannot be recorded.
func TestEndAndBlockIsOneRecordedChange(t *testing.T) {
	f, dave, bob, account, bobID := liveFixture(t)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "desktop")
	defer closeLive(f.l, lease, raw, ctx, started)
	id := liveOf(t, f.alice)[0].ID
	block := "/api/sessions/" + id + "/block"
	dave.expect("POST", block, "{}", 403)
	bob.expect("POST", block, "{}", 403)
	f.alice.expect("GET", block, "", 404)
	f.alice.expect("POST", block, `{"why":"x"}`, 400)
	// An address no entry can hold makes the entries refuse: nothing changes.
	f.l.mu.Lock()
	var source string
	for _, s := range f.l.sessions {
		if s.username == "alice" {
			source, s.source = s.source, strings.Repeat("9", 100)
		}
	}
	f.l.mu.Unlock()
	f.alice.expect("POST", block, "{}", 503)
	if term, _ := termOf(t, f, account, bobID); ctx.Err() != nil || term.Blocked {
		t.Fatal("an unrecorded End and block changed something")
	}
	f.l.mu.Lock()
	for _, s := range f.l.sessions {
		if s.username == "alice" {
			s.source = source
		}
	}
	f.l.mu.Unlock()
	f.advance(freshProof)
	f.alice.expect("POST", block, "{}", 428)
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.expect("POST", block, "{}", 204)
	endedWith(t, ctx, terminalweb.ReasonBlocked)
	if term, listed := termOf(t, f, account, bobID); !listed || !term.Blocked {
		t.Fatalf("after End and block: listed %v, %+v", listed, term)
	}
	if rows := liveOf(t, f.alice); len(rows) != 0 {
		t.Fatal("a blocked session is still listed")
	}
	stopped := entries(t, f.store, activityFilter{Kinds: map[string]bool{"session-stopped": true}})
	blocked := entries(t, f.store, activityFilter{Kinds: map[string]bool{"access-blocked": true}})
	if len(stopped) != 1 || len(blocked) != 1 || stopped[0].Time != blocked[0].Time || blocked[0].Person != bobID || blocked[0].Account != account ||
		stopped[0].Seq+1 != blocked[0].Seq {
		t.Fatalf("recorded %+v and %+v", stopped, blocked)
	}
	f.alice.expect("POST", block, "{}", 404)
}

// An end set for a person is bounded, recorded, and shown on their card.
// At its moment their sessions end with its own reason, nothing opens, and
// they are taken off the account with no administrator recorded.
func TestAccessEndsAtTheMomentSet(t *testing.T) {
	f, dave, bob, account, bobID := liveFixture(t)
	until := func(value string) string { return inputJSON(map[string]string{"person": bobID, "until": value}) }
	at := f.now.Add(10 * time.Minute).Unix() // within bob's idle limit, so his page can be read at the moment
	for _, bad := range []string{"abc", "-5", "0", "01", strconv.FormatInt(f.now.Add(30*time.Second).Unix(), 10), strconv.FormatInt(f.now.Add(367*24*time.Hour).Unix(), 10), strconv.FormatInt(at, 10) + ".0"} {
		f.alice.expect("POST", termPath(f, account, "until"), until(bad), 400)
	}
	f.alice.expect("POST", termPath(f, account, "until"), inputJSON(map[string]string{"person": bobID}), 400)
	dave.expect("POST", termPath(f, account, "until"), until(strconv.FormatInt(at, 10)), 403)
	f.alice.expect("POST", termPath(f, account, "until"), until(strconv.FormatInt(at, 10)), 204)
	if row, _ := rowFor(rowsOf(t, bob), account); row.Until != at || row.Blocked {
		t.Fatalf("the card: %+v", row)
	}
	set := entries(t, f.store, activityFilter{Kinds: map[string]bool{"access-until": true}})
	if len(set) != 1 || set[0].Detail["until"] != strconv.FormatInt(at, 10) || set[0].Person != bobID {
		t.Fatalf("recorded %+v", set)
	}
	// Removing the end is recorded without a moment, and setting it again
	// moves it.
	f.alice.expect("POST", termPath(f, account, "until"), until(""), 204)
	if term, _ := termOf(t, f, account, bobID); term.Until != 0 {
		t.Fatal("the end was not removed")
	}
	if set := entries(t, f.store, activityFilter{Kinds: map[string]bool{"access-until": true}}); len(set) != 2 || set[0].Detail != nil {
		t.Fatalf("a removed end recorded %+v", set[0])
	}
	f.alice.expect("POST", termPath(f, account, "until"), until(strconv.FormatInt(at, 10)), 204)

	if first := untilFirst(f); first != at {
		t.Fatalf("the expirer waits for %d, not %d", first, at)
	}
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "terminal")
	defer closeLive(f.l, lease, raw, ctx, started)
	f.advance(10*time.Minute - time.Second)
	expire(f)
	if ctx.Err() != nil {
		t.Fatal("the session ended before its moment")
	}
	if !mayUse(f, bobID, account) {
		t.Fatal("access was refused before its moment")
	}
	if row, shown := rowFor(rowsOf(t, bob), account); !shown || row.Until != at {
		t.Fatalf("before its moment the card is %+v (shown %v)", row, shown)
	}
	f.advance(time.Second)
	// At the moment alone, before anyone is taken off, nothing opens.
	if mayUse(f, bobID, account) {
		t.Fatal("the moment did not refuse")
	}
	if _, shown := rowFor(rowsOf(t, bob), account); shown {
		t.Fatal("a card past its end is still shown")
	}
	expire(f)
	endedWith(t, ctx, terminalweb.ReasonAccessEnded)
	if term, listed := termOf(t, f, account, bobID); listed || term.Until != 0 {
		t.Fatalf("after the moment: listed %v, %+v", listed, term)
	}
	if first := untilFirst(f); first != 0 {
		t.Fatalf("the expirer still waits for %d", first)
	}
	expired := entries(t, f.store, activityFilter{Kinds: map[string]bool{"access-expired": true}})
	if len(expired) != 1 || expired[0].Actor != "" || expired[0].Person != bobID || expired[0].Account != account || expired[0].Detail["until"] != strconv.FormatInt(at, 10) {
		t.Fatalf("recorded %+v", expired)
	}
}

// When the removal at the moment cannot be written, the moment still refuses
// and the sessions still end; the removal is tried again a minute later.
func TestAnEndThatCannotBeWrittenStillEndsAccess(t *testing.T) {
	f, _, bob, account, bobID := liveFixture(t)
	at := f.now.Add(time.Hour).Unix()
	f.alice.expect("POST", termPath(f, account, "until"), inputJSON(map[string]string{"person": bobID, "until": strconv.FormatInt(at, 10)}), 204)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "terminal")
	defer closeLive(f.l, lease, raw, ctx, started)
	f.advance(time.Hour)
	if f.store.Close() != nil {
		t.Fatal("fixture close failed")
	}
	expire(f)
	endedWith(t, ctx, terminalweb.ReasonAccessEnded)
	f.l.mu.Lock()
	retry := f.l.remote.expiryNext
	f.l.mu.Unlock()
	if !retry.Equal(f.now.Add(expiryRetry)) {
		t.Fatalf("the removal is tried again at %v", retry)
	}
	if mayUse(f, bobID, account) {
		t.Fatal("an unwritten end let the person through")
	}
}

// A person's term goes when they are taken off, so being put back starts
// clean; a term that does not belong never reads.
func TestTermsGoWithThePersonAndAreChecked(t *testing.T) {
	f, _, bob, account, bobID := liveFixture(t)
	person := inputJSON(map[string]string{"person": bobID})
	f.alice.expect("POST", termPath(f, account, "block"), person, 204)
	f.alice.expect("POST", termPath(f, account, "until"), inputJSON(map[string]string{"person": bobID, "until": strconv.FormatInt(f.now.Add(time.Hour).Unix(), 10)}), 204)
	f.alice.expect("POST", termPath(f, account, "revoke"), person, 204)
	if term, listed := termOf(t, f, account, bobID); listed || term.Blocked || term.Until != 0 {
		t.Fatalf("after take off: listed %v, %+v", listed, term)
	}
	f.alice.expect("POST", termPath(f, account, "grant"), person, 204)
	if row, _ := rowFor(rowsOf(t, bob), account); row.Blocked || row.Until != 0 {
		t.Fatalf("put back with an old term: %+v", row)
	}
	f.alice.expect("POST", termPath(f, account, "block"), person, 204)
	f.alice.expect("POST", termPath(f, account, "block"), inputJSON(map[string]string{"person": strings.Repeat("a", 32)}), 404)

	stored, e := f.store.readServerAccount(f.target.ID, account)
	if e != nil {
		t.Fatal(e)
	}
	listed := stored.People[0]
	for name, terms := range map[string][]accessTerm{
		"for someone not listed": {{Person: strings.Repeat("f", 32), Blocked: true}},
		"twice for one person":   {{Person: listed, Blocked: true}, {Person: listed, Until: 1 << 31}},
		"with nothing set":       {{Person: listed}},
		"before its time":        {{Person: listed, Until: -1}},
		"beyond any time":        {{Person: listed, Until: 1 << 40}},
	} {
		bad := stored
		bad.Terms = terms
		if bad.termsValid() {
			t.Errorf("a term %s reads", name)
		}
	}
	if !stored.termsValid() {
		t.Fatal("a valid term does not read")
	}
	// With two people listed, terms must still come one each and in order.
	two := stored
	two.People = []string{listed, strings.Repeat("f", 32)}
	slices.Sort(two.People)
	first, second := two.People[0], two.People[1]
	for name, terms := range map[string][]accessTerm{
		"out of order":           {{Person: second, Blocked: true}, {Person: first, Blocked: true}},
		"twice among two people": {{Person: first, Blocked: true}, {Person: first, Until: 1 << 31}},
	} {
		bad := two
		bad.Terms = terms
		if bad.termsValid() {
			t.Errorf("terms %s read", name)
		}
	}
	two.Terms = []accessTerm{{Person: first, Blocked: true}, {Person: second, Until: 1 << 31}}
	if !two.termsValid() {
		t.Fatal("two terms in order do not read")
	}
	// Deleting a blocked person takes their term with them, and the account
	// stays whole.
	f.alice.expect("DELETE", "/api/users/"+bobID, "{}", 204)
	if after, e := f.store.readServerAccount(f.target.ID, account); e != nil || len(after.People) != 0 || after.Terms != nil {
		t.Fatalf("after deleting them: %v, %d people, %d terms", e, len(after.People), len(after.Terms))
	}
}

// The store keeps its own checks, whatever the page sends: an end out of
// bounds is refused, an end not yet come or since moved takes nobody off,
// and the gateway reads the term from the store again before it opens
// anything.
func TestTheStoreChecksTermsItself(t *testing.T) {
	f, _, bob, account, bobID := liveFixture(t)
	alice := mustLookup(t, f.store, "alice").ID
	setUntil := func(until int64) error {
		return f.store.setAccessTerm(alice, f.target.ID, account, bobID, func(t *accessTerm) { t.Until = until }, f.now)
	}
	for _, bad := range []int64{f.now.Add(30 * time.Second).Unix(), f.now.Add(367 * 24 * time.Hour).Unix()} {
		if setUntil(bad) != errRefused {
			t.Fatalf("the store took an end at %d", bad)
		}
	}
	at := f.now.Add(time.Hour).Unix()
	if setUntil(at) != nil {
		t.Fatal("the store refused an end in bounds")
	}
	note := activityEntry{Time: f.now.Unix(), Kind: "access-expired", Person: bobID, Server: f.target.ID, Account: account,
		Detail: map[string]string{"until": strconv.FormatInt(at, 10)}}
	if e := f.store.expireAccess(f.target.ID, account, bobID, at, f.now, note); e != errMissing {
		t.Fatalf("an end not yet come took someone off: %v", e)
	}
	if f.store.expireAccess(f.target.ID, account, bobID, at+60, f.now.Add(2*time.Hour), note) != errMissing {
		t.Fatal("an end that moved took someone off")
	}
	if term, listed := termOf(t, f, account, bobID); !listed || term.Until != at {
		t.Fatalf("after refused removals: listed %v, %+v", listed, term)
	}
	if got := entries(t, f.store, activityFilter{Kinds: map[string]bool{"access-expired": true}}); len(got) != 0 {
		t.Fatalf("a refused removal was recorded: %+v", got)
	}
	// Blocked in the store alone, before the gateway reads it again: nothing
	// opens all the same.
	if f.store.setAccessTerm(alice, f.target.ID, account, bobID, func(t *accessTerm) { t.Blocked = true }, f.now) != nil {
		t.Fatal("the store refused a block")
	}
	if !mayUse(f, bobID, account) {
		t.Fatal("the gateway already knew of the block: this proves nothing")
	}
	bob.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": account}), 401)
}
