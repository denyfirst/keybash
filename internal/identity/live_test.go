package identity

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
)

// openLive opens a session the way the sockets do: a lease granted, redeemed,
// and its start recorded. It returns the lease, its context and its start.
func openLive(t *testing.T, l *Lab, c *custodyClient, account, kind string) (*remoteLease, string, context.Context, sessionRecord) {
	t.Helper()
	raw := grantFixture(t, c, account)
	id, _ := tokenID(c.cookie.Value)
	l.mu.Lock()
	lease, _, _, ctx, e := l.redeemRemoteLocked(id, raw)
	l.mu.Unlock()
	if e != nil {
		t.Fatal("a valid lease was refused")
	}
	started, ok := l.sessionStarted(lease, kind)
	if !ok {
		t.Fatal("the session's start was not recorded")
	}
	return lease, raw, ctx, started
}

// closeLive ends a session the way its socket's handler does when it
// returns: the lease is let go of, and its end recorded.
func closeLive(l *Lab, lease *remoteLease, raw string, ctx context.Context, started sessionRecord) {
	key, _ := tokenID(raw)
	lease.cancel(nil)
	l.mu.Lock()
	delete(l.remote.leases, key)
	l.mu.Unlock()
	l.sessionEnded(ctx, started, "")
}

func liveOf(t *testing.T, c *custodyClient) []liveSession {
	t.Helper()
	var rows []liveSession
	if json.Unmarshal(c.expect("GET", "/api/sessions", "", 200).Body.Bytes(), &rows) != nil {
		t.Fatal("the sessions list did not read")
	}
	return rows
}

func endLive(id string) string { return "/api/sessions/" + id + "/end" }

// liveFixture is an administrator (alice), an auditor (dave) and a user (bob)
// with an account of his own on the server.
func liveFixture(t *testing.T) (*adminLab, *custodyClient, *custodyClient, string, string) {
	t.Helper()
	f := adminFixture(t)
	dave, _ := f.person("dave", roleAuditor)
	bob, b := f.person("bob", roleUser)
	account := accountFixture(t, f.l, f.target.ID, "bob-user", "Synthetic remote password", b.ID)
	return f, dave, bob, account, b.ID
}

// Administrators and auditors see who is connected; a user sees nothing,
// and only an administrator ends a session.
func TestOnlyAdministratorsAndAuditorsSeeSessions(t *testing.T) {
	f, dave, bob, account, _ := liveFixture(t)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "desktop")
	defer closeLive(f.l, lease, raw, ctx, started)
	if rows := liveOf(t, f.alice); len(rows) != 1 {
		t.Fatalf("the administrator sees %d sessions", len(rows))
	}
	rows := liveOf(t, dave)
	if len(rows) != 1 {
		t.Fatalf("the auditor sees %d sessions", len(rows))
	}
	bob.expect("GET", "/api/sessions", "", 403)
	(&custodyClient{t: t, l: f.l}).expect("GET", "/api/sessions", "", 401)
	for _, c := range []*custodyClient{dave, bob} {
		c.expect("POST", endLive(rows[0].ID), "{}", 403)
	}
	if ctx.Err() != nil {
		t.Fatal("a refused request ended the session")
	}
}

// A session is listed from its recorded start until it ends, by an ID of its
// own, and says only who, where, what, from where and since when.
func TestASessionIsListedFromItsRecordedStartUntilItEnds(t *testing.T) {
	f, _, bob, account, bobID := liveFixture(t)
	raw := grantFixture(t, bob, account)
	if rows := liveOf(t, f.alice); len(rows) != 0 {
		t.Fatal("a lease that was only granted is listed")
	}
	id, _ := tokenID(bob.cookie.Value)
	f.l.mu.Lock()
	lease, _, _, ctx, e := f.l.redeemRemoteLocked(id, raw)
	f.l.mu.Unlock()
	if e != nil {
		t.Fatal("a valid lease was refused")
	}
	if rows := liveOf(t, f.alice); len(rows) != 0 {
		t.Fatal("a session whose start is not recorded is listed")
	}
	started, ok := f.l.sessionStarted(lease, "desktop")
	if !ok {
		t.Fatal("the start was not recorded")
	}
	w := f.alice.expect("GET", "/api/sessions", "", 200)
	var rows []liveSession
	if json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 1 {
		t.Fatalf("listed: %s", w.Body.String())
	}
	row := rows[0]
	if !validID(row.ID) || row.Person != (liveName{bobID, "bob"}) || row.Server != (liveName{f.target.ID, f.target.Name}) ||
		row.Account != (liveName{account, "bob-user"}) || row.What != "desktop" || row.Files != "" || row.Started != f.now.Unix() {
		t.Fatalf("the row says %+v", row)
	}
	// Nothing that opens the session, or the server, leaves the gateway.
	key, _ := tokenID(raw)
	for _, secret := range []string{raw, hex.EncodeToString(key[:]), "Synthetic remote password", bob.cookie.Value} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("the list carries a secret or the lease")
		}
	}
	closeLive(f.l, lease, raw, ctx, started)
	if rows := liveOf(t, f.alice); len(rows) != 0 {
		t.Fatal("an ended session is still listed")
	}
}

// Only an administrator ends a session, with a factor proved within ten
// minutes. The ending is recorded before it takes effect, and the session's
// own end gives its reason.
func TestAnAdministratorEndsASessionWithAFreshFactor(t *testing.T) {
	f, _, bob, account, bobID := liveFixture(t)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "desktop")
	id := liveOf(t, f.alice)[0].ID
	f.advance(freshProof)
	f.alice.expect("POST", endLive(id), "{}", 428)
	if ctx.Err() != nil {
		t.Fatal("a stale factor ended the session")
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.expect("POST", endLive(id), `{"why":"x"}`, 400)
	f.alice.expect("GET", endLive(id), "", 404)
	f.alice.expect("POST", "/api/sessions/"+id, "{}", 404)
	f.alice.expect("POST", endLive(strings.Repeat("a", 32)), "{}", 404)
	if ctx.Err() != nil {
		t.Fatal("a refused request ended the session")
	}
	f.alice.expect("POST", endLive(id), "{}", 204)
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("the session did not end")
	}
	if context.Cause(ctx) != terminalweb.ReasonAdminEnded {
		t.Fatalf("the session ended with %v", context.Cause(ctx))
	}
	if rows := liveOf(t, f.alice); len(rows) != 0 {
		t.Fatal("an ended session is still listed while its socket closes")
	}
	f.alice.expect("POST", endLive(id), "{}", 404)
	closeLive(f.l, lease, raw, ctx, started)
	f.alice.expect("POST", endLive(id), "{}", 404)
	page := readActivityPage(t, f.alice, "sessions")
	stopped, ok := findKind(page, "session-stopped")
	alice := mustLookup(t, f.store, "alice")
	if !ok || stopped.Actor != alice.ID || stopped.Person != bobID || stopped.Server != f.target.ID || stopped.Account != account ||
		stopped.Detail["session"] != "desktop" {
		t.Fatalf("the ending is recorded as %+v", stopped)
	}
	ended, ok := findKind(page, "session-ended")
	if !ok || ended.Actor != bobID || ended.Detail["why"] != "admin-ended" || ended.Seq < stopped.Seq {
		t.Fatalf("the session's end is recorded as %+v", ended)
	}
}

// An ending that cannot be recorded ends nothing.
func TestAnEndingThatCannotBeRecordedEndsNothing(t *testing.T) {
	f, _, bob, account, _ := liveFixture(t)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "desktop")
	defer closeLive(f.l, lease, raw, ctx, started)
	id := liveOf(t, f.alice)[0].ID
	// An address no entry can hold makes the administrator's entry refuse.
	f.l.mu.Lock()
	for _, s := range f.l.sessions {
		if s.username == "alice" {
			s.source = strings.Repeat("9", 100)
		}
	}
	f.l.mu.Unlock()
	f.alice.expect("POST", endLive(id), "{}", 503)
	if ctx.Err() != nil {
		t.Fatal("an unrecorded ending ended the session")
	}
	if _, ok := findKind(readActivityPage(t, f.alice, "sessions"), "session-stopped"); ok {
		t.Fatal("a refused ending is recorded")
	}
}

// Ending one session leaves the person's other sessions and sign-in alone.
func TestEndingOneSessionLeavesTheOthers(t *testing.T) {
	f, _, bob, account, _ := liveFixture(t)
	first, firstRaw, firstCtx, firstStart := openLive(t, f.l, bob, account, "desktop")
	defer closeLive(f.l, first, firstRaw, firstCtx, firstStart)
	second, secondRaw, secondCtx, secondStart := openLive(t, f.l, bob, account, "files")
	defer closeLive(f.l, second, secondRaw, secondCtx, secondStart)
	var target string
	for _, row := range liveOf(t, f.alice) {
		if row.What == "files" {
			target = row.ID
		}
	}
	f.alice.expect("POST", endLive(target), "{}", 204)
	<-secondCtx.Done()
	if firstCtx.Err() != nil {
		t.Fatal("ending one session ended another")
	}
	bob.session("ready")
	if rows := liveOf(t, f.alice); len(rows) != 1 || rows[0].What != "desktop" {
		t.Fatalf("after one ended: %+v", rows)
	}
}

// Asking for the list is not use: a Sessions page left open keeps nobody
// signed in past the idle limit.
func TestWatchingSessionsIsNotUse(t *testing.T) {
	f, _, _, _, _ := liveFixture(t)
	f.advance(idleLife - time.Minute)
	liveOf(t, f.alice)
	f.advance(2 * time.Minute)
	f.alice.expect("GET", "/api/sessions", "", 401)
}

// Ending sessions counts against the same limit as every change an
// administrator makes: 20 a minute.
func TestEndingIsLimitedLikeOtherChanges(t *testing.T) {
	f, _, bob, account, _ := liveFixture(t)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "desktop")
	defer closeLive(f.l, lease, raw, ctx, started)
	id := liveOf(t, f.alice)[0].ID
	for range userAttempts {
		f.alice.expect("POST", endLive(strings.Repeat("b", 32)), "{}", 404)
	}
	f.alice.expect("POST", endLive(id), "{}", 429)
	if ctx.Err() != nil {
		t.Fatal("a limited request ended the session")
	}
	f.advance(time.Minute)
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.expect("POST", endLive(id), "{}", 204)
}
