package identity

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/updates"
	bolt "go.etcd.io/bbolt"
)

// fakeChecker stands in for the update checker: it answers what it is told
// and counts the asks.
type fakeChecker struct {
	mu      sync.Mutex
	latest  string
	err     error
	asked   int
	release chan struct{} // when set, an ask waits for it
}

func (c *fakeChecker) ask(ctx context.Context) (string, error) {
	c.mu.Lock()
	c.asked++
	latest, err, release := c.latest, c.err, c.release
	c.mu.Unlock()
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return "", updates.ErrUnavailable
		}
	}
	return latest, err
}

func (c *fakeChecker) count() int { c.mu.Lock(); defer c.mu.Unlock(); return c.asked }

// withChecker gives the fixture's gateway a checker and the release this
// copy runs.
func withChecker(f *adminLab, running string, checker *fakeChecker) {
	f.l.mu.Lock()
	f.l.release.ask = checker.ask
	f.l.release.running = func() string { return running }
	f.l.mu.Unlock()
}

func releasesOf(t *testing.T, c *custodyClient) releasesView {
	t.Helper()
	var v releasesView
	if json.Unmarshal(c.expect("GET", "/api/updates", "", 200).Body.Bytes(), &v) != nil {
		t.Fatal("the update state is not JSON")
	}
	return v
}

// settled waits for a started check to end.
func settled(t *testing.T, l *Lab) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		checking := l.release.checking
		l.mu.Unlock()
		if !checking {
			return
		}
	}
	t.Fatal("the check did not end")
}

func updateOf(t *testing.T, c *custodyClient) string {
	t.Helper()
	var data struct{ Update string }
	if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &data) != nil {
		t.Fatal("session unreadable")
	}
	return data.Update
}

// Only an administrator checks for updates or hears of one: an auditor and
// a user get 403 and no word of a newer release.
func TestOnlyAnAdministratorChecksForUpdates(t *testing.T) {
	f := adminFixture(t)
	checker := &fakeChecker{latest: "v0.2.0"}
	withChecker(f, "v0.1.0", checker)
	auditor, _ := f.person("dave", roleAuditor)
	user, _ := f.person("erin", roleUser)
	for _, c := range []*custodyClient{auditor, user} {
		c.expect("GET", "/api/updates", "", 403)
		c.expect("POST", "/api/updates/check", "{}", 403)
		c.expect("POST", "/api/updates/daily", inputJSON(map[string]string{"daily": "on"}), 403)
	}
	(&custodyClient{t: t, l: f.l}).expect("GET", "/api/updates", "", 401)
	if checker.count() != 0 {
		t.Fatal("a refused request asked the checker")
	}
	f.alice.expect("POST", "/api/updates/check", "{}", 202)
	settled(t, f.l)
	if got := updateOf(t, f.alice); got != "v0.2.0" {
		t.Fatalf("the administrator was told %q", got)
	}
	for _, c := range []*custodyClient{auditor, user} {
		if got := updateOf(t, c); got != "" {
			t.Fatalf("a non-administrator was told %q", got)
		}
	}
	f.alice.expect("PUT", "/api/updates", "{}", 404)
	f.alice.expect("POST", "/api/updates/other", "{}", 404)
	f.alice.expect("POST", "/api/updates/check", `{"x":"y"}`, 400)
}

// Check now runs one check at a time, at most once a minute for everyone,
// and says what it found.
func TestCheckNowAsksAtMostOnceAMinute(t *testing.T) {
	f := adminFixture(t)
	checker := &fakeChecker{latest: "v0.2.0", release: make(chan struct{})}
	withChecker(f, "v0.1.0", checker)
	if v := releasesOf(t, f.alice); !v.Available || v.Outcome != "" || v.Latest != "" || v.Checking || v.Daily || v.Wait != 0 {
		t.Fatalf("before any check: %+v", v)
	}
	var started releasesView
	if json.Unmarshal(f.alice.expect("POST", "/api/updates/check", "{}", 202).Body.Bytes(), &started) != nil || !started.Checking || started.Wait != 60 {
		t.Fatalf("a started check: %+v", started)
	}
	// A second press while it runs starts nothing.
	f.alice.expect("POST", "/api/updates/check", "{}", 202)
	close(checker.release)
	settled(t, f.l)
	v := releasesOf(t, f.alice)
	if v.Latest != "v0.2.0" || !v.Newer || v.Outcome != "found" || v.Checked == "" || v.Checking {
		t.Fatalf("after a check: %+v", v)
	}
	f.alice.expect("POST", "/api/updates/check", "{}", 429)
	f.advance(30 * time.Second)
	if v := releasesOf(t, f.alice); v.Wait != 30 {
		t.Fatalf("wait %d, want 30", v.Wait)
	}
	f.advance(30 * time.Second)
	checker.mu.Lock()
	checker.latest = "v0.1.0"
	checker.mu.Unlock()
	f.alice.expect("POST", "/api/updates/check", "{}", 202)
	settled(t, f.l)
	if v := releasesOf(t, f.alice); v.Latest != "v0.1.0" || v.Newer || v.Outcome != "found" {
		t.Fatalf("the same release as this copy: %+v", v)
	}
	if updateOf(t, f.alice) != "" || checker.count() != 2 {
		t.Fatalf("asked %d times", checker.count())
	}
}

// A copy that is not a release (a build from source, a dry run) is never
// told a release is newer, and failing checks say how, keeping what a
// verified list said except when no release exists.
func TestOnlyAReleaseIsToldOfANewerOne(t *testing.T) {
	f := adminFixture(t)
	checker := &fakeChecker{latest: "v9.0.0"}
	withChecker(f, "", checker)
	f.alice.expect("POST", "/api/updates/check", "{}", 202)
	settled(t, f.l)
	if v := releasesOf(t, f.alice); v.Latest != "v9.0.0" || v.Newer || updateOf(t, f.alice) != "" {
		t.Fatalf("a build from source: %+v", v)
	}
	withChecker(f, "v0.1.0-rc1", checker)
	if v := releasesOf(t, f.alice); v.Newer {
		t.Fatalf("a dry run: %+v", v)
	}
	withChecker(f, "v0.1.0", checker)
	for _, c := range []struct {
		err     error
		outcome string
		latest  string
	}{
		{updates.ErrUnreachable, "unreachable", "v9.0.0"},
		{updates.ErrNoName, "no-name", "v9.0.0"},
		{updates.ErrUnreadable, "unreadable", "v9.0.0"},
		{updates.ErrUnavailable, "unavailable", "v9.0.0"},
		{updates.ErrNoRelease, "none", ""},
	} {
		f.advance(time.Minute)
		checker.mu.Lock()
		checker.err = c.err
		checker.mu.Unlock()
		f.alice.expect("POST", "/api/updates/check", "{}", 202)
		settled(t, f.l)
		if v := releasesOf(t, f.alice); v.Outcome != c.outcome || v.Latest != c.latest {
			t.Errorf("%v: %+v", c.err, v)
		}
	}
}

// A list that does not verify drops what was known and is recorded, with
// the administrator who asked, or with nobody for the daily check.
func TestAListThatDoesNotVerifyIsRecorded(t *testing.T) {
	f := adminFixture(t)
	checker := &fakeChecker{latest: "v0.2.0"}
	withChecker(f, "v0.1.0", checker)
	f.alice.expect("POST", "/api/updates/check", "{}", 202)
	settled(t, f.l)
	checker.mu.Lock()
	checker.err = updates.ErrNotVerified
	checker.mu.Unlock()
	f.advance(time.Minute)
	f.alice.expect("POST", "/api/updates/check", "{}", 202)
	settled(t, f.l)
	if v := releasesOf(t, f.alice); v.Outcome != "unverified" || v.Latest != "" || v.Newer || updateOf(t, f.alice) != "" {
		t.Fatalf("after a list that does not verify: %+v", v)
	}
	f.l.mu.Lock()
	f.l.release.daily, f.l.release.next = true, f.now
	f.l.dailyReleaseLocked()
	f.l.mu.Unlock()
	settled(t, f.l)
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"release-unverified": true}})
	alice := mustLookup(t, f.store, "alice").ID
	// Newest first: the daily check's, then alice's.
	if len(found) != 2 || found[1].Actor != alice || found[1].ActorName != "alice" || found[0].Actor != "" || len(found[1].Detail) != 0 {
		t.Fatalf("recorded %+v", found)
	}
	if check(t, f.store).Broken {
		t.Fatal("the record's chain broke")
	}
}

// Turning the daily check on or off needs the phone within ten minutes, is
// kept sealed across a restart, and is recorded. The first daily check comes
// one to ten minutes later, then every 23 to 25 hours.
func TestTheDailyCheckIsAnAdministratorsRecordedChoice(t *testing.T) {
	f := adminFixture(t)
	checker := &fakeChecker{latest: "v0.2.0"}
	withChecker(f, "v0.1.0", checker)
	daily := func(word string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/updates/daily", inputJSON(map[string]string{"daily": word}), status)
	}
	for _, bad := range []string{"", "yes", "ON", "true"} {
		daily(bad, 400)
	}
	f.alice.expect("POST", "/api/updates/daily", "{}", 400)
	daily("off", 204) // already off: nothing is written
	f.advance(freshProof)
	daily("on", 428)
	if f.store.dailyCheck() {
		t.Fatal("turned on without the phone")
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	daily("on", 204)
	if !f.store.dailyCheck() || !releasesOf(t, f.alice).Daily {
		t.Fatal("the daily check is not on")
	}
	f.l.mu.Lock()
	first := f.l.release.next.Sub(f.now)
	f.l.mu.Unlock()
	if first < dailyFirstMin || first >= dailyFirstMax {
		t.Fatalf("the first daily check in %v", first)
	}
	f.advance(first - time.Second)
	f.l.mu.Lock()
	f.l.dailyReleaseLocked()
	f.l.mu.Unlock()
	if checker.count() != 0 {
		t.Fatal("the daily check ran early")
	}
	f.advance(time.Second)
	f.l.mu.Lock()
	f.l.dailyReleaseLocked()
	next := f.l.release.next.Sub(f.now)
	f.l.mu.Unlock()
	settled(t, f.l)
	if checker.count() != 1 || next < dailyMin || next >= dailyMax || updateOf(t, f.alice) != "v0.2.0" {
		t.Fatalf("the daily check: asked %d, next in %v", checker.count(), next)
	}

	// A gateway started on this store plans its first check, and writes
	// nothing while it starts.
	var before, after int
	_ = f.store.view(func(tx *bolt.Tx) error { before = tx.ID(); return nil })
	again, e := NewPersistent("https://127.0.0.1:8443", f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	_ = f.store.view(func(tx *bolt.Tx) error { after = tx.ID(); return nil })
	again.mu.Lock()
	restarted, planned := again.release.daily, again.release.next
	again.mu.Unlock()
	if !restarted || !planned.IsZero() || before != after {
		t.Fatalf("a restart without a checker: daily %v, next %v, transactions %d→%d", restarted, planned, before, after)
	}

	daily("off", 204)
	if f.store.dailyCheck() || releasesOf(t, f.alice).Daily {
		t.Fatal("the daily check is still on")
	}
	f.l.mu.Lock()
	off := f.l.release.next
	f.l.mu.Unlock()
	if !off.IsZero() {
		t.Fatal("a daily check is still planned")
	}
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"updates-daily": true}})
	alice := mustLookup(t, f.store, "alice").ID
	// Newest first.
	if len(found) != 2 || found[1].Detail["to"] != "on" || found[0].Detail["to"] != "off" || found[1].Actor != alice || found[0].ActorName != "alice" {
		t.Fatalf("recorded %+v", found)
	}
}

// Without the checker (a host install.sh did not set up, or a lab), the page
// is told so, and nothing is asked or written.
func TestNoCheckerNoCheck(t *testing.T) {
	f := adminFixture(t)
	if v := releasesOf(t, f.alice); v.Available {
		t.Fatalf("a lab without a checker: %+v", v)
	}
	f.alice.expect("POST", "/api/updates/check", "{}", 503)
	f.alice.expect("POST", "/api/updates/daily", inputJSON(map[string]string{"daily": "on"}), 503)
	if f.store.dailyCheck() {
		t.Fatal("the setting was written")
	}
	if CheckReleases("")(f.l) == nil {
		t.Fatal("an empty socket path was accepted")
	}
	l := &Lab{}
	if CheckReleases(updates.Socket)(l) != nil || CheckReleases(updates.Socket)(l) == nil {
		t.Fatal("CheckReleases is not set once")
	}
}

// The setting's namespace holds its one record, which a backup checks like
// every record.
func TestTheUpdateSettingIsCheckedLikeEveryRecord(t *testing.T) {
	f := adminFixture(t)
	withChecker(f, "v0.1.0", &fakeChecker{})
	f.alice.expect("POST", "/api/updates/daily", inputJSON(map[string]string{"daily": "on"}), 204)
	verify := func() error {
		return f.store.view(func(tx *bolt.Tx) error { _, e := f.store.verifyAll(tx); return e })
	}
	if e := verify(); e != nil {
		t.Fatalf("a store with the setting does not verify: %v", e)
	}
	put := func(key string, value []byte) {
		t.Helper()
		if f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Put([]byte(key), value) }) != nil {
			t.Fatal("fixture write failed")
		}
	}
	var sealed []byte
	_ = f.store.view(func(tx *bolt.Tx) error {
		sealed = append([]byte{}, tx.Bucket(installationBucket).Get(updatesKey)...)
		return nil
	})
	put("other", sealed)
	if verify() == nil {
		t.Fatal("another key in the namespace verified")
	}
	if f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Delete([]byte("other")) }) != nil {
		t.Fatal("fixture delete failed")
	}
	tampered := append([]byte{}, sealed...)
	tampered[len(tampered)/2] ^= 1
	put(string(updatesKey), tampered)
	if verify() == nil || f.store.dailyCheck() {
		t.Fatal("a tampered setting verified, or read as on")
	}
}

// Every kind of entry, the update check's included, is in exactly one of the
// Activity page's groups, so filtering by what never hides one.
func TestEveryKindIsInOneGroup(t *testing.T) {
	seen := map[string]string{}
	for group, kinds := range activityGroups {
		for _, kind := range kinds {
			if _, known := activityKinds[kind]; !known {
				t.Errorf("group %s names the unknown kind %s", group, kind)
			}
			if other, twice := seen[kind]; twice {
				t.Errorf("%s is in %s and %s", kind, other, group)
			}
			seen[kind] = group
		}
	}
	for kind := range activityKinds {
		if seen[kind] == "" {
			t.Errorf("%s is in no group", kind)
		}
	}
}
