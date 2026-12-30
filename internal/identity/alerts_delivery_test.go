package identity

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/denyfirst/keybash/internal/alerts"
	"github.com/denyfirst/keybash/internal/terminalweb"
	"github.com/denyfirst/keybash/internal/updates"
	bolt "go.etcd.io/bbolt"
)

// waitDelivery waits for a pass of delivery, and for a last word, to end.
func waitDelivery(t *testing.T, l *Lab) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(2 * time.Millisecond) {
		l.mu.Lock()
		running := l.alert.delivery.running || l.alert.last.sending
		l.mu.Unlock()
		if !running {
			return
		}
	}
	t.Fatal("the pass did not end")
}

// deliverAfter moves the clock on by d, does what the gateway does every second
// and waits for the pass this may start. Whatever time alone records, such as a
// session that ran out, is so recorded before the pass: left to the gateway's
// own timer, it could come after it, and the cursor would be one entry behind.
// Entries a test records must be written before too.
func deliverAfter(t *testing.T, l *Lab, now *time.Time, d time.Duration) {
	t.Helper()
	waitDelivery(t, l)
	advance(l, now, d)
	l.mu.Lock()
	l.everySecondLocked()
	l.mu.Unlock()
	waitDelivery(t, l)
}

func (f *adminLab) deliver(d time.Duration) { f.t.Helper(); deliverAfter(f.t, f.l, &f.now, d) }

// toldOfChanges lets the change just saved be told, and forgets what was sent.
func (f *adminLab) toldOfChanges(sender *fakeSender) {
	f.t.Helper()
	f.deliver(alertGather)
	sender.mu.Lock()
	sender.requests = nil
	sender.mu.Unlock()
}

// happened records an entry as the gateway would, at the clock's time.
func (f *adminLab) happened(kind string, detail map[string]string) {
	f.t.Helper()
	f.happenedAt(f.now, activityEntry{Kind: kind, Detail: detail})
}

func (f *adminLab) happenedAt(at time.Time, e activityEntry) {
	f.t.Helper()
	e.Time = at.Unix()
	if f.store.record(at, e) != nil {
		f.t.Fatal("the entry was not recorded")
	}
}

// head is the newest entry's number; cursor is where delivery has got to,
// or -1 with none.
func head(t *testing.T, s *Store) uint64 {
	t.Helper()
	all := entries(t, s, activityFilter{})
	if len(all) == 0 {
		return 0
	}
	return all[0].Seq
}

func cursorOf(t *testing.T, s *Store) int64 {
	t.Helper()
	c := alertConfigOf(t, s)
	if c.cursor == nil {
		return -1
	}
	return int64(c.cursor.Seq) // #nosec G115 -- a test's few entries
}

// texts are the texts sent since from, in order.
func texts(sender *fakeSender, from int) []string {
	var out []string
	for _, r := range sender.sent()[from:] {
		out = append(out, textOf(r))
	}
	return out
}

// textOf and subjectOf are the words the sender writes for r.
func textOf(r alerts.Request) string {
	_, text := r.Message.Words(origin)
	return text
}

func subjectOf(r alerts.Request) string {
	subject, _ := r.Message.Words(origin)
	return subject
}

// clock is how a message sent at sent says when at was: the time alone on
// the same day, the date too on another. A test runs at any hour, so its
// message may go out after midnight.
func clock(at, sent time.Time) string {
	if at.Local().Format(time.DateOnly) == sent.Local().Format(time.DateOnly) {
		return at.Local().Format("15:04 MST")
	}
	return at.Local().Format("2006-01-02 15:04 MST")
}

const origin = "https://127.0.0.1:8443"

// Each kind of the ADR makes exactly its alert, and no other entry, or
// other detail, makes one.
func TestEachKindMakesItsAlertAndNoOtherEntryDoes(t *testing.T) {
	for _, c := range []struct {
		kind   string
		detail map[string]string
		word   string
		count  int
	}{
		{"sign-in-refused", map[string]string{"count": "1", "step": "passkeys-only"}, "passkeys-only", 1},
		{"sign-in-refused", map[string]string{"count": "4", "step": "passkeys-only"}, "passkeys-only", 4},
		{"sign-in-refused", map[string]string{"count": "1", "step": "code-wait"}, "codes", 1},
		{"sign-in-refused", map[string]string{"count": "0", "step": "code-wait"}, "", 0},
		{"sign-in-refused", map[string]string{"count": "1", "step": "code"}, "", 0},
		{"sign-in-refused", map[string]string{"count": "9", "step": "password"}, "refusals", 1},
		{"sign-in-refused", map[string]string{"count": "40", "step": "code"}, "refusals", 1},
		{"sign-in-refused", map[string]string{"count": "8", "step": "password"}, "", 0},
		{"sign-in-refused", map[string]string{"count": "1", "step": "password"}, "", 0},
		{"sign-in-refused", map[string]string{"count": "x", "step": "passkeys-only"}, "", 0},
		{"sign-in-refused", map[string]string{"count": "0", "step": "passkeys-only"}, "", 0},
		{"passkey-counter", map[string]string{"passkey": "laptop"}, "passkey-copy", 1},
		{"session-ended", map[string]string{"why": string(terminalweb.ReasonIdentityChanged)}, "identity-changed", 1},
		{"session-ended", map[string]string{"why": string(terminalweb.ReasonNotStarted)}, "not-started", 1},
		{"session-ended", map[string]string{"why": "unreachable"}, "", 0},
		{"session-ended", map[string]string{"why": "refused"}, "", 0},
		{"person-invited", map[string]string{"role": roleAdmin}, "new-admin", 1},
		{"person-invited", map[string]string{"role": roleApprover}, "", 0},
		{"person-invited", map[string]string{"role": "user"}, "", 0},
		{"role-changed", map[string]string{"role": roleAdmin}, "new-admin", 1},
		{"role-changed", map[string]string{"role": roleAuditor}, "", 0},
		{"console-account-recovered", map[string]string{"what": "password"}, "console", 1},
		{"console-account-recovered", map[string]string{"what": "password-phone-admin"}, "console", 1},
		{"restored", nil, "restored", 1},
		{"access-requested", map[string]string{"reason": "deploy"}, "request", 1},
		{"alerts-channel-set", map[string]string{"channel": "mail"}, "alerts-changed", 1},
		{"alerts-channel-off", map[string]string{"channel": "mail"}, "alerts-changed", 1},
		{"alerts-groups", map[string]string{"security": "off", "requests": "on", "health": "on"}, "alerts-changed", 1},
		{"alerts-test", map[string]string{"channel": "mail"}, "", 0},
		{"backup-failed", map[string]string{"why": "space"}, "backup-failed", 1},
		{"server-certificate-changed", nil, "server-certificate-changed", 1},
		{"server-certificate-ended", map[string]string{"until": "1"}, "server-certificate-ended", 1},
		{"server-identity", map[string]string{"fingerprint": "x"}, "", 0},
		{"release-unverified", nil, "release-unverified", 1},
		{"release-newer", map[string]string{"release": "v1.2.3"}, "release-newer", 1},
		{"web-certificate-ends", map[string]string{"until": "1"}, "web-certificate-ends", 1},
		{"web-certificate-ended", map[string]string{"until": "1"}, "web-certificate-ended", 1},
		{"web-certificate-refused", map[string]string{"why": "mismatch"}, "web-certificate-refused", 1},
		{"web-certificate-taken", map[string]string{"until": "1"}, "", 0},
		{"record-limit", map[string]string{"of": "work"}, "record-limit", 1},
		{"record-limit", map[string]string{"of": "changes"}, "record-limit", 1},
		{"record-trimmed", map[string]string{"count": "9", "of": "work", "young": "yes"}, "record-young", 1},
		{"record-broken", map[string]string{"from": "9"}, "record-broken", 1},
		{"record-trimmed", map[string]string{"count": "9", "of": "work"}, "", 0},
		{"files-not-listed", map[string]string{"count": "9"}, "", 0},
		// No channel can exist yet; a console account is a user.
		{"first-admin", nil, "", 0},
		{"console-account-added", nil, "", 0},
	} {
		if word, count := alertOf(activityEntry{Kind: c.kind, Detail: c.detail}); word != c.word || count != c.count {
			t.Errorf("%s %v makes %q ×%d, want %q ×%d", c.kind, c.detail, word, count, c.word, c.count)
		}
	}
	// Every other kind, whatever its details, makes none.
	alerting := map[string]bool{"sign-in-refused": true, "passkey-counter": true, "session-ended": true, "person-invited": true, "role-changed": true,
		"console-account-recovered": true, "restored": true, "access-requested": true, "backup-failed": true, "release-unverified": true, "release-newer": true,
		"web-certificate-ends": true, "web-certificate-ended": true, "web-certificate-refused": true, "server-certificate-changed": true, "server-certificate-ended": true,
		"record-limit": true, "record-trimmed": true, "record-broken": true, "alerts-channel-set": true, "alerts-channel-off": true, "alerts-groups": true}
	for kind, keys := range activityKinds {
		if alerting[kind] {
			continue
		}
		detail := map[string]string{}
		for _, key := range keys {
			detail[key] = roleAdmin
		}
		for _, d := range []map[string]string{nil, detail, {"why": string(terminalweb.ReasonIdentityChanged), "role": roleAdmin, "count": "99", "step": "passkeys-only"}} {
			if word, _ := alertOf(activityEntry{Kind: kind, Detail: d}); word != "" {
				t.Errorf("%s %v makes %q", kind, d, word)
			}
		}
	}
	// Every kind the sender has a sentence for is in a group the page has, but
	// for the one nobody can turn off.
	words := map[string]bool{}
	for _, kind := range alerts.Kinds() {
		if slices.Contains(alertGroups, alerts.Group(kind)) == (kind == "alerts-changed") || words[kind] {
			t.Errorf("kind %q in %q", kind, alerts.Group(kind))
		}
		words[kind] = true
	}
	if len(words) != 23 {
		t.Fatalf("%d kinds", len(words))
	}
}

// What arrives within a minute goes in one message, on every channel set up,
// counted by kind, with a link to each page once; it names nothing and no
// one.
func TestAlertsAreGatheredAndNameNothing(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/mail", goodMail)
	f.toldOfChanges(sender)
	alice := mustLookup(t, f.store, "alice")
	at := f.now
	// Through the page: alice invites an administrator.
	f.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": "mallory", "role": roleAdmin}), 200)
	f.happenedAt(at, activityEntry{Kind: "session-ended", Actor: alice.ID, Server: f.target.ID, ServerName: "prod-db-7", AccountName: "root-account",
		Source: "203.0.113.9", Detail: map[string]string{"why": string(terminalweb.ReasonIdentityChanged), "session": "s1"}})
	f.happenedAt(at, activityEntry{Kind: "access-requested", Actor: alice.ID, Detail: map[string]string{"reason": "secret reason words", "seconds": "3600"}})
	f.happenedAt(at.Add(20*time.Second), activityEntry{Kind: "access-requested", Detail: map[string]string{"reason": "another reason"}})
	f.happenedAt(at.Add(30*time.Second), activityEntry{Kind: "backup-failed", Detail: map[string]string{"why": "space"}})
	f.happenedAt(at, activityEntry{Kind: "command", Actor: alice.ID, Detail: map[string]string{"line": "cat /etc/shadow"}})
	f.deliver(alertGather)

	sent := sender.sent()
	if len(sent) != 2 || sent[0].Channel != alerts.Telegram || sent[1].Channel != alerts.Mail || textOf(sent[0]) != textOf(sent[1]) {
		t.Fatalf("sent %d: %+v", len(sent), sent)
	}
	want := "Keybash (127.0.0.1): 4 kinds of alert.\n\n" +
		"A session ended because a server showed another identity. At " + clock(at, f.now) + ".\n" +
		"Someone became an administrator. At " + clock(at, f.now) + ".\n" +
		"Open: " + origin + "/activity\n\n" +
		"A request for access waits for an answer. 2 since " + clock(at, f.now) + ".\n" +
		"Open: " + origin + "/requests\n\n" +
		"A backup failed. At " + clock(at.Add(30*time.Second), f.now) + ".\n" +
		"Open: " + origin + "/backups"
	if textOf(sent[0]) != want || subjectOf(sent[1]) != "Keybash (127.0.0.1): 4 kinds of alert" {
		t.Fatalf("the message:\n%s\nsubject %q\nwant:\n%s", textOf(sent[0]), subjectOf(sent[1]), want)
	}
	for _, name := range []string{"mallory", "alice", "prod-db-7", "root-account", "203.0.113.9", "secret reason", "another reason", "space", "shadow", testChat, "example.com"} {
		if strings.Contains(textOf(sent[0]), name) || strings.Contains(subjectOf(sent[1]), name) {
			t.Errorf("the message names %q", name)
		}
	}
	if v := alertsOf(t, f.alice); len(v.Sends) != 4 || v.Sends[0].Test || v.Sends[0].Outcome != "sent" || v.Failed {
		t.Fatalf("the sends listed: %+v", v.Sends)
	}
	if cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("the cursor did not move past what was delivered")
	}

	// Nothing new: no message. One kind alone: its sentence.
	f.deliver(alertGather)
	if len(sender.sent()) != 2 {
		t.Fatal("a message without anything new")
	}
	f.happened("access-requested", map[string]string{"reason": "x"})
	f.deliver(alertGather)
	sent = sender.sent()
	if len(sent) != 4 || textOf(sent[2]) != "Keybash (127.0.0.1): a request for access waits for an answer. At "+clock(f.now.Add(-alertGather), f.now)+".\nOpen: "+origin+"/requests" ||
		subjectOf(sent[3]) != "Keybash (127.0.0.1): a request for access waits for an answer" {
		t.Fatalf("one kind: %q / %q", textOf(sent[2]), subjectOf(sent[3]))
	}

	// Both channels off, then one set up again: what was recorded between
	// alerts nobody.
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}))
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "mail"}))
	f.happened("backup-failed", map[string]string{"why": "space"})
	f.deliver(alertGather)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.deliver(alertGather)
	f.deliver(alertGather)
	if sent := texts(sender, 4); len(sent) != 2 || !strings.Contains(sent[0], turnedOff) || !strings.Contains(sent[1], turnedOff) {
		t.Fatalf("what happened while no channel was set up alerted: %q", sent)
	}
	f.happened("restored", nil)
	f.deliver(alertGather)
	if sent := texts(sender, 6); len(sent) != 1 || !strings.HasPrefix(sent[0], "Keybash (127.0.0.1): a backup was restored. At ") {
		t.Fatalf("after setting up again: %q", sent)
	}
}

// At most one message a minute: what arrives after a pass waits for the next.
func TestAtMostOneMessageAMinute(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.setAlert("/api/alerts/mail", goodMail) // mail alone
	f.happened("backup-failed", map[string]string{"why": "space"})
	f.deliver(alertGather)
	f.happened("backup-failed", map[string]string{"why": "space"})
	f.deliver(30 * time.Second) // not due yet
	if len(sender.sent()) != 1 {
		t.Fatalf("%d messages within a minute", len(sender.sent()))
	}
	f.happened("backup-failed", map[string]string{"why": "space"})
	f.deliver(30 * time.Second)
	if sent := texts(sender, 0); len(sent) != 2 || !strings.HasPrefix(sent[1], "Keybash (127.0.0.1): a backup failed. 2 since ") {
		t.Fatalf("the next minute: %q", sent)
	}
}

// Each kind has its own pace: five messages a minute apart, then one every
// quarter of an hour while it goes on, each with the count since the last and
// until when more may wait. So a flood of one kind, whoever makes it, holds
// back no other.
func TestEachKindHasItsOwnPace(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	var told []int
	flood := func(from, to int) {
		t.Helper()
		for minute := from; minute <= to; minute++ {
			before := len(sender.sent())
			f.happened("access-requested", map[string]string{"reason": "x"})
			f.deliver(alertGather)
			if len(sender.sent()) != before {
				told = append(told, minute)
			}
		}
	}
	flood(1, 40)
	if !slices.Equal(told, []int{1, 2, 3, 4, 5, 16, 31}) {
		t.Fatalf("a flood of one kind was told at minutes %v", told)
	}
	sent, fifth := texts(sender, 0), f.now.Add(-35*alertGather)
	if strings.Contains(sent[3], "may wait") || !strings.Contains(sent[4], ". More of these may wait until "+clock(fifth.Add(11*alertGather), fifth)+".\nOpen: ") || !strings.Contains(sent[5], ": a request for access waits for an answer. 11 since ") {
		t.Fatalf("the flood's messages: %q", sent)
	}
	if cursorOf(t, f.store) >= int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("the cursor moved past what waits")
	}
	// Another kind in the middle of it is told in the next minute, with what
	// waits, and takes nothing from the flood's own pace.
	f.happened("role-changed", map[string]string{"role": roleAdmin})
	f.deliver(alertGather)
	if sent = texts(sender, len(told)); len(sent) != 1 || !strings.Contains(sent[0], "Someone became an administrator. At ") || !strings.Contains(sent[0], "A request for access waits for an answer. 9 since ") {
		t.Fatalf("an administrator made during a flood: %q", sent)
	}
	if cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("the cursor did not move once all was told")
	}
	told = nil
	flood(42, 61)
	if !slices.Equal(told, []int{46, 61}) {
		t.Fatalf("after the other kind, the flood was told at minutes %v", told)
	}
	// Quiet for as long as it takes, the kind starts again.
	f.deliver(alertsAtOnce * alertPace)
	told = nil
	flood(1, 6)
	if !slices.Equal(told, []int{1, 2, 3, 4, 5}) {
		t.Fatalf("after a quiet time, told at minutes %v", told)
	}
	// What comes less often than the pace is always told at once.
	f.deliver(alertsAtOnce * alertPace)
	before := len(sender.sent())
	for range 20 {
		f.happened("access-requested", map[string]string{"reason": "x"})
		f.deliver(alertPace)
	}
	if sent := texts(sender, before); len(sent) != 20 || strings.Contains(strings.Join(sent, ""), "may wait") {
		t.Fatalf("one every quarter of an hour: %d messages, %q", len(sent), sent[len(sent)-1])
	}
}

// A message no channel took is tried again after 1, 5, 15 and 60 minutes,
// then every hour; one channel taking it is enough; and it is dropped, the
// cursor moving past it, once all it holds is a day old.
func TestAMessageIsTriedAgainThenDropped(t *testing.T) {
	f := adminFixture(t)
	telegram, mail := &fakeSender{}, &fakeSender{}
	withSender(f, telegram)
	f.l.mu.Lock()
	f.l.alert.send = func(ctx context.Context, r alerts.Request) (alerts.Status, error) {
		if r.Channel == alerts.Mail {
			return mail.send(ctx, r)
		}
		return telegram.send(ctx, r)
	}
	f.l.mu.Unlock()
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/mail", goodMail)
	failed := func() bool {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		return f.l.alertsFailedLocked()
	}

	// Mail taking it while Telegram fails: delivered, nothing tried again,
	// and the dot shows Telegram failing.
	telegram.answer(alerts.Busy, nil)
	f.happened("backup-failed", map[string]string{"why": "space"})
	f.deliver(alertGather)
	if v := alertsOf(t, f.alice); !v.Failed || v.Sends[0].Channel != "mail" || v.Sends[0].Outcome != "sent" || v.Sends[1].Outcome != "busy" {
		t.Fatalf("the sends: %+v", v.Sends)
	}
	for range 70 {
		f.deliver(alertGather)
	}
	if len(telegram.sent()) != 1 || len(mail.sent()) != 1 || cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatalf("telegram tried %d times, mail %d", len(telegram.sent()), len(mail.sent()))
	}

	// Neither taking it: tried again after 1, 5, 15 and 60 minutes, then
	// hourly, on both, and the cursor waits.
	mail.answer(0, alerts.ErrUnavailable)
	f.happened("backup-failed", map[string]string{"why": "space"})
	var tries []int
	for minute := 1; minute <= 150; minute++ {
		before := len(telegram.sent())
		f.deliver(alertGather)
		if len(telegram.sent()) != before {
			tries = append(tries, minute)
		}
	}
	if !slices.Equal(tries, []int{1, 2, 7, 22, 82, 142}) || len(mail.sent()) != 1+len(tries) {
		t.Fatalf("tried at minutes %v, mail %d times", tries, len(mail.sent()))
	}
	if !failed() || cursorOf(t, f.store) >= int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("a failing message showed no dot, or moved the cursor")
	}
	// A day after the entry: dropped, without another try.
	before := len(telegram.sent())
	f.deliver(24*time.Hour - 150*time.Minute + alertGather)
	if len(telegram.sent()) != before || cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatalf("a day-old message: %d more tries, cursor %d of %d", len(telegram.sent())-before, cursorOf(t, f.store), head(t, f.store))
	}
}

// Only what Activity recorded after the first channel was set up alerts;
// a restart carries on from the cursor; turning the last channel off
// forgets it, and nothing recorded while it was off alerts.
func TestARestartCarriesOnFromTheCursor(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.happened("backup-failed", map[string]string{"why": "space"}) // before any channel
	if cursorOf(t, f.store) != -1 {
		t.Fatal("a cursor without a channel")
	}
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/mail", goodMail)
	// At the first channel's own entry: only the second's tells of a change.
	if cursorOf(t, f.store) != int64(head(t, f.store))-1 { // #nosec G115 -- a test's few entries
		t.Fatalf("the cursor started at %d, the head is %d", cursorOf(t, f.store), head(t, f.store))
	}
	f.deliver(alertGather)
	if sent := texts(sender, 0); len(sent) != 2 || !strings.HasPrefix(sent[0], "Keybash (127.0.0.1): where alerts go, or which are sent, was changed. At ") {
		t.Fatalf("an entry from before the channel alerted: %q", sent)
	}
	f.toldOfChanges(sender)
	sender.answer(alerts.Busy, nil)
	f.happened("access-requested", map[string]string{"reason": "x"})
	f.deliver(alertGather)
	waiting := cursorOf(t, f.store)
	if len(sender.sent()) != 2 || waiting >= int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("the failed message moved the cursor")
	}

	// A restart: the new gateway reads from the cursor and sends it.
	_ = f.l.Close()
	again, e := NewPersistent(origin, f.store)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = again.Close() })
	working := &fakeSender{}
	now := f.now
	again.mu.Lock()
	again.now = func() time.Time { return now }
	again.alert.send = working.send
	again.mu.Unlock()
	deliverAfter(t, again, &now, alertGather)
	if sent := texts(working, 0); len(sent) != 2 || !strings.HasPrefix(sent[0], "Keybash (127.0.0.1): a request for access waits for an answer. At ") {
		t.Fatalf("after the restart: %q", sent)
	}
	if cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("the cursor did not move after delivery")
	}
	f.happenedAt(now, activityEntry{Kind: "backup-failed", Detail: map[string]string{"why": "space"}})
	deliverAfter(t, again, &now, alertGather)
	if sent := texts(working, 2); len(sent) != 2 || !strings.HasPrefix(sent[0], "Keybash (127.0.0.1): a backup failed. At ") {
		t.Fatalf("what was delivered came again: %q", sent)
	}

	// Off forgets the cursor; set up again, it starts at the newest entry.
	if _, _, e := f.store.setAlerts(mustLookup(t, f.store, "alice").ID, true, activityEntry{Time: now.Unix(), Kind: "alerts-channel-off", Detail: map[string]string{"channel": "telegram"}},
		func(c *alertConfig) error { c.settings.Telegram, c.secrets.Token = nil, ""; return nil }); e != nil {
		t.Fatal(e)
	}
	if _, _, e := f.store.setAlerts(mustLookup(t, f.store, "alice").ID, true, activityEntry{Time: now.Unix(), Kind: "alerts-channel-off", Detail: map[string]string{"channel": "mail"}},
		func(c *alertConfig) error { c.settings.Mail, c.secrets.Password = nil, ""; return nil }); e != nil {
		t.Fatal(e)
	}
	if cursorOf(t, f.store) != -1 || f.store.moveAlertCursor(head(t, f.store)) == nil || cursorOf(t, f.store) != -1 {
		t.Fatal("a cursor outlived the last channel, or delivery made one")
	}
	f.happenedAt(now, activityEntry{Kind: "backup-failed", Detail: map[string]string{"why": "space"}})
	if _, _, e := f.store.setAlerts(mustLookup(t, f.store, "alice").ID, true, activityEntry{Time: now.Unix(), Kind: "alerts-channel-set", Detail: map[string]string{"channel": "telegram"}},
		func(c *alertConfig) error {
			c.settings.Telegram, c.secrets.Token = &telegramChannel{Chat: testChat}, testToken
			return nil
		}); e != nil {
		t.Fatal(e)
	}
	if cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("the cursor did not start at the newest entry")
	}
}

// An entry a day old, or in a group turned off, alerts nobody; the groups
// still on go on alerting, and what waited in a group turned off is
// dropped.
func TestLateEntriesAndGroupsTurnedOffMakeNoAlert(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.happenedAt(f.now.Add(-alertLate-time.Minute), activityEntry{Kind: "backup-failed", Detail: map[string]string{"why": "space"}})
	f.deliver(alertGather)
	if len(sender.sent()) != 0 || cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("a day-old entry alerted, or was not passed over")
	}
	f.setAlert("/api/alerts/groups", groupsBody("on", "off", "on"))
	f.toldOfChanges(sender)
	f.happened("access-requested", map[string]string{"reason": "x"})
	f.happenedAt(f.now.Add(-alertLate-time.Minute), activityEntry{Kind: "restored"}) // late, beside a fresh one: not counted
	f.happened("restored", nil)
	f.deliver(alertGather)
	if sent := texts(sender, 0); len(sent) != 1 || !strings.HasPrefix(sent[0], "Keybash (127.0.0.1): a backup was restored. At ") {
		t.Fatalf("with requests off: %q", sent)
	}
	sender.answer(alerts.Busy, nil)
	f.happened("release-unverified", nil)
	f.deliver(alertGather)
	f.reprove()
	f.setAlert("/api/alerts/groups", groupsBody("on", "off", "off"))
	sender.answer(alerts.Sent, nil)
	before := len(sender.sent())
	for range 10 {
		f.deliver(alertGather)
	}
	if sent := texts(sender, before); len(sent) != 1 || !strings.HasPrefix(sent[0], "Keybash (127.0.0.1): where alerts go, or which are sent, was changed. At ") || cursorOf(t, f.store) != int64(head(t, f.store)) { // #nosec G115 -- a test's few entries
		t.Fatal("what waited in a group turned off was still sent")
	}
}

// Every message the gateway makes is one the sender takes: every kind at once,
// more of one than a message can say, and entries and waits from before the
// host's clock was set back.
func TestEveryMessageIsOneTheSenderTakes(t *testing.T) {
	now := time.Now()
	pending, paces := map[string]alertCount{}, alertPaces{}
	for i, kind := range alerts.Kinds() {
		first := now.Add(-time.Hour)
		if i%2 == 1 {
			first = now.Add(time.Hour)
		}
		pending[kind] = alertCount{count: alerts.MaxCount - 1 + i, first: first.Unix(), last: first.Unix()}
		for range alertsAtOnce {
			paces.told(kind, now)
		}
	}
	m := alertMessage(pending, paces, now)
	if (alerts.Request{Channel: alerts.Telegram, Token: testToken, Chat: testChat, Message: m}).Check() != nil || len(m.Events) != 23 || m.Until <= now.Unix() {
		t.Fatalf("refused: %+v", m)
	}
	if first := m.Events[0]; first.Count != alerts.MaxCount-1 || first.Since != now.Add(-time.Hour).Unix() {
		t.Fatalf("the first: %+v", first)
	}
	if third := m.Events[3]; third.Count != alerts.MaxCount || third.Since != now.Unix() {
		t.Fatalf("too many of one, from before the clock was set back: %+v", third)
	}
	m = alertMessage(pending, paces, now.Add(-48*time.Hour))
	if (alerts.Request{Channel: alerts.Telegram, Token: testToken, Chat: testChat, Message: m}).Check() != nil || m.Until != m.At+alerts.MaxWait {
		t.Fatalf("refused once the clock was set back by two days: %+v", m)
	}
}

// The cursor moves only forward, never past the newest entry, and only
// while a channel is set up; delivery reads Activity in order, across
// blocks, a part at a time.
func TestTheCursorAndTheReading(t *testing.T) {
	f := adminFixture(t)
	withSender(f, &fakeSender{})
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	start := head(t, f.store)
	for i := range 400 {
		f.happened("command", map[string]string{"line": strings.Repeat("x", 200) + strconv.Itoa(i)})
	}
	last := head(t, f.store)
	var seen []uint64
	for after := start; ; {
		page, more, _, e := f.store.activityAfter(after, 64)
		if e != nil {
			t.Fatal(e)
		}
		for _, entry := range page {
			seen = append(seen, entry.Seq)
		}
		if !more {
			break
		}
		after = page[len(page)-1].Seq
	}
	if len(seen) != int(last-start) || seen[0] != start+1 || seen[len(seen)-1] != last || !slices.IsSorted(seen) { // #nosec G115 -- a test's few entries
		t.Fatalf("read %d entries from %d to %d", len(seen), seen[0], seen[len(seen)-1])
	}
	if page, more, _, _ := f.store.activityAfter(last, 64); len(page) != 0 || more {
		t.Fatal("read past the newest entry")
	}
	// Each entry is found by its number, wherever its block is.
	var blocks int
	_ = f.store.view(func(tx *bolt.Tx) error { blocks = tx.Bucket(recordWork.bucket).Stats().KeyN; return nil })
	if blocks < 4 {
		t.Fatalf("only %d blocks", blocks)
	}
	for seq := uint64(1); seq <= last; seq++ {
		if page, _, _, e := f.store.activityAfter(seq-1, 1); e != nil || len(page) != 1 || page[0].Seq != seq {
			t.Fatalf("entry %d read as %+v", seq, page)
		}
	}
	// A block that does not read is passed over; the rest still read, in
	// order.
	var key, original []byte
	_ = f.store.view(func(tx *bolt.Tx) error {
		c := tx.Bucket(recordWork.bucket).Cursor()
		c.Last()
		k, v := c.Prev()
		key, original = slices.Clone(k), slices.Clone(v)
		return nil
	})
	if e := f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(recordWork.bucket).Put(key, []byte("not a sealed block")) }); e != nil {
		t.Fatal(e)
	}
	page, _, _, e := f.store.activityAfter(start, 10000)
	if e != nil || len(page) == 0 || len(page) >= int(last-start) || page[len(page)-1].Seq != last || !slices.IsSortedFunc(page, func(a, b activityEntry) int { return int(a.Seq) - int(b.Seq) }) { // #nosec G115 -- a test's few entries
		t.Fatalf("around a broken block: %d entries", len(page))
	}
	if e = f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(recordWork.bucket).Put(key, original) }); e != nil {
		t.Fatal(e)
	}
	if f.store.moveAlertCursor(last+1) == nil || f.store.moveAlertCursor(last) != nil || f.store.moveAlertCursor(start) != nil || cursorOf(t, f.store) != int64(last) { // #nosec G115 -- a test's few entries
		t.Fatal("the cursor moved past the newest entry, or back")
	}
	f.deliver(alertGather)
	if check(t, f.store).Broken {
		t.Fatal("the record broke")
	}
}

// The daily check records a newer signed release once; Check now, the same
// release again, an older one or a list that does not verify record none.
func TestADailyCheckRecordsANewerReleaseOnce(t *testing.T) {
	f := adminFixture(t)
	f.l.mu.Lock()
	f.l.release.running = func() string { return "v0.2.0" }
	f.l.mu.Unlock()
	daily := activityEntry{Kind: "release-unverified"}
	f.l.mu.Lock()
	asked := f.l.noteLocked(&session{owner: mustLookup(t, f.store, "alice").ID}, "release-unverified")
	f.l.mu.Unlock()
	newer := func() []string {
		var out []string
		for _, e := range entries(t, f.store, activityFilter{Kinds: map[string]bool{"release-newer": true}}) {
			out = append(out, e.Detail["release"])
		}
		return out
	}
	f.l.finishReleaseCheck("v0.3.0", nil, asked)
	f.l.finishReleaseCheck("v0.1.0", nil, daily)
	f.l.finishReleaseCheck("v0.2.0", nil, daily)
	if got := newer(); len(got) != 0 {
		t.Fatalf("recorded %v", got)
	}
	f.l.finishReleaseCheck("v0.3.0", nil, daily)
	f.l.finishReleaseCheck("v0.3.0", nil, daily)
	f.l.finishReleaseCheck("v0.4.0", updates.ErrNotVerified, daily)
	f.l.finishReleaseCheck("v0.4.0", nil, daily)
	if got := newer(); !slices.Equal(got, []string{"v0.4.0", "v0.3.0"}) {
		t.Fatalf("recorded %v", got)
	}
}

// stepWall is at after somebody set the server's clock: its wall time moves,
// and what counts how long things took does not.
func stepWall(t *testing.T, at time.Time, by time.Duration) time.Time {
	t.Helper()
	was := at
	type layout struct {
		wall uint64
		ext  int64
		loc  *time.Location
	}
	(*layout)(unsafe.Pointer(&at)).wall += uint64(int64(by/time.Second) << 30) // #nosec G103 G115 -- a test's clock
	if at.Sub(was) != 0 || at.Round(0).Sub(was.Round(0)) != by {
		t.Fatalf("this Go keeps its times another way: %v, %v", at.Sub(was), at.Round(0).Sub(was.Round(0)))
	}
	return at
}

// The server's clock is set while a kind has had its share, which anybody can
// use up with refused sign-ins. What waits for nobody still goes at once.
func TestASetClockHoldsNoAlert(t *testing.T) {
	for _, by := range []time.Duration{0, 2 * time.Hour, -48 * time.Hour} {
		t.Run(by.String(), func(t *testing.T) {
			f := adminFixture(t)
			sender := &fakeSender{}
			withSender(f, sender)
			f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
			f.deliver(alertGather)
			refusals := map[string]string{"count": "20", "step": "password"}
			for range alertsAtOnce {
				f.happened("sign-in-refused", refusals)
				f.deliver(alertGather)
			}
			before := len(sender.sent())
			f.l.mu.Lock()
			f.now = stepWall(t, f.now, by)
			f.l.mu.Unlock()
			f.happened("sign-in-refused", refusals)
			f.happened("role-changed", map[string]string{"role": roleAdmin})
			f.deliver(alertGather)
			f.deliver(alertGather)
			sent := sender.sent()
			if len(sent) != before+1 {
				t.Fatalf("%d messages went, not one", len(sent)-before)
			}
			m := sent[before].Message
			if !slices.ContainsFunc(m.Events, func(e alerts.Event) bool { return e.Kind == "new-admin" }) || m.Until <= m.At {
				t.Errorf("told %+v", m)
			}
		})
	}
}
