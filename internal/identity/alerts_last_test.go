package identity

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
	bolt "go.etcd.io/bbolt"
)

// proveAlerts types a code for one change of the alerts, as the page does when
// a change is refused without one.
func (f *adminLab) proveAlerts() {
	f.t.Helper()
	f.alice.expect("POST", "/api/reauth/alerts", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.codes = f.codes[1:]
}

// stays keeps alice signed in, and just confirmed, through a test's hours.
func (f *adminLab) stays() {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	for _, s := range f.l.sessions {
		s.created, s.last, s.reauthUntil = f.now, f.now, f.now.Add(freshProof)
	}
}

// lastWordsWaiting is how many last words wait.
func lastWordsWaiting(l *Lab) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.alert.last.waiting)
}

const (
	turnedOff = ": alerts were turned off here. At "
	movedAway = ": where alerts go was changed. At "
)

// Once a channel is set up, each change of the alerts needs a code typed for
// it: a sign-in a minute ago is not enough, nor a code typed for something
// else, and one code allows one change. A change refused for what it holds, or
// that changes nothing, uses none up.
func TestAChangeOfTheAlertsNeedsItsOwnCode(t *testing.T) {
	f := adminFixture(t)
	withSender(f, &fakeSender{})
	telegram := func(chat, token string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/alerts/telegram", telegramBody(chat, token), status)
	}
	groups := func(security string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/alerts/groups", groupsBody(security, "on", "on"), status)
	}
	refused := func(when string) {
		t.Helper()
		before, entries := alertConfigOf(t, f.store), len(alertEntries(t, f.store))
		telegram("@somewhereelse", testToken2, 428)
		telegram(testChat, testToken2, 428)
		f.alice.expect("POST", "/api/alerts/mail", goodMail, 428)
		f.alice.expect("POST", "/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}), 428)
		if before.settings.groupOn("security") {
			groups("off", 428)
		} else {
			groups("on", 428)
		}
		after := alertConfigOf(t, f.store)
		if *after.settings.Telegram != *before.settings.Telegram || after.settings.Mail != nil || after.secrets != before.secrets ||
			!slices.Equal(after.settings.Off, before.settings.Off) || len(alertEntries(t, f.store)) != entries || lastWordsWaiting(f.l) != 0 {
			t.Fatalf("%s: a change without a code of its own was kept: %+v", when, after.settings)
		}
	}
	// Nothing to silence yet: the sign-in's own proof is enough.
	telegram(testChat, testToken, 204)
	refused("right after signing in")
	// Nothing changes, or what is sent is refused: no code is asked for.
	telegram(testChat, "", 204)
	groups("on", 204)
	telegram("not a chat", "", 400)

	// A code typed for another action is not for this one.
	f.reprove()
	refused("after a code for something else")
	// Nor is a wrong one for this one, or one typed in another sign-in.
	f.alice.expect("POST", "/api/reauth/alerts", inputJSON(map[string]string{"code": "000000"}), 401)
	f.alice.expect("POST", "/api/reauth/alerts", inputJSON(map[string]string{"code": "000000", "for": "x"}), 400)
	refused("after a wrong code")

	// Its own: one change, whatever was refused before it.
	f.advance(time.Minute)
	f.proveAlerts()
	telegram("not a chat", "", 400)
	telegram(testChat, "", 204)
	groups("off", 204)
	refused("after the change the code was for")
	// It lasts ten minutes, as every proof.
	f.advance(time.Minute)
	f.proveAlerts()
	f.advance(freshProof)
	f.reprove()
	refused("ten minutes after the code")
	f.advance(time.Minute)
	f.proveAlerts()
	f.alice.expect("POST", "/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}), 204)
	// Nothing is set up again: the same as at the start.
	telegram(testChat, testToken, 204)
}

// A channel turned off, or whose settings change, hears of it with the
// settings and the secret it had, whatever was changed. The page and what
// works now are not touched by how that ends, and the channels that stay are
// told in the next minute, whichever groups are on.
func TestASilencedChannelHearsOfIt(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	next := func() []alerts.Request {
		t.Helper()
		before := len(sender.sent())
		f.deliver(alertGather)
		return sender.sent()[before:]
	}
	is := func(r alerts.Request, channel alerts.Channel, to, secret, words string) {
		t.Helper()
		got, with := r.Chat, r.Token
		if r.Channel == alerts.Mail {
			got, with = strings.Join(r.To, " "), r.Password
		}
		if r.Channel != channel || got != to || with != secret || !strings.HasPrefix(textOf(r), "Keybash (127.0.0.1)"+words) || !strings.HasSuffix(textOf(r), "\nOpen: "+origin+"/activity") {
			t.Fatalf("to %q: %q, want %q to %q", got, textOf(r), words, to)
		}
	}
	const changed = ": where alerts go, or which are sent, was changed. At "

	// The first channel silences nobody, and tells nobody of itself.
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	if sent := next(); len(sent) != 0 || lastWordsWaiting(f.l) != 0 {
		t.Fatalf("the first channel told %+v", sent)
	}
	// Another chat: the old one hears it, and the new one that it changed.
	f.setAlert("/api/alerts/telegram", telegramBody("@somewhereelse", ""))
	at := f.now
	sent := next()
	if len(sent) != 2 {
		t.Fatalf("another chat: %+v", sent)
	}
	slices.SortFunc(sent, func(a, b alerts.Request) int { return strings.Compare(a.Chat, b.Chat) })
	is(sent[0], alerts.Telegram, testChat, testToken, movedAway)
	is(sent[1], alerts.Telegram, "@somewhereelse", testToken, changed)
	want := "Keybash (127.0.0.1): where alerts go was changed. At " + clock(at, at) +
		". This is the last message with the settings as they were: what was not sent yet is only in Activity.\nOpen: " + origin + "/activity"
	if textOf(sent[0]) != want {
		t.Fatalf("the last word:\n%s\nwant\n%s", textOf(sent[0]), want)
	}
	// Another bot: the old one still says it.
	f.setAlert("/api/alerts/telegram", telegramBody("@somewhereelse", testToken2))
	sent = next()
	slices.SortFunc(sent, func(a, b alerts.Request) int { return strings.Compare(a.Token, b.Token) })
	if len(sent) != 2 {
		t.Fatalf("another bot: %+v", sent)
	}
	is(sent[0], alerts.Telegram, "@somewhereelse", testToken, movedAway)
	is(sent[1], alerts.Telegram, "@somewhereelse", testToken2, changed)
	// A second channel silences nobody: both are told that it changed.
	f.setAlert("/api/alerts/mail", goodMail)
	if sent = next(); len(sent) != 2 {
		t.Fatalf("a second channel: %+v", sent)
	}
	is(sent[0], alerts.Telegram, "@somewhereelse", testToken2, changed)
	is(sent[1], alerts.Mail, "ops@example.com", testPassword, changed)
	// A recipient taken off, with every group off too.
	f.setAlert("/api/alerts/groups", groupsBody("off", "off", "off"))
	if sent = next(); len(sent) != 2 {
		t.Fatalf("every group off: %+v", sent)
	}
	is(sent[0], alerts.Telegram, "@somewhereelse", testToken2, changed)
	f.setAlert("/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", "", "alerts@example.com", "other@example.com"))
	sent = next()
	i := slices.IndexFunc(sent, func(r alerts.Request) bool { return strings.Contains(textOf(r), movedAway) })
	if len(sent) != 3 || i < 0 {
		t.Fatalf("another recipient: %+v", sent)
	}
	is(sent[i], alerts.Mail, "ops@example.com", testPassword, movedAway)
	if subjectOf(sent[i]) != "Keybash (127.0.0.1): where alerts go was changed" {
		t.Fatalf("the subject %q", subjectOf(sent[i]))
	}

	// Off, and it cannot be reached at first: the page lists nothing of it and
	// marks no channel, and the store holds no secret any more.
	sends := alertsOf(t, f.alice).Sends
	sender.answer(alerts.Busy, nil)
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}))
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "mail"}))
	from := len(sender.sent())
	f.deliver(alertGather)
	f.deliver(lastWordEvery)
	sent = sender.sent()[from:]
	if len(sent) != 2 {
		t.Fatalf("both off: %+v", sent)
	}
	is(sent[0], alerts.Telegram, "@somewhereelse", testToken2, turnedOff)
	is(sent[1], alerts.Mail, "other@example.com", testPassword, turnedOff)
	if v := alertsOf(t, f.alice); v.Failed || !slices.Equal(v.Sends, sends) {
		t.Fatalf("a last word is on the page: %+v", v.Sends[0])
	}
	_ = f.store.view(func(tx *bolt.Tx) error {
		if tx.Bucket(installationBucket).Get(alertSecretsKey) != nil {
			t.Error("the store keeps the secret of a channel turned off")
		}
		return nil
	})
	sender.answer(alerts.Sent, nil)
	f.deliver(time.Minute)
	f.deliver(time.Minute)
	if len(sender.sent()) != from+4 || lastWordsWaiting(f.l) != 0 {
		t.Fatalf("%d last words wait", lastWordsWaiting(f.l))
	}
}

// A last word that does not arrive is tried again after 1, 5 and 15 minutes
// and then forgotten with its secret; one the service refuses for good goes
// once. They leave ten seconds apart, the first of a channel stay, and a
// gateway that stops waits for none.
func TestALastWordIsTriedAgainThenForgotten(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	tries := func(minutes int) []int {
		t.Helper()
		var at []int
		for minute := range minutes {
			before := len(sender.sent())
			f.deliver(0)
			for _, r := range sender.sent()[before:] {
				if strings.Contains(textOf(r), turnedOff) {
					at = append(at, minute)
				}
			}
			f.advance(time.Minute)
			f.stays()
		}
		return at
	}
	off := func(status alerts.Status, e error) {
		t.Helper()
		f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
		sender.answer(status, e)
		f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}))
	}
	for _, passing := range []struct {
		status alerts.Status
		e      error
	}{{alerts.Busy, nil}, {alerts.Unreachable, nil}, {alerts.NoName, nil}, {0, alerts.ErrUnavailable}} {
		off(passing.status, passing.e)
		if at := tries(60); !slices.Equal(at, []int{0, 1, 6, 21}) || lastWordsWaiting(f.l) != 0 {
			t.Fatalf("%c %v: tried at minutes %v, %d wait", passing.status, passing.e, at, lastWordsWaiting(f.l))
		}
	}
	for _, status := range []alerts.Status{alerts.Sent, alerts.SentToSome, alerts.SignInRefused, alerts.RecipientRefused, alerts.Refused} {
		off(status, nil)
		if at := tries(30); !slices.Equal(at, []int{0}) || lastWordsWaiting(f.l) != 0 {
			t.Fatalf("%c: tried at minutes %v, %d wait", status, at, lastWordsWaiting(f.l))
		}
	}

	// Five changes one after another: the first three are heard of, where
	// people were reading, at ten seconds from each other.
	sender.answer(alerts.Sent, nil)
	f.setAlert("/api/alerts/telegram", telegramBody("@channel0", testToken))
	f.deliver(alertGather)
	from := len(sender.sent())
	f.l.mu.Lock()
	f.l.alert.last.next = f.now.Add(time.Second) // none leaves between the changes
	f.l.mu.Unlock()
	for i := range 5 {
		f.setAlert("/api/alerts/telegram", telegramBody("@channel"+string(rune('1'+i)), testToken))
	}
	f.setAlert("/api/alerts/mail", goodMail)
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "mail"}))
	var heard []string
	for second := range 60 {
		before := len(sender.sent())
		f.deliver(time.Second)
		for _, r := range sender.sent()[before:] {
			if strings.Contains(textOf(r), movedAway) || strings.Contains(textOf(r), turnedOff) {
				heard = append(heard, string(rune('0'+second/10))+r.Chat+r.Host)
			}
		}
	}
	if !slices.Equal(heard, []string{"0@channel0", "1@channel1", "2@channel2", "3smtp.example.com"}) || len(sender.sent())-from < 5 {
		t.Fatalf("heard %v", heard)
	}

	// The gateway stops while one is on its way, and while one waits.
	hold := make(chan struct{})
	f.l.mu.Lock()
	f.l.alert.send = func(ctx context.Context, _ alerts.Request) (alerts.Status, error) {
		select {
		case <-hold:
			return alerts.Sent, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	f.l.mu.Unlock()
	f.setAlert("/api/alerts/telegram", telegramBody("@channel8", testToken))
	f.setAlert("/api/alerts/telegram", telegramBody("@channel9", testToken))
	f.advance(lastWordEvery)
	f.l.mu.Lock()
	f.l.lastWordsDueLocked()
	sending := f.l.alert.last.sending
	f.l.mu.Unlock()
	closed := make(chan error, 1)
	go func() { closed <- f.l.Close() }()
	select {
	case e := <-closed:
		if e != nil || !sending {
			t.Fatalf("stopping: %v, sending %v", e, sending)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a last word keeps the gateway from stopping")
	}
}

// A channel that failed for hours and works again sends at once what waited:
// its settings saved again, or a test delivered on it, end the wait for the
// next try, also while a pass is under way.
func TestAMendedChannelSendsAtOnce(t *testing.T) {
	for name, mend := range map[string]func(*adminLab){
		"saved again": func(f *adminLab) {
			f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken2))
		},
		"a test delivered": func(f *adminLab) {
			f.alice.expect("POST", "/api/alerts/test", inputJSON(map[string]string{"channel": "telegram"}), 202)
			tested(f.t, f.l)
		},
	} {
		f := adminFixture(t)
		sender := &fakeSender{}
		withSender(f, sender)
		f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
		sender.answer(alerts.SignInRefused, nil)
		f.happened("backup-failed", map[string]string{"why": "space"})
		for range 100 {
			f.deliver(alertGather)
			f.stays()
		}
		// Saved again and still failing, it waits from the start: tried after
		// one, two and seven minutes.
		f.setAlert("/api/alerts/telegram", telegramBody("@otherchat", testToken))
		from := len(sender.sent())
		for range 7 {
			f.deliver(alertGather)
		}
		if tried := slices.DeleteFunc(texts(sender, from), func(text string) bool { return strings.Contains(text, movedAway) }); len(tried) != 3 {
			t.Fatalf("%s: saved again, tried %d times in seven minutes", name, len(tried))
		}
		sender.answer(alerts.Sent, nil)
		mend(f)
		f.happened("role-changed", map[string]string{"role": roleAdmin})
		from = len(sender.sent())
		f.deliver(alertGather)
		if sent := strings.Join(texts(sender, from), ""); !strings.Contains(sent, "Someone became an administrator.") || !strings.Contains(sent, "A backup failed.") {
			t.Fatalf("%s: the next minute sent %q", name, sent)
		}
		// The waits begin again with the next failure.
		sender.answer(alerts.Busy, nil)
		f.happened("backup-failed", map[string]string{"why": "space"})
		from = len(sender.sent())
		for range 7 {
			f.deliver(alertGather)
		}
		if tried := len(sender.sent()) - from; tried != 3 {
			t.Fatalf("%s: tried %d times in the seven minutes after", name, tried)
		}
	}

	// Mended while a pass that began before finds it failing: the next pass
	// tries again all the same.
	f := adminFixture(t)
	sender := &fakeSender{release: make(chan struct{})}
	withSender(f, sender)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	sender.answer(alerts.Busy, nil)
	f.l.mu.Lock()
	f.l.alert.delivery.failures = len(alertRetries)
	f.l.mu.Unlock()
	f.happened("backup-failed", map[string]string{"why": "space"})
	f.advance(alertGather)
	f.l.mu.Lock()
	f.l.everySecondLocked()
	f.l.mu.Unlock()
	for len(sender.sent()) == 0 {
		time.Sleep(time.Millisecond)
	}
	f.l.mu.Lock()
	f.l.noteSendLocked("telegram", true, alerts.Sent, nil)
	f.l.mu.Unlock()
	close(sender.release)
	waitDelivery(t, f.l)
	sender.answer(alerts.Sent, nil)
	f.deliver(alertGather)
	if sent := texts(sender, 1); len(sent) != 1 || !strings.Contains(sent[0], "a backup failed. At ") {
		t.Fatalf("mended during a pass: %q", sent)
	}
}

// A passkey proves it as a code does: one given for a change of the alerts
// allows one, one given for anything else allows none.
func TestAPasskeyConfirmsAChangeOfTheAlerts(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	p := newSoftPasskey(t, passkeyES256, false)
	c.add(p, "Work laptop")
	handle := mustLookup(t, f.s, "alice").Handle
	f.l.mu.Lock()
	f.l.alert.send = (&fakeSender{}).send
	f.l.mu.Unlock()
	c.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken), 204)
	c.expect("POST", "/api/reauth/passkey", signedJSON(p.next(t, c.confirmOptions(), handle)), 204)
	c.expect("POST", "/api/alerts/groups", groupsBody("off", "on", "on"), 428)
	c.expect("POST", "/api/reauth/passkey/alerts", "{}", 400)
	c.expect("POST", "/api/reauth/passkey/alerts", signedJSON(newSoftPasskey(t, passkeyES256, false).next(t, c.confirmOptions(), handle)), 401)
	c.expect("POST", "/api/alerts/groups", groupsBody("off", "on", "on"), 428)
	c.expect("POST", "/api/reauth/passkey/alerts", signedJSON(p.next(t, c.confirmOptions(), handle)), 204)
	c.expect("POST", "/api/alerts/groups", groupsBody("off", "on", "on"), 204)
	c.expect("POST", "/api/alerts/groups", groupsBody("on", "on", "on"), 428)
}
