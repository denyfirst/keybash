package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
	bolt "go.etcd.io/bbolt"
)

// fakeSender stands in for the sender: it checks each request as the real
// one does, keeps it, and answers what it is told.
type fakeSender struct {
	mu       sync.Mutex
	status   alerts.Status // zero: Sent
	err      error
	requests []alerts.Request
	release  chan struct{} // when set, a send waits for it
}

func (f *fakeSender) send(ctx context.Context, r alerts.Request) (alerts.Status, error) {
	if r.Check() != nil {
		return alerts.Invalid, alerts.ErrInvalid
	}
	f.mu.Lock()
	f.requests = append(f.requests, r)
	status, err, release := f.status, f.err, f.release
	f.mu.Unlock()
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return 0, alerts.ErrUnavailable
		}
	}
	if status == 0 && err == nil {
		status = alerts.Sent
	}
	return status, err
}

func (f *fakeSender) sent() []alerts.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

func (f *fakeSender) answer(status alerts.Status, err error) {
	f.mu.Lock()
	f.status, f.err = status, err
	f.mu.Unlock()
}

// withSender gives the fixture's gateway a sender.
func withSender(f *adminLab, sender *fakeSender) {
	f.l.mu.Lock()
	f.l.alert.send = sender.send
	f.l.mu.Unlock()
}

// holdAlerts keeps alerts from Activity from leaving by themselves, in a test
// that counts test messages: the gateway's own look goes on every second.
func holdAlerts(f *adminLab, hold bool) {
	f.l.mu.Lock()
	f.l.alert.delivery.running = hold
	f.l.mu.Unlock()
}

const (
	testToken    = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testToken2   = "987654321:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	testChat     = "-1001234567890"
	testPassword = "a mail password"
)

func telegramBody(chat, token string) string {
	return inputJSON(map[string]string{"chat": chat, "token": token})
}

func mailBody(server, port, username, password, from, to string) string {
	return inputJSON(map[string]string{"server": server, "port": port, "username": username, "password": password, "from": from, "to": to})
}

var goodMail = mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com", "ops@example.com")

func groupsBody(security, requests, health string) string {
	return inputJSON(map[string]string{"security": security, "requests": requests, "health": health})
}

func alertsOf(t *testing.T, c *custodyClient) alertsView {
	t.Helper()
	var v alertsView
	if json.Unmarshal(c.expect("GET", "/api/alerts", "", 200).Body.Bytes(), &v) != nil {
		t.Fatal("the alert settings are not JSON")
	}
	return v
}

// alertConfigOf reads both records as the store holds them.
func alertConfigOf(t *testing.T, s *Store) alertConfig {
	t.Helper()
	var c alertConfig
	if s.view(func(tx *bolt.Tx) error { var e error; c, _, e = s.alertConfig(tx); return e }) != nil {
		t.Fatal("the alert settings do not read")
	}
	return c
}

// reprove proves the administrator's factor again with the next unused code.
func (f *adminLab) reprove() {
	f.t.Helper()
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.codes = f.codes[1:]
}

// setAlert saves a change of the alerts, with a factor proved for it as the
// page asks for one.
func (f *adminLab) setAlert(path, body string) {
	f.t.Helper()
	f.l.mu.Lock()
	for _, s := range f.l.sessions {
		if s.username == "alice" {
			s.alertProof = f.now.Add(freshProof)
		}
	}
	f.l.mu.Unlock()
	f.alice.expect("POST", path, body, 204)
}

// tested waits for a started test to end.
func tested(t *testing.T, l *Lab) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		testing := l.alert.testing
		l.mu.Unlock()
		if !testing {
			return
		}
	}
	t.Fatal("the test did not end")
}

func alertEntries(t *testing.T, s *Store) []activityEntry {
	t.Helper()
	return entries(t, s, activityFilter{Kinds: map[string]bool{"alerts-channel-set": true, "alerts-channel-off": true, "alerts-groups": true, "alerts-test": true}})
}

func sessionFlags(t *testing.T, c *custodyClient) map[string]any {
	t.Helper()
	var data map[string]any
	if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &data) != nil {
		t.Fatal("session unreadable")
	}
	return data
}

// Only an administrator sees or changes alerts: an approver, an auditor and a
// user get 403 for every request, and nothing is saved or sent.
func TestOnlyAnAdministratorSetsAlerts(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	approver, _ := f.person("carol", roleApprover)
	auditor, _ := f.person("dave", roleAuditor)
	user, _ := f.person("erin", roleUser)
	for _, c := range []*custodyClient{approver, auditor, user} {
		c.expect("GET", "/api/alerts", "", 403)
		c.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken), 403)
		c.expect("POST", "/api/alerts/mail", goodMail, 403)
		c.expect("POST", "/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}), 403)
		c.expect("POST", "/api/alerts/groups", groupsBody("on", "off", "on"), 403)
		c.expect("POST", "/api/alerts/test", inputJSON(map[string]string{"channel": "telegram"}), 403)
		if _, told := sessionFlags(t, c)["alerts_failed"]; told {
			t.Fatal("a non-administrator was told of alerts")
		}
	}
	(&custodyClient{t: t, l: f.l}).expect("GET", "/api/alerts", "", 401)
	if c := alertConfigOf(t, f.store); c.settings.Telegram != nil || c.settings.Mail != nil || c.settings.Off != nil || len(sender.sent()) != 0 {
		t.Fatal("a refused request changed or sent something")
	}
	if v := alertsOf(t, f.alice); !v.Available || v.Telegram != nil || v.Mail != nil || len(v.Sends) != 0 || v.Failed ||
		!v.Groups["security"] || !v.Groups["requests"] || !v.Groups["health"] || len(v.Groups) != 3 {
		t.Fatalf("before anything is set up: %+v", v)
	}
	f.alice.expect("PUT", "/api/alerts", "{}", 404)
	f.alice.expect("GET", "/api/alerts/telegram", "", 404)
	f.alice.expect("POST", "/api/alerts/other", "{}", 404)
}

// Saving a channel, turning one off and choosing the groups each need the
// factor proved within ten minutes, are recorded with the channel or the
// groups alone, survive a restart, and write nothing when nothing changes.
func TestAlertSettingsNeedFreshProofAndAreRecorded(t *testing.T) {
	f := adminFixture(t)
	withSender(f, &fakeSender{})
	f.advance(freshProof)
	f.alice.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken), 428)
	f.alice.expect("POST", "/api/alerts/mail", goodMail, 428)
	f.alice.expect("POST", "/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}), 428)
	f.alice.expect("POST", "/api/alerts/groups", groupsBody("on", "off", "on"), 428)
	if c := alertConfigOf(t, f.store); c.settings.Telegram != nil || c.settings.Mail != nil || c.settings.Off != nil || len(alertEntries(t, f.store)) != 0 {
		t.Fatal("a change without fresh proof was saved or recorded")
	}
	f.reprove()
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken)) // the same: nothing written
	f.setAlert("/api/alerts/mail", goodMail)
	f.setAlert("/api/alerts/groups", groupsBody("on", "off", "on"))
	f.setAlert("/api/alerts/groups", groupsBody("on", "off", "on")) // the same
	v := alertsOf(t, f.alice)
	if v.Telegram == nil || v.Telegram.Chat != testChat || v.Mail == nil || v.Mail.Server != "smtp.example.com" || v.Mail.Port != 587 ||
		v.Mail.Username != "alerts" || v.Mail.From != "alerts@example.com" || !slices.Equal(v.Mail.To, []string{"ops@example.com"}) ||
		!v.Groups["security"] || v.Groups["requests"] || !v.Groups["health"] {
		t.Fatalf("after saving: %+v", v)
	}
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}))
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"})) // already off
	if v := alertsOf(t, f.alice); v.Telegram != nil || v.Mail == nil {
		t.Fatalf("after turning Telegram off: %+v", v)
	}

	found := alertEntries(t, f.store)
	alice := mustLookup(t, f.store, "alice").ID
	// Newest first: off, groups, mail, telegram.
	want := []struct {
		kind   string
		detail map[string]string
	}{
		{"alerts-channel-off", map[string]string{"channel": "telegram"}},
		{"alerts-groups", map[string]string{"security": "on", "requests": "off", "health": "on"}},
		{"alerts-channel-set", map[string]string{"channel": "mail"}},
		{"alerts-channel-set", map[string]string{"channel": "telegram"}},
	}
	if len(found) != len(want) {
		t.Fatalf("recorded %d entries: %+v", len(found), found)
	}
	for i, w := range want {
		if found[i].Kind != w.kind || found[i].Actor != alice || found[i].ActorName != "alice" || !mapsEqual(found[i].Detail, w.detail) {
			t.Errorf("entry %d: %+v, want %s %v", i, found[i], w.kind, w.detail)
		}
		line, _ := json.Marshal(found[i])
		for _, secret := range []string{testChat, testToken, testPassword, "smtp.example.com", "example.com", "alerts@"} {
			if strings.Contains(string(line), secret) {
				t.Errorf("entry %d holds %q", i, secret)
			}
		}
	}
	if check(t, f.store).Broken {
		t.Fatal("the record's chain broke")
	}

	// A gateway started on this store reads the settings and writes nothing.
	var before, after int
	_ = f.store.view(func(tx *bolt.Tx) error { before = tx.ID(); return nil })
	again, e := NewPersistent("https://127.0.0.1:8443", f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	_ = f.store.view(func(tx *bolt.Tx) error { after = tx.ID(); return nil })
	again.mu.Lock()
	restarted := again.alert.settings
	again.mu.Unlock()
	if restarted.Telegram != nil || restarted.Mail == nil || restarted.Mail.Server != "smtp.example.com" || !slices.Equal(restarted.Off, []string{"requests"}) || before != after {
		t.Fatalf("a restart read %+v, transactions %d→%d", restarted, before, after)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// A saved secret never comes back to a page; an empty field keeps it; turning
// the channel off forgets it, and then an empty field keeps nothing.
func TestASecretIsNeverShownAndAnEmptyFieldKeepsIt(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/mail", goodMail)
	for _, path := range []string{"/api/alerts", "/api/session", "/api/installation"} {
		body := f.alice.expect("GET", path, "", 200).Body.String()
		if strings.Contains(body, testToken) || strings.Contains(body, strings.Split(testToken, ":")[1]) || strings.Contains(body, testPassword) {
			t.Fatalf("%s told a secret: %s", path, body)
		}
	}
	// An empty token keeps the saved one; the chat changes.
	f.setAlert("/api/alerts/telegram", telegramBody("@keybashalerts", ""))
	f.setAlert("/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", "", "alerts@example.com", "second@example.com"))
	if c := alertConfigOf(t, f.store); c.secrets.Token != testToken || c.secrets.Password != testPassword || c.settings.Telegram.Chat != "@keybashalerts" || !slices.Equal(c.settings.Mail.To, []string{"second@example.com"}) {
		t.Fatalf("an empty secret did not keep the saved one: %+v", c.settings)
	}
	// A new one replaces it.
	f.setAlert("/api/alerts/telegram", telegramBody("@keybashalerts", testToken2))
	if alertConfigOf(t, f.store).secrets.Token != testToken2 {
		t.Fatal("a new token did not replace the saved one")
	}
	// Off forgets it; an empty field then keeps nothing.
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}))
	if c := alertConfigOf(t, f.store); c.secrets.Token != "" || c.secrets.Password != testPassword {
		t.Fatal("turning Telegram off did not forget its token, or forgot the password")
	}
	f.alice.expect("POST", "/api/alerts/telegram", telegramBody(testChat, ""), 400)
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "mail"}))
	_ = f.store.view(func(tx *bolt.Tx) error {
		if tx.Bucket(installationBucket).Get(alertSecretsKey) != nil {
			t.Error("the secrets record stayed with no secret left")
		}
		return nil
	})
	f.alice.expect("POST", "/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", "", "alerts@example.com", "ops@example.com"), 400)
}

// The saved mail password goes only where it was given for: another server,
// port or username needs one typed, and until then nothing changes, nothing
// is recorded and alerts keep going to the server set up. A changed sender or
// recipient, and the same server written another way, keep it.
func TestTheMailPasswordStaysWithItsServer(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	const from, to = "alerts@example.com", "ops@example.com"
	f.setAlert("/api/alerts/mail", goodMail)
	for name, body := range map[string]string{
		"another server":                 mailBody("smtp.example.net", "587", "alerts", "", from, to),
		"a server under it":              mailBody("x.smtp.example.com", "587", "alerts", "", from, to),
		"another port":                   mailBody("smtp.example.com", "465", "alerts", "", from, to),
		"another username":               mailBody("smtp.example.com", "587", "Alerts", "", from, to),
		"another server and a recipient": mailBody("smtp.example.net", "587", "alerts", "", from, "second@example.com"),
	} {
		f.alice.expect("POST", "/api/alerts/mail", body, 409)
		if c := alertConfigOf(t, f.store); c.settings.Mail.Server != "smtp.example.com" || c.settings.Mail.Port != 587 || c.settings.Mail.Username != "alerts" ||
			!slices.Equal(c.settings.Mail.To, []string{to}) || c.secrets.Password != testPassword {
			t.Fatalf("%s: a refused change was saved: %+v", name, c.settings.Mail)
		}
	}
	if found := alertEntries(t, f.store); len(found) != 1 {
		t.Fatalf("a refused change was recorded: %+v", found)
	}
	f.alice.expect("POST", "/api/alerts/test", inputJSON(map[string]string{"channel": "mail"}), 202)
	tested(t, f.l)
	if r := sender.sent()[0]; r.Host != "smtp.example.com" || r.Port != 587 || r.Password != testPassword {
		t.Fatalf("after refused changes a test goes to %s", r.Host)
	}
	// The same place, however it is typed, keeps it, whoever sends and gets.
	f.setAlert("/api/alerts/mail", mailBody(" SMTP.Example.COM ", "587", " alerts ", "", "keybash@example.com", "second@example.com"))
	if c := alertConfigOf(t, f.store); c.secrets.Password != testPassword || c.settings.Mail.From != "keybash@example.com" || !slices.Equal(c.settings.Mail.To, []string{"second@example.com"}) {
		t.Fatalf("the same server did not keep its password: %+v", c.settings.Mail)
	}
	// With its own password another server is saved, and the first is gone.
	f.setAlert("/api/alerts/mail", mailBody("smtp.example.net", "465", "other", "another password", from, to))
	if c := alertConfigOf(t, f.store); c.settings.Mail.Server != "smtp.example.net" || c.secrets.Password != "another password" {
		t.Fatalf("another server with its password: %+v", c.settings.Mail)
	}
	f.setAlert("/api/alerts/mail", goodMail)
	// Without fresh proof the code comes first, whatever is changed.
	f.advance(freshProof)
	f.alice.expect("POST", "/api/alerts/mail", mailBody("smtp.example.net", "587", "alerts", "", from, to), 428)
}

// Twenty test messages in any 24 hours, for every administrator and both
// channels together: past them a test waits, and is neither sent, recorded
// nor counted. Alerts go on.
func TestTestMessagesAreBoundedADay(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	holdAlerts(f, true)
	second, _ := f.person("erin", roleAdmin)
	body := func(channel string) string { return inputJSON(map[string]string{"channel": channel}) }
	// A test of a channel not set up counts for nothing.
	f.alice.expect("POST", "/api/alerts/test", body("mail"), 409)
	f.reprove()
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/mail", goodMail)
	began := f.now
	for i := range alertTestsADay {
		who, channel := f.alice, "telegram"
		if i%2 == 1 {
			who, channel = second, "mail"
		}
		who.expect("POST", "/api/alerts/test", body(channel), 202)
		tested(t, f.l)
		f.advance(30 * time.Second)
	}
	if alertTestsADay != 20 || len(sender.sent()) != 20 || len(f.l.alert.tests) != 20 {
		t.Fatalf("%d tests went", len(sender.sent()))
	}
	// The next waits until the first is a day old, for everyone.
	recorded := len(alertEntries(t, f.store))
	left := int((24*time.Hour - 10*time.Minute) / time.Second)
	for _, who := range []*custodyClient{f.alice, second} {
		if got := who.expect("POST", "/api/alerts/test", body("telegram"), 429).Header().Get("Retry-After"); got != strconv.Itoa(left) {
			t.Fatalf("the 21st test waits %q seconds, want %d", got, left)
		}
		if v := alertsOf(t, who); v.Wait != left {
			t.Fatalf("the page waits %d seconds, want %d", v.Wait, left)
		}
	}
	if len(sender.sent()) != 20 || len(alertEntries(t, f.store)) != recorded {
		t.Fatal("a refused test was sent or recorded")
	}
	// Alerts are not tests: one still goes.
	holdAlerts(f, false)
	f.happened("backup-failed", map[string]string{"why": "space"})
	f.deliver(alertGather)
	if sent := sender.sent(); len(sent) != 22 || strings.Contains(textOf(sent[20]), "a test message") {
		t.Fatalf("%d sends after an alert, want one on each channel", len(sent)-20)
	}
	// A day after the first there is room for one, and for the next half a
	// minute later, as they went.
	f.advance(began.Add(24*time.Hour - time.Second).Sub(f.now))
	wait := func() time.Duration { f.l.mu.Lock(); defer f.l.mu.Unlock(); return f.l.alertTestWaitLocked() }
	if wait() != time.Second {
		t.Fatalf("a second before the day ends the wait is %v", wait())
	}
	f.advance(time.Second)
	f.alice.login()
	f.alice.session("challenge")
	f.alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.session("ready")
	f.alice.expect("POST", "/api/alerts/test", body("telegram"), 202)
	tested(t, f.l)
	if got := f.alice.expect("POST", "/api/alerts/test", body("telegram"), 429).Header().Get("Retry-After"); got != "30" {
		t.Fatalf("the test after it waits %q seconds, want 30", got)
	}
	f.advance(30 * time.Second)
	f.alice.expect("POST", "/api/alerts/test", body("telegram"), 202)
	tested(t, f.l)
	if len(f.l.alert.tests) != 20 {
		t.Fatalf("%d tests are remembered", len(f.l.alert.tests))
	}
}

// Settings are checked as the sender checks them before anything is saved:
// a value no header or address may carry, a host that is an address, a port
// but 465 or 587, more than ten recipients or one twice. Spaces around a
// value and capitals in a domain are taken, as the sender wants them.
func TestAlertSettingsAreCheckedBeforeSaving(t *testing.T) {
	f := adminFixture(t)
	withSender(f, &fakeSender{})
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = "ops" + string(rune('a'+i)) + "@example.com"
	}
	bad := []struct{ path, body string }{
		{"/api/alerts/telegram", telegramBody("", testToken)},
		{"/api/alerts/telegram", telegramBody("chat", testToken)},
		{"/api/alerts/telegram", telegramBody("-0", testToken)},
		{"/api/alerts/telegram", telegramBody(testChat, "123:short")},
		{"/api/alerts/telegram", telegramBody(testChat, "123456789:AAAAAAAAAAAAAAAAAAAA/AAAAAAAAAAAAAA")},
		{"/api/alerts/telegram", telegramBody(testChat, "123456789:AAAAAAAAAAAAAAAAAAAA?AAAAAAAAAAAAAA")},
		{"/api/alerts/telegram", telegramBody(testChat, "")},
		{"/api/alerts/telegram", inputJSON(map[string]string{"chat": testChat})},
		{"/api/alerts/telegram", inputJSON(map[string]string{"chat": testChat, "token": testToken, "other": "x"})},
		{"/api/alerts/mail", mailBody("smtp.example.com", "25", "alerts", testPassword, "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "", "alerts", testPassword, "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("192.0.2.1", "587", "alerts", testPassword, "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("localhost", "587", "alerts", testPassword, "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com:25", "587", "alerts", testPassword, "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "", testPassword, "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "al\rerts", testPassword, "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", strings.Repeat("p", 257), "alerts@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "Keybash <alerts@example.com>", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com\r\nBcc: x@example.com", "ops@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com", "")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com", "ops@example.com\r\nBcc: x@example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com", strings.Join(eleven, ","))},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com", "ops@example.com, OPS@Example.com")},
		{"/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com", "<ops@example.com>")},
		{"/api/alerts/groups", groupsBody("on", "maybe", "on")},
		{"/api/alerts/groups", inputJSON(map[string]string{"security": "on", "requests": "on"})},
		{"/api/alerts/groups", inputJSON(map[string]string{"security": "on", "requests": "on", "health": "on", "commands": "on"})},
		{"/api/alerts/off", inputJSON(map[string]string{"channel": "sms"})},
		{"/api/alerts/off", "{}"},
	}
	for _, c := range bad {
		f.advance(4 * time.Second) // under the administrator's twenty changes a minute
		f.alice.expect("POST", c.path, c.body, 400)
	}
	if c := alertConfigOf(t, f.store); c.settings.Telegram != nil || c.settings.Mail != nil || c.settings.Off != nil || len(alertEntries(t, f.store)) != 0 {
		t.Fatal("a refused setting was saved or recorded")
	}
	// Spaces around values, capitals in names, and recipients by commas,
	// semicolons, spaces or lines.
	f.alice.expect("POST", "/api/alerts/mail", mailBody(" SMTP.Example.COM ", "465", " alerts ", testPassword, " Alerts@Example.COM ",
		"Ops@Example.com;second@example.com\nthird@EXAMPLE.org  fourth@example.net,"), 204)
	f.setAlert("/api/alerts/telegram", telegramBody(" @keybash_alerts ", " "+testToken+"\n"))
	c := alertConfigOf(t, f.store)
	if m := c.settings.Mail; m.Server != "smtp.example.com" || m.Username != "alerts" || m.From != "Alerts@example.com" ||
		!slices.Equal(m.To, []string{"Ops@example.com", "second@example.com", "third@example.org", "fourth@example.net"}) {
		t.Fatalf("saved %+v", m)
	}
	if c.settings.Telegram.Chat != "@keybash_alerts" || c.secrets.Token != testToken {
		t.Fatalf("saved %+v", c.settings.Telegram)
	}
	ten := mailBody("smtp.example.com", "465", "alerts", "", "alerts@example.com", strings.Join(eleven[:10], " "))
	f.setAlert("/api/alerts/mail", ten)
}

// A test goes to a channel set up, with fixed sentences and the page's link,
// and is recorded before it leaves: one at a time, at most one every ten
// seconds, for an administrator without fresh proof.
func TestATestAlertGoesToTheChannelSetUp(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{release: make(chan struct{})}
	withSender(f, sender)
	holdAlerts(f, true)
	test := func(channel string, status int) alertsView {
		t.Helper()
		var v alertsView
		body := f.alice.expect("POST", "/api/alerts/test", inputJSON(map[string]string{"channel": channel}), status).Body.Bytes()
		if status == 202 && json.Unmarshal(body, &v) != nil {
			t.Fatal("a started test is not JSON")
		}
		return v
	}
	test("telegram", 409)
	test("mail", 409)
	test("sms", 400)
	f.alice.expect("POST", "/api/alerts/test", "{}", 400)
	if len(alertEntries(t, f.store)) != 0 || alertsOf(t, f.alice).Wait != 0 {
		t.Fatal("a refused test was recorded or counted")
	}
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/mail", mailBody("smtp.example.com", "587", "alerts", testPassword, "alerts@example.com", "ops@example.com, second@example.com"))
	// Fresh proof is not needed for a test.
	f.advance(freshProof)
	if v := test("telegram", 202); !v.Testing || v.Wait != 10 {
		t.Fatalf("a started test: %+v", v)
	}
	// Recorded before it leaves: the sender still holds it.
	if found := alertEntries(t, f.store); len(found) != 3 || found[0].Kind != "alerts-test" || found[0].Detail["channel"] != "telegram" || found[0].ActorName != "alice" {
		t.Fatalf("recorded %+v", found)
	}
	// One at a time: past the ten seconds, a second test waits while the
	// first runs.
	f.advance(alertTestEvery)
	test("mail", 429)
	close(sender.release)
	tested(t, f.l)
	v := alertsOf(t, f.alice)
	if v.Testing || len(v.Sends) != 1 || v.Sends[0].Channel != "telegram" || !v.Sends[0].Test || v.Sends[0].Outcome != "sent" || v.Failed {
		t.Fatalf("after a test: %+v", v)
	}
	test("mail", 202)
	tested(t, f.l)
	// At most one every ten seconds.
	test("telegram", 429)
	f.advance(9 * time.Second)
	if alertsOf(t, f.alice).Wait != 1 {
		t.Fatal("the wait is not counted down")
	}
	f.advance(time.Second)
	test("telegram", 202)
	tested(t, f.l)

	sent := sender.sent()
	if len(sent) != 3 || sent[2].Channel != alerts.Telegram {
		t.Fatalf("sent %d", len(sent))
	}
	const text = "Keybash (127.0.0.1): a test message from the Alerts page. Alerts will come here.\nOpen: https://127.0.0.1:8443/alerts"
	if r := sent[0]; r.Channel != alerts.Telegram || r.Token != testToken || r.Chat != testChat || textOf(r) != text {
		t.Fatalf("the Telegram test: %+v", r)
	}
	if r := sent[1]; r.Channel != alerts.Mail || r.Host != "smtp.example.com" || r.Port != 587 || r.Username != "alerts" || r.Password != testPassword ||
		r.From != "alerts@example.com" || !slices.Equal(r.To, []string{"ops@example.com", "second@example.com"}) || subjectOf(r) != "Keybash (127.0.0.1): a test message" || textOf(r) != text {
		t.Fatalf("the mail test: %+v", r)
	}
}

// A send that was not delivered shows on the page and as the menu's dot,
// for administrators, until a send on that channel is delivered or the
// channel is turned off. Every status has its word; the page lists the last
// twenty sends, newest first.
func TestAFailedSendShowsUntilOneIsDelivered(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	auditor, _ := f.person("dave", roleAuditor)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	testOn := func(channel string) {
		t.Helper()
		f.advance(alertTestEvery)
		// How many go in a day has a test of its own.
		f.l.mu.Lock()
		f.l.alert.tests = nil
		f.l.mu.Unlock()
		f.alice.expect("POST", "/api/alerts/test", inputJSON(map[string]string{"channel": channel}), 202)
		tested(t, f.l)
	}
	test := func() { t.Helper(); testOn("telegram") }
	if v := alertsOf(t, f.alice); v.Failing == nil || len(v.Failing) != 0 {
		t.Fatalf("before any send: %+v", v)
	}
	sender.answer(alerts.SignInRefused, nil)
	test()
	if v := alertsOf(t, f.alice); !v.Failed || !slices.Equal(v.Failing, []string{"telegram"}) || v.Sends[0].Outcome != "sign-in-refused" || sessionFlags(t, f.alice)["alerts_failed"] != true {
		t.Fatalf("after a refused send: %+v", v)
	}
	if _, told := sessionFlags(t, auditor)["alerts_failed"]; told {
		t.Fatal("an auditor was told")
	}
	sender.answer(0, alerts.ErrUnavailable)
	test()
	if v := alertsOf(t, f.alice); !v.Failed || v.Sends[0].Outcome != "unavailable" {
		t.Fatalf("after no answer: %+v", v)
	}
	sender.answer(alerts.SentToSome, nil)
	test()
	if v := alertsOf(t, f.alice); v.Failed || len(v.Failing) != 0 || v.Sends[0].Outcome != "sent-to-some" {
		t.Fatalf("after a delivered send: %+v", v)
	}
	if _, told := sessionFlags(t, f.alice)["alerts_failed"]; told {
		t.Fatal("the dot stayed after a delivered send")
	}
	sender.answer(alerts.Busy, nil)
	test()
	f.setAlert("/api/alerts/off", inputJSON(map[string]string{"channel": "telegram"}))
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	if v := alertsOf(t, f.alice); v.Failed || len(v.Failing) != 0 {
		t.Fatal("a failure outlived its channel")
	}
	// Each channel is marked on its own: mail failing beside Telegram
	// working is mail's mark alone, until mail delivers.
	f.setAlert("/api/alerts/mail", goodMail)
	sender.answer(alerts.Sent, nil)
	test()
	sender.answer(alerts.NoTLS, nil)
	testOn("mail")
	if v := alertsOf(t, f.alice); !v.Failed || !slices.Equal(v.Failing, []string{"mail"}) || v.Sends[0].Channel != "mail" || v.Sends[0].Outcome != "no-tls" {
		t.Fatalf("after mail failed beside Telegram: %+v", v)
	}
	sender.answer(alerts.Sent, nil)
	testOn("mail")
	if v := alertsOf(t, f.alice); v.Failed || len(v.Failing) != 0 {
		t.Fatalf("after mail delivered: %+v", v)
	}
	for range 25 {
		test()
	}
	if v := alertsOf(t, f.alice); len(v.Sends) != alertSendsKept || v.Sends[0].Time < v.Sends[19].Time {
		t.Fatalf("%d sends listed", len(v.Sends))
	}

	words := map[string]bool{}
	for _, status := range []alerts.Status{alerts.Sent, alerts.SentToSome, alerts.Invalid, alerts.NoName, alerts.NotPublic, alerts.Unreachable, alerts.Untrusted,
		alerts.NoTLS, alerts.NoPassword, alerts.SignInRefused, alerts.SenderRefused, alerts.RecipientRefused, alerts.Refused, alerts.Busy} {
		word := alertOutcome(status, nil)
		if word == "unavailable" || words[word] {
			t.Errorf("status %c has the word %q", status, word)
		}
		words[word] = true
	}
	if alertOutcome('?', nil) != "unavailable" || alertOutcome(alerts.Invalid, alerts.ErrInvalid) != "invalid" || alertOutcome(0, errors.New("x")) != "unavailable" {
		t.Fatal("an unknown status or an error has another word")
	}
}

// Without the sender (a host install.sh did not set up, or a lab), the page
// is told so, and nothing is saved or sent.
func TestNoSenderNoAlerts(t *testing.T) {
	f := adminFixture(t)
	if v := alertsOf(t, f.alice); v.Available {
		t.Fatalf("a lab without a sender: %+v", v)
	}
	f.alice.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken), 503)
	f.alice.expect("POST", "/api/alerts/test", inputJSON(map[string]string{"channel": "telegram"}), 503)
	if alertConfigOf(t, f.store).settings.Telegram != nil {
		t.Fatal("the setting was written")
	}
	if SendAlerts("")(f.l) == nil {
		t.Fatal("an empty socket path was accepted")
	}
	l := &Lab{}
	if SendAlerts(alerts.Socket)(l) != nil || SendAlerts(alerts.Socket)(l) == nil {
		t.Fatal("SendAlerts is not set once")
	}
}

// Settings that do not read are not shown as nothing set up: an administrator
// would take it for a choice, while no alert goes out.
func TestAlertSettingsThatDoNotReadAreShownAsThat(t *testing.T) {
	f := adminFixture(t)
	withSender(f, &fakeSender{})
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	shown := func(l *Lab) (v alertsView) {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.alertsViewLocked()
	}
	if v := shown(f.l); v.Unread || v.Failed || v.Telegram == nil {
		t.Fatalf("settings that read are shown as %+v", v)
	}
	if f.store.update(func(tx *bolt.Tx) error {
		return tx.Bucket(installationBucket).Put(alertsKey, []byte("not a sealed record"))
	}) != nil {
		t.Fatal("fixture write failed")
	}
	next, e := NewPersistent("https://127.0.0.1:8443", f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	if v := shown(next); !v.Unread || !v.Failed || v.Telegram != nil {
		t.Fatalf("settings that do not read are shown as %+v", v)
	}
}

// The three records are checked like every record: each must read, they
// must agree, and none reads in another's place.
func TestTheAlertRecordsAreCheckedLikeEveryRecord(t *testing.T) {
	f := adminFixture(t)
	withSender(f, &fakeSender{})
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.setAlert("/api/alerts/mail", goodMail)
	verify := func() error {
		return f.store.view(func(tx *bolt.Tx) error { _, e := f.store.verifyAll(tx); return e })
	}
	if e := verify(); e != nil {
		t.Fatalf("a store with the alert settings does not verify: %v", e)
	}
	var settings, secrets, cursor []byte
	_ = f.store.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(installationBucket)
		settings, secrets, cursor = slices.Clone(b.Get(alertsKey)), slices.Clone(b.Get(alertSecretsKey)), slices.Clone(b.Get(alertCursorKey))
		return nil
	})
	if cursor == nil {
		t.Fatal("no cursor with channels set up")
	}
	put := func(key []byte, value []byte) {
		t.Helper()
		if f.store.update(func(tx *bolt.Tx) error {
			if value == nil {
				return tx.Bucket(installationBucket).Delete(key)
			}
			return tx.Bucket(installationBucket).Put(key, value)
		}) != nil {
			t.Fatal("fixture write failed")
		}
	}
	refused := func(why string) {
		t.Helper()
		if verify() == nil {
			t.Errorf("%s verified", why)
		}
		if s, e := f.store.alertSettingsNow(); e == nil || s.Telegram != nil || s.Mail != nil {
			t.Errorf("%s read as set up, or as nothing set up", why)
		}
	}
	restore := func() { put(alertsKey, settings); put(alertSecretsKey, secrets); put(alertCursorKey, cursor) }

	put(alertsKey, secrets)
	refused("the secrets record under the settings' key")
	restore()
	put(alertSecretsKey, settings)
	refused("the settings record under the secrets' key")
	restore()
	put(alertSecretsKey, nil)
	refused("channels without their secrets")
	restore()
	put(alertsKey, nil)
	refused("secrets without their channels")
	restore()
	tampered := slices.Clone(secrets)
	tampered[len(tampered)/2] ^= 1
	put(alertSecretsKey, tampered)
	refused("a tampered secrets record")
	restore()
	put(alertCursorKey, nil)
	refused("channels without their cursor")
	restore()
	put(alertCursorKey, settings)
	refused("the settings record under the cursor's key")
	restore()
	put(alertsKey, cursor)
	refused("the cursor record under the settings' key")
	restore()
	tampered = slices.Clone(cursor)
	tampered[len(tampered)/2] ^= 1
	put(alertCursorKey, tampered)
	refused("a tampered cursor")
	restore()

	// Records this version never writes, sealed properly, are refused too.
	sealed := func(seal string, plain string) []byte {
		t.Helper()
		var out []byte
		if f.store.update(func(tx *bolt.Tx) error {
			var e error
			out, e = f.store.seal(tx, seal, f.store.instance, f.store.instance, 7, []byte(plain))
			return e
		}) != nil {
			t.Fatal("fixture seal failed")
		}
		return out
	}
	// Each case has the cursor exactly when it has a channel, or as given.
	for _, c := range []struct{ why, settings, secrets, cursor string }{
		{"groups out of order", `{"off":["health","security"]}`, "", ""},
		{"an unknown group", `{"off":["commands"]}`, "", ""},
		{"a group twice", `{"off":["health","health"]}`, "", ""},
		{"an unknown field", `{"other":1}`, "", ""},
		{"a chat the sender refuses", `{"telegram":{"chat":"x"}}`, `{"token":"` + testToken + `"}`, `{"seq":1}`},
		{"an empty secrets record", `{}`, `{}`, ""},
		{"a secret without its channel", `{}`, `{"password":"x"}`, ""},
		{"a cursor without a channel", `{}`, "", `{"seq":1}`},
		{"an unknown field in the cursor", `{"telegram":{"chat":"` + testChat + `"}}`, `{"token":"` + testToken + `"}`, `{"seq":1,"other":1}`},
		{"a cursor that is no number", `{"telegram":{"chat":"` + testChat + `"}}`, `{"token":"` + testToken + `"}`, `{"seq":"1"}`},
	} {
		put(alertsKey, sealed(alertsSeal, c.settings))
		if c.secrets == "" {
			put(alertSecretsKey, nil)
		} else {
			put(alertSecretsKey, sealed(alertSecretsSeal, c.secrets))
		}
		if c.cursor == "" {
			put(alertCursorKey, nil)
		} else {
			put(alertCursorKey, sealed(alertCursorSeal, c.cursor))
		}
		if verify() == nil {
			t.Errorf("%s verified", c.why)
		}
		restore()
	}
	// The same records, well formed, verify: the cases fail for their reason.
	put(alertsKey, sealed(alertsSeal, `{"telegram":{"chat":"`+testChat+`"}}`))
	put(alertSecretsKey, sealed(alertSecretsSeal, `{"token":"`+testToken+`"}`))
	put(alertCursorKey, sealed(alertCursorSeal, `{"seq":1}`))
	if e := verify(); e != nil {
		t.Fatalf("well-formed records do not verify: %v", e)
	}
	put(alertsKey, sealed(alertsSeal, `{"off":["requests"]}`))
	put(alertSecretsKey, nil)
	put(alertCursorKey, nil)
	if e := verify(); e != nil {
		t.Fatalf("groups alone do not verify: %v", e)
	}
	restore()
	if e := verify(); e != nil {
		t.Fatalf("the restored records do not verify: %v", e)
	}
}

// The gateway hands the sender the request on its socket and reads the
// status, as SendAlerts sets it up.
func TestTheGatewayHandsTheSenderItsRequest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows' AF_UNIX loses a half-close now and then; the sender runs on Linux, where CI runs this")
	}
	// A short folder: a socket's path is bounded.
	dir, e := os.MkdirTemp("", "kbal")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "send.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	got := make(chan alerts.Request, 1)
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		r, e := alerts.ReadRequest(conn)
		if e != nil {
			return
		}
		got <- r
		_ = alerts.WriteAnswer(conn, alerts.RecipientRefused)
	}()
	f := adminFixture(t)
	f.l.mu.Lock()
	e = SendAlerts(socket)(f.l)
	f.l.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	f.alice.expect("POST", "/api/alerts/test", inputJSON(map[string]string{"channel": "telegram"}), 202)
	tested(t, f.l)
	select {
	case r := <-got:
		if r.Token != testToken || r.Chat != testChat || !strings.HasPrefix(textOf(r), "Keybash (127.0.0.1): a test message") {
			t.Fatalf("the sender got %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sender got nothing")
	}
	if v := alertsOf(t, f.alice); v.Sends[0].Outcome != "recipient-refused" || !v.Failed {
		t.Fatalf("after the sender's answer: %+v", v)
	}
}

// Inside its transaction, a change is saved only for an active administrator:
// a person whose role changed since their page loaded changes nothing.
func TestOnlyAnActiveAdministratorsChangeIsSaved(t *testing.T) {
	f := adminFixture(t)
	_, user := f.person("erin", roleUser)
	change := func(c *alertConfig) error {
		c.settings.Off = []string{"health"}
		return nil
	}
	note := activityEntry{Kind: "alerts-groups", Detail: map[string]string{"security": "on", "requests": "on", "health": "off"}}
	if _, _, e := f.store.setAlerts(user.ID, true, note, change); !errors.Is(e, errNotAdmin) {
		t.Fatalf("a user's change: %v", e)
	}
	if alertConfigOf(t, f.store).settings.Off != nil || len(alertEntries(t, f.store)) != 0 {
		t.Fatal("a user's change was saved or recorded")
	}
	note.Actor = mustLookup(t, f.store, "alice").ID
	if _, _, e := f.store.setAlerts(note.Actor, true, note, change); e != nil || !slices.Equal(alertConfigOf(t, f.store).settings.Off, []string{"health"}) {
		t.Fatalf("an administrator's change: %v", e)
	}
}
