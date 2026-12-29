//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
)

// The secrets the browser driver types; neither may come back to a page.
const (
	browserBotToken     = "424242424:AAHsyntheticTokenForTheBrowserLab0123456"
	browserMailPassword = "Synthetic mail password 2026!"
)

// TestBrowserAlertsPage drives the Alerts page (ADR 0024, part 3) against a
// gateway whose sender is a fake in this file: it keeps each request,
// answers the status the driver sets, and holds a send while asked. The
// driver sets up Telegram and e-mail, sends tests that are delivered and
// refused, turns a group off with a fresh code and a channel off, and checks
// that no secret comes back to the page. Then the requests and the store are
// read here.
func TestBrowserAlertsPage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	server := httptest.NewUnstartedServer(nil)
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.Config.ReadTimeout = 10 * time.Second
	server.Config.WriteTimeout = 10 * time.Second
	server.Config.MaxHeaderBytes = 8192
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	origin := "https://" + server.Listener.Addr().String()
	control, e := token()
	if e != nil {
		t.Fatal("fixture entropy failed")
	}
	var now atomic.Int64
	now.Store(time.Now().Unix())
	l, e := NewPersistent(origin, store)
	if e != nil {
		t.Fatal("alerts browser fixture refused")
	}
	defer l.Close()
	var sender struct {
		sync.Mutex
		requests []alerts.Request
		status   alerts.Status
		hold     chan struct{}
	}
	sender.status = alerts.Sent
	l.mu.Lock()
	l.now = func() time.Time { return time.Unix(now.Load(), 0) }
	// Alerts from Activity have tests of their own: here none goes between the
	// tests the page sends.
	l.alert.delivery.running = true
	l.alert.send = func(ctx context.Context, r alerts.Request) (alerts.Status, error) {
		sender.Lock()
		sender.requests = append(sender.requests, r)
		hold := sender.hold
		sender.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		sender.Lock()
		defer sender.Unlock()
		return sender.status, nil
	}
	l.mu.Unlock()
	answers := map[string]alerts.Status{"sent": alerts.Sent, "sign-in-refused": alerts.SignInRefused, "no-tls": alerts.NoTLS}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Authenticated synthetic fixture controls exist only in this test
		// file. No runtime endpoint moves time or answers for the sender.
		if action, ok := strings.CutPrefix(r.URL.Path, "/__fixture/"); ok {
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control {
				w.WriteHeader(403)
				return
			}
			sender.Lock()
			switch {
			case action == "tick":
				now.Add(11)
			case action == "code": // the authenticator's next
				now.Add(31)
			case action == "hold":
				sender.hold = make(chan struct{})
			case strings.HasPrefix(action, "release/") && sender.hold != nil && answers[strings.TrimPrefix(action, "release/")] != 0:
				sender.status = answers[strings.TrimPrefix(action, "release/")]
				close(sender.hold)
				sender.hold = nil
			case strings.HasPrefix(action, "answer/") && answers[strings.TrimPrefix(action, "answer/")] != 0:
				sender.status = answers[strings.TrimPrefix(action, "answer/")]
			default:
				sender.Unlock()
				w.WriteHeader(404)
				return
			}
			sender.Unlock()
			jsonReply(w, struct{ Unix int64 }{now.Load()})
			return
		}
		l.ServeHTTP(w, r)
	})
	server.StartTLS()
	defer server.Close()
	data, _ := json.Marshal(struct {
		Origin, Code, Password, Control, Token, MailPassword, Screenshots string
		Unix                                                              int64
	}{origin, code, alicePassword, control, browserBotToken, browserMailPassword, os.Getenv("KEYBASH_ALERTS_SCREENSHOTS"), now.Load()})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "alerts-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(data)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("alerts browser checks failed")
	}

	// The sender got exactly what the page saved: each test on its channel,
	// with the secret typed once, and the test's fixed words; and a last word
	// on each channel that was changed or turned off, as it was set up before.
	for until := time.Now().Add(10 * time.Second); lastWordsWaiting(l) > 0 && time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
		now.Add(1)
	}
	sender.Lock()
	requests := slices.Clone(sender.requests)
	sender.Unlock()
	var telegram, mail int
	var last []string
	for _, r := range requests {
		if strings.Contains(r.Text, "This is the last message with the settings as they were") {
			if r.Channel == alerts.Mail && r.Password != browserMailPassword || r.Channel == alerts.Telegram && r.Token != browserBotToken {
				t.Fatal("a last word went with another secret")
			}
			last = append(last, r.Host+r.Chat)
			continue
		}
		if !strings.Contains(r.Text, "a test message from the Alerts page") || !strings.HasSuffix(r.Text, "Open: "+origin+"/alerts") {
			t.Fatalf("a send that is not the test message: %q", r.Text)
		}
		switch r.Channel {
		case alerts.Telegram:
			telegram++
			if r.Chat != "-1001234567890" || r.Token != browserBotToken {
				t.Fatalf("Telegram test to %q", r.Chat)
			}
		case alerts.Mail:
			mail++
			if r.Host != "smtp.example.com" || r.Port != 465 || r.Username != "alerts" || r.Password != browserMailPassword || r.From != "keybash@example.com" ||
				!slices.Equal(r.To, []string{"ops@example.com", "second@example.com"}) || r.Subject == "" {
				t.Fatalf("mail test %+v", r.To)
			}
		}
	}
	if !slices.Equal(last, []string{"smtp.example.com", "smtp.example.org", "-1001234567890"}) {
		t.Fatalf("the last words went to %v", last)
	}
	if telegram != 2 || mail != 18 {
		t.Fatalf("%d Telegram and %d mail tests sent", telegram, mail)
	}
	// The store holds what the page left: Telegram off and its token gone,
	// mail on, Health off.
	c, e := store.alertConfigNow()
	if e != nil || c.settings.Telegram != nil || c.secrets.Token != "" || c.settings.Mail == nil || c.secrets.Password != browserMailPassword ||
		!slices.Equal(c.settings.Off, []string{"health"}) || c.cursor == nil {
		t.Fatalf("the store holds %+v", c.settings)
	}
	kinds := map[string]int{}
	for _, entry := range entries(t, store, activityFilter{Kinds: map[string]bool{"alerts-channel-set": true, "alerts-channel-off": true, "alerts-groups": true, "alerts-test": true}}) {
		kinds[entry.Kind]++
	}
	if kinds["alerts-channel-set"] != 4 || kinds["alerts-channel-off"] != 1 || kinds["alerts-groups"] != 1 || kinds["alerts-test"] != 20 {
		t.Fatalf("recorded %v", kinds)
	}
}
