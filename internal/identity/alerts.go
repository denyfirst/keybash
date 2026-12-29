package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/denyfirst/keybash/internal/alerts"
)

// Alerts by e-mail and Telegram (ADR 0024), the gateway's side. The gateway
// never connects to Telegram or a mail server: it hands each message to the
// sender over its socket (internal/alerts) and keeps how that ended.
// Administrators alone set where alerts go and which; every change needs
// fresh proof and is recorded, and a secret, once saved, never comes back to
// a page. What was sent lives in memory only, as what an update check found
// does: a restart forgets it.

const (
	// alertSendsKept is how many sends the page lists, tests included.
	alertSendsKept = 20
	// alertTestEvery and alertTestsADay bound test messages, for everyone and
	// both channels together (ADR 0034). A test needs no fresh proof, so
	// whoever has a session could fill the inbox the alerts go to.
	alertTestEvery = 10 * time.Second
	alertTestsADay = 20
)

// alertState is what the gateway holds of alerts.
type alertState struct {
	// send hands one request to the sender; nil when this copy has none.
	send     func(context.Context, alerts.Request) (alerts.Status, error)
	settings alertSettings // as saved; never a secret
	testing  bool
	tests    []time.Time     // when the last tests started, oldest first, at most alertTestsADay
	sends    []alertSend     // newest first, at most alertSendsKept
	failing  map[string]bool // channels, by word, whose last send was not delivered
	delivery alertDelivery   // see alerts_delivery.go
	mended   uint64          // moves when the setting is saved or a channel takes a message
	last     lastWords       // see alerts_last.go
}

// alertSend is one send as the page lists it.
type alertSend struct {
	Time    string `json:"time"`    // RFC 3339
	Channel string `json:"channel"` // "telegram" or "mail"
	Test    bool   `json:"test,omitempty"`
	Outcome string `json:"outcome"` // see alertOutcome
}

// SendAlerts lets the gateway send alerts through the sender's socket
// (alerts.Socket on an installed host).
func SendAlerts(socket string) Option {
	return func(l *Lab) error {
		if socket == "" || l.alert.send != nil {
			return errRefused
		}
		l.alert.send = func(ctx context.Context, r alerts.Request) (alerts.Status, error) { return alerts.Send(ctx, socket, r) }
		return nil
	}
}

// startAlertsLocked reads the settings once the store is open. It writes
// nothing.
func (l *Lab) startAlertsLocked() {
	if l.store != nil {
		l.alert.settings = l.store.alertSettingsNow()
	}
}

// alertOutcomes are the page's words for each status.
var alertOutcomes = map[alerts.Status]string{
	alerts.Sent: "sent", alerts.SentToSome: "sent-to-some", alerts.Invalid: "invalid", alerts.NoName: "no-name", alerts.NotPublic: "not-public",
	alerts.Unreachable: "unreachable", alerts.Untrusted: "untrusted", alerts.NoTLS: "no-tls", alerts.NoPassword: "no-password",
	alerts.SignInRefused: "sign-in-refused", alerts.SenderRefused: "sender-refused", alerts.RecipientRefused: "recipient-refused",
	alerts.Refused: "refused", alerts.Busy: "busy",
}

// alertOutcome names how a send ended: the status's word, "invalid" when the
// gateway's own check refused it, or "unavailable" when the sender gave no
// status.
func alertOutcome(status alerts.Status, e error) string {
	switch {
	case errors.Is(e, alerts.ErrInvalid):
		return "invalid"
	case e != nil:
		return "unavailable"
	}
	if word, known := alertOutcomes[status]; known {
		return word
	}
	return "unavailable"
}

// noteSendLocked keeps how one send ended. One that was delivered shows that a
// channel works again, so what waits for its next try goes now.
func (l *Lab) noteSendLocked(channel string, test bool, status alerts.Status, e error) {
	l.alert.sends = slices.Insert(l.alert.sends, 0, alertSend{Time: l.now().UTC().Format(time.RFC3339), Channel: channel, Test: test, Outcome: alertOutcome(status, e)})
	if len(l.alert.sends) > alertSendsKept {
		l.alert.sends = l.alert.sends[:alertSendsKept]
	}
	if l.alert.failing == nil {
		l.alert.failing = map[string]bool{}
	}
	l.alert.failing[channel] = e != nil || !status.Delivered()
	if !l.alert.failing[channel] {
		l.mendedLocked()
	}
}

// setUp reports whether a channel, by word, is set up.
func (s alertSettings) setUp(channel string) bool {
	return channel == "telegram" && s.Telegram != nil || channel == "mail" && s.Mail != nil
}

// alertsFailedLocked reports whether a channel set up failed its last send:
// the dot on Alerts in the menu, until a send on it is delivered.
func (l *Lab) alertsFailedLocked() bool {
	for channel, failed := range l.alert.failing {
		if failed && l.alert.settings.setUp(channel) {
			return true
		}
	}
	return false
}

// alertsView is what the Alerts page is told. A channel set up has its
// secret saved; the secret itself is never told.
type alertsView struct {
	Available bool             `json:"available"` // this installation has the sender
	Telegram  *telegramChannel `json:"telegram"`  // null when not set up
	Mail      *mailChannel     `json:"mail"`      // null when not set up
	Groups    map[string]bool  `json:"groups"`
	Sends     []alertSend      `json:"sends"`
	Testing   bool             `json:"testing"`
	Wait      int              `json:"wait"` // seconds until a test may start, up to a day
	Failed    bool             `json:"failed"`
	// Failing names each channel set up whose last send was not delivered,
	// Telegram first, so the page marks the one that failed.
	Failing []string `json:"failing"`
}

func (l *Lab) alertsViewLocked() alertsView {
	v := alertsView{Available: l.alert.send != nil, Groups: map[string]bool{}, Sends: slices.Clone(l.alert.sends), Testing: l.alert.testing, Failed: l.alertsFailedLocked(), Failing: []string{}}
	for _, channel := range []string{"telegram", "mail"} {
		if l.alert.failing[channel] && l.alert.settings.setUp(channel) {
			v.Failing = append(v.Failing, channel)
		}
	}
	if t := l.alert.settings.Telegram; t != nil {
		shown := *t
		v.Telegram = &shown
	}
	if m := l.alert.settings.Mail; m != nil {
		shown := *m
		shown.To = slices.Clone(m.To)
		v.Mail = &shown
	}
	for _, group := range alertGroups {
		v.Groups[group] = l.alert.settings.groupOn(group)
	}
	if v.Sends == nil {
		v.Sends = []alertSend{}
	}
	v.Wait = int((l.alertTestWaitLocked() + time.Second - 1) / time.Second)
	return v
}

// alertTestWaitLocked is how long the next test message waits, or 0:
// alertTestEvery after the last, and a day after the twentieth last.
func (l *Lab) alertTestWaitLocked() time.Duration {
	now, n := l.now(), len(l.alert.tests)
	var wait time.Duration
	if n > 0 {
		wait = alertTestEvery - now.Sub(l.alert.tests[n-1])
	}
	if n >= alertTestsADay {
		wait = max(wait, 24*time.Hour-now.Sub(l.alert.tests[n-alertTestsADay]))
	}
	return max(0, wait)
}

// alertName is how a message names this copy: the host of its address, as
// --server-name or the address gave it, without the port.
func (l *Lab) alertName() string {
	u, e := url.Parse(l.origin)
	if e != nil {
		return "Keybash"
	}
	return u.Hostname()
}

// testAlert is the test message's subject and text: fixed sentences, this
// copy's name and the link to the Alerts page.
func (l *Lab) testAlert() (string, string) {
	head := l.alertHead()
	return alertSubject(head, "a test message"), head + ": a test message from the Alerts page. Alerts will come here.\nOpen: " + l.origin + "/alerts"
}

// lowerDomain lowers the part of a mail address after its @, as the sender
// takes it; the part before is kept as typed.
func lowerDomain(address string) string {
	local, domain, ok := strings.Cut(address, "@")
	if !ok {
		return address
	}
	return local + "@" + strings.ToLower(domain)
}

// addressList splits the recipients as typed: separated by commas,
// semicolons, spaces or lines.
func addressList(typed string) []string {
	list := strings.FieldsFunc(typed, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
	for i := range list {
		list[i] = lowerDomain(list[i])
	}
	return list
}

// saveAlertsLocked runs one change of the setting for the administrator of
// session s and answers: 204 when saved or already so, 400 when the sender
// would not take it, 409 when the saved mail password is not for it, 428
// without fresh proof, 503 without a sender or when it cannot be saved. Once a
// channel is set up, what changes the setting needs a proof given for it
// (/api/reauth/alerts), which the change uses up: whoever took a session just
// signed in cannot silence the alerts that would tell of them. A channel
// changed or turned off hears of it (alerts_last.go). It is called with l.mu
// held and releases it.
func (l *Lab) saveAlertsLocked(w http.ResponseWriter, id [32]byte, s *session, note activityEntry, change func(*alertConfig) error) {
	if l.readyLocked(id, true) != s {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	if l.alert.send == nil {
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	was, saved, e := l.store.setAlerts(s.owner, l.now().Before(s.alertProof), note, change)
	switch {
	case e == nil:
		s.alertProof = time.Time{}
		l.lastWordLocked(note.Detail["channel"], was, note.Kind == "alerts-channel-off")
		l.mendedLocked()
		if saved.any() != l.alert.settings.any() {
			// The cursor was started or forgotten with the change.
			l.resetDeliveryLocked()
		}
		l.alert.settings = saved
		// A channel turned off takes its failures with it.
		for channel := range l.alert.failing {
			if !saved.setUp(channel) {
				delete(l.alert.failing, channel)
			}
		}
	case errors.Is(e, errUnchanged):
	case errors.Is(e, errAlertProof):
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	case errors.Is(e, errAlertsInvalid):
		l.mu.Unlock()
		refuse(w, 400)
		return
	case errors.Is(e, errAlertPassword):
		l.mu.Unlock()
		refuse(w, 409)
		return
	case errors.Is(e, errNotAdmin):
		l.mu.Unlock()
		refuse(w, 403)
		return
	default:
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	l.mu.Unlock()
	w.WriteHeader(204)
}

// alertsHTTP serves the Alerts settings to administrators only:
//
//	GET  /api/alerts           the channels, the groups and the last sends; never a secret
//	POST /api/alerts/telegram  {"chat", "token"}: an empty token keeps the one saved
//	POST /api/alerts/mail      {"server", "port", "username", "password", "from", "to"}:
//	                           an empty password keeps the one saved, for the same
//	                           server, port and username only (else 409); "to" is one
//	                           to ten addresses, separated by commas, spaces or lines
//	POST /api/alerts/off       {"channel": "telegram"|"mail"}: its secret is forgotten
//	POST /api/alerts/groups    {"security", "requests", "health"}: each "on" or "off"
//	POST /api/alerts/test      {"channel"}: 202; 429 while a test runs, within ten
//	                           seconds of the last or after twenty in a day, with
//	                           Retry-After when time alone ends it; 409 when the
//	                           channel is not set up
//
// Every change but a test needs a factor proved within freshProof (428 asks
// the page for a code) and counts against the administrator's limit; once a
// channel is set up, it needs one proved for it alone. Without
// the sender, nothing is saved or sent (503). It is called with l.mu held and
// releases it.
func (l *Lab) alertsHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	if l.roleLocked(s) != roleAdmin || l.store == nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	switch {
	case r.URL.Path == "/api/alerts" && r.Method == "GET":
		view := l.alertsViewLocked()
		l.mu.Unlock()
		jsonReply(w, view)
	case r.URL.Path == "/api/alerts/telegram" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		note := l.noteLocked(s, "alerts-channel-set")
		note.Detail = map[string]string{"channel": "telegram"}
		l.mu.Unlock()
		fields, ok := readFields(w, r, 1024, "chat", "token")
		if !ok {
			refuse(w, 400)
			return
		}
		chat, token := strings.TrimSpace(fields["chat"]), strings.TrimSpace(fields["token"])
		l.mu.Lock()
		l.saveAlertsLocked(w, id, s, note, func(c *alertConfig) error {
			next := telegramChannel{Chat: chat}
			if token == "" {
				token = c.secrets.Token
			}
			if c.settings.Telegram != nil && *c.settings.Telegram == next && token == c.secrets.Token {
				return errUnchanged
			}
			c.settings.Telegram, c.secrets.Token = &next, token
			return nil
		})
	case r.URL.Path == "/api/alerts/mail" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		note := l.noteLocked(s, "alerts-channel-set")
		note.Detail = map[string]string{"channel": "mail"}
		l.mu.Unlock()
		fields, ok := readFields(w, r, 8*1024, "server", "port", "username", "password", "from", "to")
		port := map[string]int{"465": 465, "587": 587}[fields["port"]]
		if !ok || port == 0 {
			refuse(w, 400)
			return
		}
		next := mailChannel{Server: strings.ToLower(strings.TrimSpace(fields["server"])), Port: port, Username: strings.TrimSpace(fields["username"]),
			From: lowerDomain(strings.TrimSpace(fields["from"])), To: addressList(fields["to"])}
		password := fields["password"]
		l.mu.Lock()
		l.saveAlertsLocked(w, id, s, note, func(c *alertConfig) error {
			if password == "" && c.settings.Mail != nil {
				if !next.signsInAs(c.settings.Mail) {
					return errAlertPassword
				}
				password = c.secrets.Password
			}
			if next.equal(c.settings.Mail) && password == c.secrets.Password {
				return errUnchanged
			}
			c.settings.Mail, c.secrets.Password = &next, password
			return nil
		})
	case r.URL.Path == "/api/alerts/off" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		note := l.noteLocked(s, "alerts-channel-off")
		l.mu.Unlock()
		fields, ok := readFields(w, r, 1024, "channel")
		if _, known := alertChannels[fields["channel"]]; !ok || !known {
			refuse(w, 400)
			return
		}
		channel := fields["channel"]
		note.Detail = map[string]string{"channel": channel}
		l.mu.Lock()
		l.saveAlertsLocked(w, id, s, note, func(c *alertConfig) error {
			switch {
			case !c.settings.setUp(channel):
				return errUnchanged
			case channel == "telegram":
				c.settings.Telegram, c.secrets.Token = nil, ""
			default:
				c.settings.Mail, c.secrets.Password = nil, ""
			}
			return nil
		})
	case r.URL.Path == "/api/alerts/groups" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		note := l.noteLocked(s, "alerts-groups")
		l.mu.Unlock()
		fields, ok := readFields(w, r, 1024, alertGroups...)
		if !ok {
			refuse(w, 400)
			return
		}
		var off []string
		for _, group := range alertGroups {
			switch fields[group] {
			case "off":
				off = append(off, group)
			case "on":
			default:
				refuse(w, 400)
				return
			}
		}
		note.Detail = fields
		l.mu.Lock()
		l.saveAlertsLocked(w, id, s, note, func(c *alertConfig) error {
			if slices.Equal(c.settings.Off, off) {
				return errUnchanged
			}
			c.settings.Off = off
			return nil
		})
	case r.URL.Path == "/api/alerts/test" && r.Method == "POST":
		l.mu.Unlock()
		fields, ok := readFields(w, r, 1024, "channel")
		channel, known := alertChannels[fields["channel"]]
		if !ok || !known {
			refuse(w, 400)
			return
		}
		l.startAlertTest(w, id, s, fields["channel"], channel)
	default:
		l.mu.Unlock()
		refuse(w, 404)
	}
}

// startAlertTest sends a test message on a channel set up, recorded before
// it leaves: one test at a time, at most one every alertTestEvery and
// alertTestsADay in any 24 hours. It is called without l.mu.
func (l *Lab) startAlertTest(w http.ResponseWriter, id [32]byte, s *session, word string, channel alerts.Channel) {
	l.mu.Lock()
	wait := l.alertTestWaitLocked()
	switch {
	case l.readyLocked(id, false) != s || l.roleLocked(s) != roleAdmin:
		l.mu.Unlock()
		refuse(w, 403)
		return
	case l.alert.send == nil || l.closed:
		l.mu.Unlock()
		refuse(w, 503)
		return
	case l.alert.testing:
		l.mu.Unlock()
		refuse(w, 429)
		return
	case wait > 0:
		l.mu.Unlock()
		identityError(w, waitError{wait})
		return
	}
	l.alert.testing, l.alert.tests = true, append(l.alert.tests, l.now())
	if n := len(l.alert.tests); n > alertTestsADay {
		l.alert.tests = slices.Clone(l.alert.tests[n-alertTestsADay:])
	}
	note := l.noteLocked(s, "alerts-test")
	note.Detail = map[string]string{"channel": word}
	send, store := l.alert.send, l.store
	l.background.Add(1)
	l.mu.Unlock()
	c, e := store.alertTest(channel, note)
	if e != nil {
		l.mu.Lock()
		l.alert.testing, l.alert.tests = false, l.alert.tests[:len(l.alert.tests)-1]
		l.mu.Unlock()
		l.background.Done()
		if errors.Is(e, errNotSetUp) {
			refuse(w, 409)
		} else {
			refuse(w, 503)
		}
		return
	}
	subject, text := l.testAlert()
	request := c.request(channel, subject, text)
	go func() {
		defer l.background.Done()
		status, e := l.hand(send, request)
		l.mu.Lock()
		l.alert.testing = false
		l.noteSendLocked(word, true, status, e)
		l.mu.Unlock()
	}()
	l.mu.Lock()
	view := l.alertsViewLocked()
	l.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(view)
}
