package identity

import (
	"context"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
	"github.com/denyfirst/keybash/internal/terminalweb"
)

// Delivery (ADR 0024, part 2b). Once a minute the gateway reads the Activity
// entries after the cursor, counts the few kinds that alert, and sends what
// it gathered as one message on every channel set up. The cursor moves on
// only when nothing read waits to be sent, so a restart reads again what was
// not delivered: nothing is lost, and only a stop between a send and the
// cursor's move sends a message twice. A message names kinds, counts and
// times in fixed sentences, with a link to the page that shows them: no
// person, server, account, address or typed word ever leaves.

const (
	// alertGather is how often delivery reads Activity: what arrives within
	// it goes in one message.
	alertGather = time.Minute
	// alertsAnHour bounds the messages tried in an hour. Past it, one more
	// says so, and nothing goes until the hour ends.
	alertsAnHour = 30
	// alertLate passes over an entry older than it: an alert that late helps
	// nobody. A message no channel takes is dropped once all it holds is.
	alertLate = 24 * time.Hour
	// alertRead is how many entries delivery reads at a time.
	alertRead = 512
	// refusalsAlert is how many refused sign-ins in one group alert.
	refusalsAlert = 10
)

// alertRetries are the waits after a message no channel took, by how many
// times it failed; after the last, every hour.
var alertRetries = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// alertKind is one kind of alert: its group, its fixed sentence and the page
// that shows what happened.
type alertKind struct{ word, group, sentence, page string }

// alertKinds are every kind, in the order a message lists them. Kinds that
// share a page come together, so a message carries each link once.
var alertKinds = []alertKind{
	{"passkeys-only", "security", "the right password of someone who uses passkeys only was refused", "/activity"},
	{"codes", "security", "five wrong codes or more followed a right password, so someone may know it", "/activity"},
	{"passkey-copy", "security", "a passkey's counter went back, which suggests a copy", "/activity"},
	{"refusals", "security", "ten sign-ins or more were refused within ten minutes", "/activity"},
	{"identity-changed", "security", "a session ended because a server showed another identity", "/activity"},
	{"new-admin", "security", "someone became an administrator", "/activity"},
	{"console", "security", "an account was recovered on the server's console", "/activity"},
	{"restored", "security", "a backup was restored", "/activity"},
	{"record-limit", "security", "one person did more than Activity keeps of one person: the rest is only counted, or refused", "/activity"},
	{"record-broken", "security", "Activity is not whole: entries were taken out or changed outside Keybash, or a page of its file does not read", "/activity"},
	{"record-young", "security", "Activity is full: entries less than 30 days old are leaving it", "/activity"},
	{"record-missed", "security", "entries left Activity before they were read for alerts", "/activity"},
	{"not-started", "health", "a session did not start because of a fault in Keybash itself", "/activity"},
	{"server-certificate-changed", "security", "a server shows a different certificate: nobody can connect to its desktop until an administrator checks it", "/servers"},
	{"server-certificate-ended", "health", "a server's certificate has ended: nobody can connect to its desktop until it has a new one", "/servers"},
	{"request", "requests", "a request for access waits for an answer", "/requests"},
	{"backup-failed", "health", "a backup failed", "/backups"},
	{"release-unverified", "health", "a release list did not verify with the release key: do not update", "/installation"},
	{"release-newer", "health", "a newer signed release is out", "/installation"},
	{"web-certificate-ends", "health", "Keybash's own certificate ends soon: replace it, or browsers will not open Keybash", "/installation"},
	{"web-certificate-ended", "health", "Keybash's own certificate has ended: browsers do not open Keybash until it is replaced", "/installation"},
	{"web-certificate-refused", "health", "a new certificate for Keybash itself was not taken: the one in use stays", "/installation"},
}

// alertGroupOf is each kind's group, by its word.
var alertGroupOf = func() map[string]string {
	groups := make(map[string]string, len(alertKinds))
	for _, kind := range alertKinds {
		groups[kind.word] = kind.group
	}
	return groups
}()

// alertOf names the alert an entry makes, and how many it counts for; ""
// for an entry that makes none. Every other entry, and every other detail,
// makes none.
func alertOf(e activityEntry) (string, int) {
	switch e.Kind {
	case "sign-in-refused":
		n, err := strconv.Atoi(e.Detail["count"])
		switch {
		case err != nil || n < 1:
		case e.Detail["step"] == "passkeys-only":
			// Each was the right password: someone knows it.
			return "passkeys-only", n
		case e.Detail["step"] == "code-wait":
			// The right password again, and the fifth wrong code or a later one
			// (ADR 0033).
			return "codes", n
		case n >= refusalsAlert-1:
			// A group's first refusal is written alone, with count 1; the
			// rest of its ten minutes come at their end with their count.
			return "refusals", 1
		}
	case "passkey-counter":
		return "passkey-copy", 1
	case "session-ended":
		if e.Detail["why"] == string(terminalweb.ReasonIdentityChanged) {
			return "identity-changed", 1
		}
		if e.Detail["why"] == string(terminalweb.ReasonNotStarted) {
			return "not-started", 1
		}
	case "person-invited", "role-changed":
		if e.Detail["role"] == roleAdmin {
			return "new-admin", 1
		}
	case "console-account-recovered":
		return "console", 1
	case "restored", "record-limit", "record-broken":
		return e.Kind, 1
	case "record-trimmed":
		if e.Detail["young"] != "" {
			return "record-young", 1
		}
	case "access-requested":
		return "request", 1
	case "server-certificate-changed", "server-certificate-ended", "backup-failed", "release-unverified", "release-newer", "web-certificate-ends", "web-certificate-ended", "web-certificate-refused":
		return e.Kind, 1
	}
	return "", 0
}

// alertCount is what was gathered of one kind.
type alertCount struct {
	count       int
	first, last int64 // unix seconds
}

// alertDelivery is where delivery stands. It lives in memory; the cursor
// alone is saved.
type alertDelivery struct {
	// generation moves when the first channel is set up or the last turned
	// off: a pass that began before keeps nothing it found.
	generation uint64
	running    bool      // a pass is under way
	due        time.Time // when the next pass may start
	started    bool      // read and saved began at the cursor
	read       uint64    // the last entry read
	saved      uint64    // the cursor as saved
	pending    map[string]alertCount
	retry      time.Time // when a message no channel took may go again
	failures   int       // how many times in a row it found no channel
	hour       time.Time // when this hour of messages began
	tried      int       // messages tried in it
	more       bool      // the hour's last message, that more came, went
}

// resetDeliveryLocked forgets where delivery stands, when the first channel
// is set up or the last turned off; a pass under way keeps running, and
// keeps nothing. The first pass comes a minute later, as every pass does.
func (l *Lab) resetDeliveryLocked() {
	d := &l.alert.delivery
	*d = alertDelivery{generation: d.generation + 1, running: d.running, due: l.now().Add(alertGather)}
}

// alertsDueLocked starts a pass of delivery when one is due: with the sender
// and a channel set up, once a minute, one at a time. The expirer calls it
// every second.
func (l *Lab) alertsDueLocked() {
	d := &l.alert.delivery
	if l.alert.send == nil || l.store == nil || l.closed || d.running || !l.alert.settings.any() || l.now().Before(d.due) {
		return
	}
	d.running, d.due = true, l.now().Add(alertGather)
	pass := *d
	pass.pending = maps.Clone(d.pending)
	settings, send, store := l.alert.settings, l.alert.send, l.store
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		l.deliver(pass, settings, send, store)
	}()
}

// deliver is one pass: it reads what is new, gathers it, sends when a
// message is due, and moves the cursor once nothing waits. It is called
// without l.mu.
func (l *Lab) deliver(d alertDelivery, settings alertSettings, send func(context.Context, alerts.Request) (alerts.Status, error), store *Store) {
	l.mu.Lock()
	now := l.now()
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		current := &l.alert.delivery
		if current.generation != d.generation {
			current.running = false
			return
		}
		d.running, d.due = false, current.due
		*current = d
	}()
	if !d.started {
		c, e := store.alertConfigNow()
		if e != nil || c.cursor == nil {
			return
		}
		d.started, d.read, d.saved = true, c.cursor.Seq, c.cursor.Seq
	}
	gather := func(word string, n int, at int64) {
		if d.pending == nil {
			d.pending = map[string]alertCount{}
		}
		c, known := d.pending[word]
		if !known {
			c.first = at
		}
		c.count += n
		c.first, c.last = min(c.first, at), max(c.last, at)
		d.pending[word] = c
	}
	for {
		list, more, missed, e := store.activityAfter(d.read, alertRead)
		if e != nil {
			break
		}
		if _, said := d.pending["record-missed"]; missed && !said {
			gather("record-missed", 1, now.Unix())
		}
		for _, entry := range list {
			d.read = entry.Seq
			if word, n := alertOf(entry); word != "" && now.Sub(time.Unix(entry.Time, 0)) <= alertLate {
				gather(word, n, entry.Time)
			}
		}
		if !more {
			break
		}
		select {
		case <-l.stop:
			return
		default:
		}
	}
	// What is too late now, or in a group turned off, is dropped.
	for word, c := range d.pending {
		if now.Sub(time.Unix(c.last, 0)) > alertLate || !settings.groupOn(alertGroupOf[word]) {
			delete(d.pending, word)
		}
	}
	if len(d.pending) > 0 && !now.Before(d.retry) {
		if now.Sub(d.hour) >= time.Hour {
			d.hour, d.tried, d.more = now, 0, false
		}
		switch {
		case d.tried < alertsAnHour:
			d.tried++
			subject, text := l.alertMessage(d.pending, now)
			if l.sendAlert(store, send, subject, text) {
				d.pending, d.failures, d.retry = nil, 0, time.Time{}
			} else {
				d.retry = now.Add(alertRetries[min(d.failures, len(alertRetries)-1)])
				d.failures++
			}
		case !d.more:
			// Once, and never again: what waits goes when the hour ends.
			d.more = true
			subject, text := l.alertMore()
			l.sendAlert(store, send, subject, text)
		}
	}
	if len(d.pending) == 0 && d.read > d.saved && store.moveAlertCursor(d.read) == nil {
		d.saved = d.read
	}
}

// sendAlert sends one message on every channel set up, as the setting reads
// now, and keeps how each send ended. It reports whether any took it.
func (l *Lab) sendAlert(store *Store, send func(context.Context, alerts.Request) (alerts.Status, error), subject, text string) bool {
	c, e := store.alertConfigNow()
	if e != nil {
		return false
	}
	delivered := false
	for _, word := range []string{"telegram", "mail"} {
		if !c.settings.setUp(word) {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-l.stop:
				cancel()
			case <-ctx.Done():
			}
		}()
		status, err := send(ctx, c.request(alertChannels[word], subject, text))
		cancel()
		l.mu.Lock()
		l.noteSendLocked(word, false, status, err)
		l.mu.Unlock()
		delivered = delivered || err == nil && status.Delivered()
	}
	return delivered
}

// alertHead is how a message begins: Keybash and this copy's name.
func (l *Lab) alertHead() string { return "Keybash (" + l.alertName() + ")" }

// alertSubject is a mail subject: head, then what it is about; without the
// copy's name when that would be too long.
func alertSubject(head, about string) string {
	if subject := head + ": " + about; len(subject) <= alerts.MaxSubject {
		return subject
	}
	return "Keybash: " + about
}

// alertTime says when, in the host's zone: the time alone today, the date
// too on another day.
func alertTime(at, now time.Time) string {
	at, now = at.Local(), now.Local()
	if at.YearDay() == now.YearDay() && at.Year() == now.Year() {
		return at.Format("15:04 MST")
	}
	return at.Format("2006-01-02 15:04 MST")
}

// alertMessage is the subject and text of a message for what was gathered:
// for each kind, its sentence, how many and since when; for each page, one
// link. It is never longer than the sender takes: every sentence once and
// five links fit whatever this copy's name.
func (l *Lab) alertMessage(pending map[string]alertCount, now time.Time) (string, string) {
	head := l.alertHead()
	var gathered []alertKind
	var whens []string
	for _, kind := range alertKinds {
		c, ok := pending[kind.word]
		if !ok {
			continue
		}
		when := "At " + alertTime(time.Unix(c.first, 0), now)
		if c.count > 1 {
			when = strconv.Itoa(c.count) + " since " + alertTime(time.Unix(c.first, 0), now)
		}
		gathered, whens = append(gathered, kind), append(whens, when)
	}
	if len(gathered) == 1 {
		kind := gathered[0]
		return alertSubject(head, kind.sentence), head + ": " + kind.sentence + ". " + whens[0] + ".\nOpen: " + l.origin + kind.page
	}
	about := strconv.Itoa(len(gathered)) + " kinds of alert"
	var b strings.Builder
	b.WriteString(head + ": " + about + ".")
	for i, kind := range gathered {
		if i == 0 || gathered[i-1].page != kind.page {
			b.WriteString("\n")
		}
		b.WriteString("\n" + strings.ToUpper(kind.sentence[:1]) + kind.sentence[1:] + ". " + whens[i] + ".")
		if i == len(gathered)-1 || gathered[i+1].page != kind.page {
			b.WriteString("\nOpen: " + l.origin + kind.page)
		}
	}
	return alertSubject(head, about), b.String()
}

// alertMore is the hour's last message: more came, and Activity holds it.
func (l *Lab) alertMore() (string, string) {
	head := l.alertHead()
	return alertSubject(head, "more alerts this hour"),
		head + ": more alerts this hour. Nothing more is sent until the hour ends.\nOpen: " + l.origin + "/activity"
}
