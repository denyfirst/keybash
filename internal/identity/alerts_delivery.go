package identity

import (
	"context"
	"maps"
	"strconv"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
	"github.com/denyfirst/keybash/internal/terminalweb"
)

// Delivery (ADR 0024, part 2b). Once a minute the gateway reads the Activity
// entries after the cursor, counts the few kinds that alert, and sends what
// it gathered as one message on every channel set up. The cursor moves on
// only when nothing read waits to be sent, so a restart reads again what was
// not delivered: nothing is lost, and only a stop between a send and the
// cursor's move sends a message twice. A message is kinds, counts and times;
// the sender writes its fixed sentences, with a link to the page that shows
// them: no person, server, account, address or typed word ever leaves.

const (
	// alertGather is how often delivery reads Activity: what arrives within
	// it goes in one message.
	alertGather = time.Minute
	// alertsAtOnce and alertPace bound one kind: that many messages for it a
	// minute apart, then one every alertPace while it goes on. Each kind has
	// its own bound, so a flood of one never holds back another.
	alertsAtOnce = 5
	alertPace    = 15 * time.Minute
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
	case "alerts-channel-set", "alerts-channel-off", "alerts-groups":
		return "alerts-changed", 1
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
	paces      alertPaces
}

// alertPaces holds each kind told lately, with the time its messages are all
// given back: each one told takes alertPace of it.
type alertPaces map[string]time.Time

// next is when a message may go for kind word.
func (p alertPaces) next(word string) time.Time {
	whole, told := p[word]
	if !told {
		return time.Time{}
	}
	return whole.Add(-(alertsAtOnce - 1) * alertPace)
}

// told takes one message for kind word.
func (p alertPaces) told(word string, now time.Time) {
	whole := p[word]
	if whole.Before(now) {
		whole = now
	}
	p[word] = whole.Add(alertPace)
}

// after is the paces once a message with everything pending is told at now:
// it goes for the kinds that are due and carries the rest along.
func (p alertPaces) after(pending map[string]alertCount, now time.Time) (alertPaces, bool) {
	next, due := alertPaces{}, false
	for word, whole := range p {
		if whole.After(now) {
			next[word] = whole
		}
	}
	for word := range pending {
		if !now.Before(p.next(word)) {
			next.told(word, now)
			due = true
		}
	}
	return next, due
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
	settings, send, store, mended := l.alert.settings, l.alert.send, l.store, l.alert.mended
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		l.deliver(pass, mended, settings, send, store)
	}()
}

// mendedLocked tries what waits again in the next pass, not after its wait: the
// setting was saved, or a channel took a message.
func (l *Lab) mendedLocked() {
	l.alert.mended++
	l.alert.delivery.retry, l.alert.delivery.failures = time.Time{}, 0
}

// deliver is one pass: it reads what is new, gathers it, sends when a
// message is due, and moves the cursor once nothing waits. mended is l.alert's
// when it began: a channel mended meanwhile is tried in the next pass. It is
// called without l.mu.
func (l *Lab) deliver(d alertDelivery, mended uint64, settings alertSettings, send func(context.Context, alerts.Request) (alerts.Status, error), store *Store) {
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
		if l.alert.mended != mended {
			d.retry, d.failures = time.Time{}, 0
		}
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
		if now.Sub(time.Unix(c.last, 0)) > alertLate || !settings.groupOn(alerts.Group(word)) {
			delete(d.pending, word)
		}
	}
	if paces, due := d.paces.after(d.pending, now); due && !now.Before(d.retry) {
		if l.sendAlert(store, send, alertMessage(d.pending, paces, now)) {
			d.pending, d.paces, d.failures, d.retry = nil, paces, 0, time.Time{}
		} else {
			d.retry = now.Add(alertRetries[min(d.failures, len(alertRetries)-1)])
			d.failures++
		}
	}
	if len(d.pending) == 0 && d.read > d.saved && store.moveAlertCursor(d.read) == nil {
		d.saved = d.read
	}
}

// sendAlert sends one message on every channel set up, as the setting reads
// now, and keeps how each send ended. It reports whether any took it.
func (l *Lab) sendAlert(store *Store, send func(context.Context, alerts.Request) (alerts.Status, error), message alerts.Message) bool {
	c, e := store.alertConfigNow()
	if e != nil {
		return false
	}
	delivered := false
	for _, word := range []string{"telegram", "mail"} {
		if !c.settings.setUp(word) {
			continue
		}
		status, err := l.hand(send, c.request(alertChannels[word], message))
		l.mu.Lock()
		l.noteSendLocked(word, false, status, err)
		l.mu.Unlock()
		delivered = delivered || err == nil && status.Delivered()
	}
	return delivered
}

// alertMessage is the message for what was gathered: which kinds, how many and
// since when, and until when more may wait, as paces has it once this is told.
// The sender holds the sentences.
func alertMessage(pending map[string]alertCount, paces alertPaces, now time.Time) alerts.Message {
	m := alerts.Message{About: alerts.AboutEvents, At: now.Unix()}
	var until time.Time
	for _, word := range alerts.Kinds() {
		c, ok := pending[word]
		if !ok {
			continue
		}
		// A clock set back since leaves an entry in the future.
		m.Events = append(m.Events, alerts.Event{Kind: word, Count: min(c.count, alerts.MaxCount), Since: min(c.first, m.At)})
		if next := paces.next(word); next.After(until) {
			until = next
		}
	}
	// Counted from now: the pace does not follow the server's clock, which may
	// have been set since, and the sender takes no time before the message's.
	if wait := until.Sub(now); wait > alertGather {
		m.Until = m.At + min(int64(wait/time.Second), alerts.MaxWait)
	}
	return m
}
