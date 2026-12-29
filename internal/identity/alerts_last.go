package identity

import (
	"context"
	"slices"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
)

// The last word on a channel (ADR 0024). Whoever turns a channel off, or
// sends its alerts elsewhere, silences it for the people who read it, and
// silence looks like a quiet day. So the channel says it itself, once, with
// the settings and the secret it had: at once, and again after 1, 5 and 15
// minutes while it cannot be reached. The old secret stays in memory until
// then and nowhere else; a restart forgets it, and Activity holds the change.

const (
	// lastWordsKept is how many wait for one channel. The first stay: they
	// go where people were reading.
	lastWordsKept = 3
	// lastWordEvery keeps changes made one after another under the sender's
	// starts a minute, beside the alerts and the tests.
	lastWordEvery = 10 * time.Second
)

// lastWordRetries are the waits after a last word that did not arrive, by how
// many times it failed; after the last, it is dropped.
var lastWordRetries = alertRetries[:3]

// lastWord is one that waits.
type lastWord struct {
	channel string
	request alerts.Request
	due     time.Time
	failed  int
}

// lastWords are those of every channel, oldest first.
type lastWords struct {
	waiting []*lastWord
	sending bool
	next    time.Time // when the next may start
}

// lastWordLocked keeps the last word for a channel that was set up as was
// holds it, once its settings are changed, or, with off, forgotten.
func (l *Lab) lastWordLocked(channel string, was alertConfig, off bool) {
	if !was.settings.setUp(channel) {
		return
	}
	w := &l.alert.last
	kept := 0
	for _, waits := range w.waiting {
		if waits.channel == channel {
			kept++
		}
	}
	if kept >= lastWordsKept {
		return
	}
	now := l.now()
	subject, text := l.lastWordText(off, now)
	w.waiting = append(w.waiting, &lastWord{channel: channel, request: was.request(alertChannels[channel], subject, text), due: now})
}

// lastWordText is the subject and text of a last word.
func (l *Lab) lastWordText(off bool, now time.Time) (string, string) {
	head, about := l.alertHead(), "where alerts go was changed"
	if off {
		about = "alerts were turned off here"
	}
	return alertSubject(head, about), head + ": " + about + ". At " + alertTime(now, now) +
		". This is the last message with the settings as they were: what was not sent yet is only in Activity.\nOpen: " + l.origin + "/activity"
}

// lastWordsDueLocked sends the oldest last word that is due, one at a time.
// The expirer calls it every second.
func (l *Lab) lastWordsDueLocked() {
	w, now := &l.alert.last, l.now()
	if l.alert.send == nil || l.closed || w.sending || now.Before(w.next) {
		return
	}
	i := slices.IndexFunc(w.waiting, func(waits *lastWord) bool { return !now.Before(waits.due) })
	if i < 0 {
		return
	}
	word, send := w.waiting[i], l.alert.send
	w.sending, w.next = true, now.Add(lastWordEvery)
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		status, e := l.hand(send, word.request)
		l.mu.Lock()
		defer l.mu.Unlock()
		w.sending = false
		if e == nil && !status.MayPass() || word.failed == len(lastWordRetries) {
			w.waiting = slices.DeleteFunc(w.waiting, func(waits *lastWord) bool { return waits == word })
			return
		}
		word.due = l.now().Add(lastWordRetries[word.failed])
		word.failed++
	}()
}

// hand hands one request to the sender, and gives up when the gateway stops.
// It is called without l.mu.
func (l *Lab) hand(send func(context.Context, alerts.Request) (alerts.Status, error), r alerts.Request) (alerts.Status, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-l.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	return send(ctx, r)
}
