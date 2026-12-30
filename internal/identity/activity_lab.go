package identity

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
)

// Refused sign-ins are recorded in groups (ADR 0012): the first refusal for
// an account (or for names that are no account), from one address, at one
// step, is written at once; the rest of its ten minutes become one entry with
// their count when the ten minutes end. Someone who cannot sign in can then
// write at most two entries per address and account every ten minutes, and
// however many addresses they have, only into a part of the record that holds
// nothing else (recordRefused).
const (
	refusalWindow  = 10 * time.Minute
	maxRefusalKeys = 4096
	// Every write holds l.mu, which everybody's keys and clicks need. So at
	// most refusalsAtOnce first refusals are each written at once in a second,
	// and the others together within the next ones, refusalsTogether in one
	// write.
	refusalsAtOnce   = 8
	refusalsTogether = 32
	refusalsRetry    = time.Minute // after a write the store did not take
)

type refusalKey struct{ owner, source, step string }

type refusalCount struct {
	since time.Time
	count int  // refusals not yet written
	first bool // the first is one of them
}

// refusalPace is how many first refusals were written in the current second,
// and when the store is asked again after it took none.
type refusalPace struct {
	second time.Time
	wrote  int
	retry  time.Time
}

// refusedLocked counts one refused sign-in. owner is the account's ID, or
// empty for a name that is no account: that name is never written.
func (l *Lab) refusedLocked(owner, source, step string) {
	if l.store == nil {
		return
	}
	key := refusalKey{owner, source, step}
	if c := l.refusals[key]; c != nil {
		c.count++
		return
	}
	// Past the bound, new groups fold into one with no address or account,
	// so memory stays bounded and nothing goes uncounted.
	if len(l.refusals) >= maxRefusalKeys {
		key = refusalKey{step: step}
		if c := l.refusals[key]; c != nil {
			c.count++
			return
		}
	}
	now := l.now()
	if now.Sub(l.refused.second).Abs() >= time.Second {
		l.refused.second, l.refused.wrote = now, 0
	}
	if l.refused.wrote++; l.refused.wrote > refusalsAtOnce || l.store.record(now, refusalEntry(key, 1, now)) != nil {
		l.refusals[key] = &refusalCount{since: now, count: 1, first: true}
		return
	}
	l.refusals[key] = &refusalCount{since: now}
}

func refusalEntry(key refusalKey, count int, now time.Time) activityEntry {
	return activityEntry{Time: now.Unix(), Kind: "sign-in-refused", Actor: key.owner, Source: key.source,
		Detail: map[string]string{"count": strconv.Itoa(count), "step": key.step}}
}

// flushRefusalsLocked writes groups whose ten minutes are over and first
// refusals that wait, some of them, or every group when the gateway stops. What
// the store does not take stays, and it is asked again.
func (l *Lab) flushRefusalsLocked(all bool) {
	if l.store == nil {
		return
	}
	now := l.now()
	if wait := l.refused.retry.Sub(now); !all && wait > 0 && wait <= refusalsRetry {
		return
	}
	for {
		var keys []refusalKey
		var entries []activityEntry
		for key, c := range l.refusals {
			over := all || now.Sub(c.since).Abs() >= refusalWindow
			if over && c.count == 0 {
				delete(l.refusals, key)
			} else if over || c.first {
				keys, entries = append(keys, key), append(entries, refusalEntry(key, c.count, now))
			}
			if len(keys) == refusalsTogether {
				break
			}
		}
		if len(keys) == 0 {
			return
		}
		if l.store.record(now, entries...) != nil {
			l.refused.retry = now.Add(refusalsRetry)
			return
		}
		for _, key := range keys {
			if c := l.refusals[key]; all || now.Sub(c.since).Abs() >= refusalWindow {
				delete(l.refusals, key)
			} else {
				c.count, c.first = 0, false
			}
		}
		if !all {
			return
		}
	}
}

// endedLocked records that a sign-in ended, and why: only a full sign-in,
// since one that never passed its second factor was never in.
func (l *Lab) endedLocked(s *session, cause error) {
	if l.store == nil || s == nil || s.stage != "ready" {
		return
	}
	why := "signed-out"
	switch cause {
	case terminalweb.ReasonIdle:
		why = "idle"
	case terminalweb.ReasonExpired:
		why = "expired"
	case nil:
		return // the gateway is stopping
	}
	e := l.noteLocked(s, "signed-out")
	e.Detail = map[string]string{"why": why}
	_ = l.store.record(l.now(), e)
}

// serverNoteLocked starts an entry about a server, an account, or an account
// on a server, as given; IDs that are not IDs are left out.
func (l *Lab) serverNoteLocked(s *session, kind, server, account string) activityEntry {
	e := l.noteLocked(s, kind)
	if validID(server) {
		e.Server = server
	}
	if validID(account) {
		e.Account = account
	}
	return e
}

// personNoteLocked starts an entry about another person.
func (l *Lab) personNoteLocked(s *session, kind, person string) activityEntry {
	e := l.noteLocked(s, kind)
	if validID(person) {
		e.Person = person
	}
	return e
}

// keyUsedNote records that a key made here opened its first session: the
// server took it, so its line is on the server.
func (l *Lab) keyUsedNote(lease *remoteLease) activityEntry {
	return activityEntry{Time: l.now().Unix(), Kind: "account-key-used", Actor: lease.owner, Server: lease.target, Account: lease.accountID, Source: lease.source}
}

// sessionRecord is a session's start, kept to write its end.
type sessionRecord struct {
	entry activityEntry
	at    time.Time
}

// sessionStarted records a terminal, desktop or Files session before anything
// opens. A session whose entry cannot be written does not start.
func (l *Lab) sessionStarted(lease *remoteLease, session string) (sessionRecord, bool) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return sessionRecord{}, false // the gateway stops: nobody would write its end
	}
	l.recorded++
	source := ""
	if s := l.sessions[lease.session]; s != nil {
		source = s.source
	}
	now := l.now()
	l.mu.Unlock()
	e := activityEntry{Time: now.Unix(), Kind: "session-started", Actor: lease.owner, Server: lease.target, Account: lease.accountID, Source: source,
		Detail: map[string]string{"session": session}}
	if lease.files != "" {
		e.Detail["mode"] = string(lease.files)
	}
	if l.store == nil || l.store.record(now, e) != nil {
		l.sessionOver()
		return sessionRecord{}, false
	}
	l.mu.Lock()
	l.listSessionLocked(lease, session, source, now)
	l.mu.Unlock()
	return sessionRecord{entry: e, at: now}, true
}

// sessionOver counts a session out: its end is recorded, or its start was not.
func (l *Lab) sessionOver() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.recorded--; l.recorded == 0 && l.ended != nil {
		close(l.ended)
		l.ended = nil
	}
}

// sessionEnded records how long a session lasted and why it ended: why when
// the caller knows it, else the cause its context ended with, else "closed"
// (the page or the remote side closed it).
func (l *Lab) sessionEnded(ctx context.Context, started sessionRecord, why string) {
	if l.store == nil || started.entry.Kind == "" {
		return
	}
	defer l.sessionOver()
	if why == "" {
		var cause terminalweb.Reason
		why = "closed"
		if errors.As(context.Cause(ctx), &cause) && cause != "" {
			why = string(cause)
		}
	}
	now := l.now()
	e := started.entry
	e.Time, e.Kind = now.Unix(), "session-ended"
	e.Detail = map[string]string{"session": started.entry.Detail["session"], "seconds": strconv.FormatInt(max(0, int64(now.Sub(started.at).Seconds())), 10), "why": why}
	_ = l.store.record(now, e)
}

// commandLog records one terminal session's command lines, one by one while
// their person has room in the record (takeRoom). Past that, lines are
// counted, and the count is recorded with the person's next line or when the
// session ends: a flood of lines cannot push out what others did, and it
// still shows.
type commandLog struct {
	l       *Lab
	started sessionRecord
	// Not yet counted in the record: lines the person had no room for, Enters
	// in full-screen programs and where the screen showed nothing, and lines
	// pasted that no Enter followed.
	many, full, blank, pasted int
}

// note records one Enter's line before the Enter reaches the server; an
// error ends the session as "unrecorded".
func (c *commandLog) note(n terminalweb.CommandNote) error {
	l := c.l
	if l.store == nil {
		return errRefused
	}
	now := l.now()
	// What is only counted is written with the next line, which takes the room
	// of both, or at the end: a count is never refused, so by itself it could
	// fill the record.
	c.count(n)
	if n.Line == "" && n.Hidden == 0 {
		return nil
	}
	entries := c.uncounted(now)
	e := c.started.entry
	e.Time, e.Kind, e.Detail = now.Unix(), "command", map[string]string{}
	if n.Line != "" {
		e.Detail["line"] = n.Line
	}
	if n.Hidden > 0 {
		e.Detail["above"] = strconv.Itoa(n.Hidden)
	}
	for name, on := range map[string]bool{"cut": n.Cut, "unsure": n.Unsure, "late": n.Late} {
		if on {
			e.Detail[name] = "yes"
		}
	}
	switch err := l.store.record(now, append(entries, e)...); {
	case errors.Is(err, errRecordLimit):
		c.many++
	case err != nil:
		return err
	default:
		c.many, c.full, c.blank, c.pasted = 0, 0, 0, 0
	}
	return nil
}

func (c *commandLog) count(n terminalweb.CommandNote) {
	c.full, c.blank, c.pasted = c.full+n.FullScreen, c.blank+n.Blank, c.pasted+n.Pasted
}

// uncounted is an entry for each kind of line no entry has counted yet.
func (c *commandLog) uncounted(now time.Time) (entries []activityEntry) {
	for _, kind := range []struct {
		count int
		why   string
	}{{c.full, "full-screen"}, {c.blank, "not-on-screen"}, {c.pasted, "no-enter"}, {c.many, "too-many"}} {
		if kind.count > 0 {
			e := c.started.entry
			e.Time, e.Kind, e.Detail = now.Unix(), "commands-not-shown", map[string]string{"count": strconv.Itoa(kind.count), "why": kind.why}
			entries = append(entries, e)
		}
	}
	return entries
}

// end records, when the session ends, the lines no entry has counted yet.
func (c *commandLog) end(rest terminalweb.CommandNote) {
	if c.l.store == nil {
		return
	}
	c.count(rest)
	now := c.l.now()
	if entries := c.uncounted(now); len(entries) > 0 {
		_ = c.l.store.record(now, entries...)
	}
}
