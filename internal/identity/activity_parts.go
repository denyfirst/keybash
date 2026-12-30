package identity

import (
	"encoding/binary"
	"errors"
	"iter"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The record has three parts (ADR 0012), each with blocks, a chain and room of
// its own, so that what fills one cannot push out what another holds. Their
// entries are numbered together, in the order they were written.
type activityPart struct {
	bucket []byte
	seal   string // what its blocks are sealed as, and what its chain begins with
	blocks uint64 // how many blocks it holds at most; only tests lower it
}

var (
	// recordMain holds sign-ins, sessions, and every change made in Keybash.
	recordMain = &activityPart{[]byte("activity-v1"), "activity", 448}
	// recordWork holds what people did on servers: files moved and changed,
	// and the command lines of terminals.
	recordWork = &activityPart{[]byte("activity-work-v1"), "activity-work", 512}
	// recordRefused holds the sign-ins refused before anything was proved:
	// whoever reaches the page can cause them.
	recordRefused = &activityPart{[]byte("activity-refused-v1"), "activity-refused", 64}
	// The three together keep at most 32 MiB of entries, about 90,000, so that
	// sealed (about a third larger) they still fit a backup beside everything
	// else.
	activityParts = []*activityPart{recordMain, recordWork, recordRefused}
)

var workKinds = map[string]bool{
	"file-downloaded": true, "file-uploaded": true, "file-replaced": true, "folder-made": true, "renamed": true, "file-deleted": true, "folder-deleted": true,
	"files-not-listed": true, "command": true, "commands-not-shown": true,
}

// partOf is where an entry belongs.
func partOf(e activityEntry) *activityPart {
	switch {
	case workKinds[e.Kind]:
		return recordWork
	case e.Kind == "sign-in-refused" && !provedSteps[e.Detail["step"]]:
		return recordRefused
	}
	return recordMain
}

// provedSteps are the refusals that follow a right password or an
// administrator's code: strangers do not get that far, and each account's
// wrong codes have to wait (ADR 0033).
var provedSteps = map[string]bool{"code": true, "code-wait": true, "reset": true}

// activityHead is where a part's chain stands, in the store's authenticated
// metadata: its last entry's HMAC, and where it now starts. Anchor is the HMAC
// of the last entry that left it, numbered First-1; nil while none has.
// Dropped: a block that did not read has left since, so what is there now
// follows an entry nobody knows. Keybash took it out, and nobody else.
type activityHead struct {
	MAC     []byte
	First   uint64
	Anchor  []byte `json:",omitempty"`
	Dropped bool   `json:",omitempty"`
}

func (m *storeMeta) head(p *activityPart) activityHead {
	var h *activityHead
	switch p {
	case recordMain:
		return activityHead{m.ActivityMAC, m.ActivityFirst, m.ActivityAnchor, m.ActivityDropped}
	case recordWork:
		h = m.ActivityWork
	case recordRefused:
		h = m.ActivityRefused
	}
	if h == nil {
		return activityHead{}
	}
	return *h
}

func (m *storeMeta) setHead(p *activityPart, h activityHead) {
	switch p {
	case recordMain:
		m.ActivityMAC, m.ActivityFirst, m.ActivityAnchor, m.ActivityDropped = h.MAC, h.First, h.Anchor, h.Dropped
	case recordWork:
		m.ActivityWork = &h
	case recordRefused:
		m.ActivityRefused = &h
	}
}

// One person's entries have room of their own in each part: personBurst bytes
// at once, and personDay more each day. What would go past it is counted (files
// and command lines) or refused (everything else, which then does not happen).
// It lives in memory, so a restart gives it back.
const (
	personBurst = 1024 * 1024
	personDay   = 256 * 1024
	// personReserve is kept for signing in and for stopping what is wrong, so
	// a stolen sign-in cannot lock its person out by filling their room.
	personReserve = 64 * 1024
	// limitTold is how often a person's full room is said again.
	limitTold = 24 * time.Hour
)

var (
	// freeKinds are never refused and take no room: ends, whose beginnings
	// took it for them, what counts the rest, and refused sign-ins, which may
	// be a stranger's.
	freeKinds = map[string]bool{"session-ended": true, "signed-out": true, "commands-not-shown": true, "files-not-listed": true,
		"sign-in-refused": true, "record-trimmed": true, "record-limit": true}
	// owedKinds are never refused either, and take what room there is: a wrong
	// code to confirm with comes from someone signed in, whose next sign-in
	// then needs the room they wasted.
	owedKinds = map[string]bool{"confirm-refused": true}
	// pairedKinds take the room of their end too.
	pairedKinds   = map[string]bool{"session-started": true, "signed-in": true}
	reservedKinds = map[string]bool{"signed-in": true, "confirmed": true, "passkey-counter": true, "session-stopped": true, "person-blocked": true, "access-blocked": true}
)

// errRecordLimit refuses an entry its person has no room for.
var errRecordLimit = errors.New("this person's room in the activity record is full")

type roomKey struct {
	actor string
	part  *activityPart
}

type personRoom struct {
	left     float64
	at, told time.Time
}

// takeRoom takes size bytes of the room entry's person has in part, and
// reports false when there are not that many. Only a write calls it, so one
// at a time.
func (s *Store) takeRoom(part *activityPart, entry activityEntry, size int, now time.Time) bool {
	if entry.Actor == "" || freeKinds[entry.Kind] {
		return true
	}
	key := roomKey{entry.Actor, part}
	r := s.rooms[key]
	if r == nil {
		if s.rooms == nil {
			s.rooms = map[roomKey]*personRoom{}
		}
		r = &personRoom{left: personBurst, at: now}
		s.rooms[key] = r
	}
	r.left = min(personBurst, r.left+max(0, now.Sub(r.at).Hours())*personDay/24)
	r.at = now
	need, floor := float64(size), float64(personReserve)
	if pairedKinds[entry.Kind] {
		need *= 2
	}
	if part != recordMain || reservedKinds[entry.Kind] {
		floor = 0
	}
	if owedKinds[entry.Kind] {
		r.left = max(0, r.left-need)
		return true
	}
	if r.left < floor+need {
		s.limited = &activityEntry{Time: now.Unix(), Kind: "record-limit", Actor: entry.Actor, Detail: map[string]string{"of": map[bool]string{true: "work", false: "changes"}[part == recordWork]}}
		return false
	}
	r.left -= need
	return true
}

// sayLimit writes, after a write that found a person's room full, that it is:
// once a day for each person and part. The caller holds s.writing.
func (s *Store) sayLimit() {
	note := s.limited
	s.limited = nil
	if note == nil || !s.ready() {
		return
	}
	part := recordMain
	if note.Detail["of"] == "work" {
		part = recordWork
	}
	r, now := s.rooms[roomKey{note.Actor, part}], time.Unix(note.Time, 0)
	if r == nil || !r.told.IsZero() && now.Sub(r.told).Abs() < limitTold {
		return
	}
	if s.commit(func(tx *bolt.Tx) error { return s.appendActivity(tx, now, *note) }) == nil {
		r.told = now
		s.eraseFreed()
	}
}

// activityYoung is an age at which entries should still be there. When they
// leave younger than it to make room, the entry that says so is marked, which
// alerts, at most once in youngTold.
const (
	activityYoung = 30 * 24 * time.Hour
	youngTold     = 7 * 24 * time.Hour
)

// trimmed starts the entry that says count entries left part, the newest of
// them written at until, and unread blocks nobody can count; forRoom says it
// was to make room.
func trimmed(m *storeMeta, part *activityPart, count, unread int, until int64, forRoom bool, now time.Time) activityEntry {
	e := activityEntry{Time: now.Unix(), Kind: "record-trimmed", Detail: map[string]string{"count": strconv.Itoa(count)}}
	if count > 0 {
		e.Detail["until"] = strconv.FormatInt(until, 10)
	}
	if unread > 0 {
		e.Detail["unread"] = strconv.Itoa(unread)
	}
	switch part {
	case recordWork:
		e.Detail["of"] = "work"
	case recordRefused:
		e.Detail["of"] = "refused"
		return e
	}
	if since := now.Sub(time.Unix(m.ActivityYoung, 0)).Abs(); forRoom && now.Sub(time.Unix(until, 0)) < activityYoung && since >= youngTold {
		e.Detail["young"], m.ActivityYoung = "yes", now.Unix()
	}
	return e
}

// blockOf is the number a block's key says.
func blockOf(key []byte) uint64 { return binary.BigEndian.Uint64(key) }

// edge is the number of a part's oldest block, or of its newest; zero when it
// has none. It is refused when the page that says so does not read, or says
// what is no block's number.
func (s *Store) edge(b *bolt.Bucket, newest bool) (n uint64, e error) {
	e = s.guard(func() error {
		move := b.Cursor().First
		if newest {
			move = b.Cursor().Last
		}
		k, _ := move()
		if k == nil {
			return nil
		}
		if len(k) != 8 || blockOf(k) == 0 {
			return errRefused
		}
		n = blockOf(k)
		return nil
	})
	return n, e
}

// span is the numbers a part's blocks have, which follow one another. Where
// the page of its oldest or newest block does not read, that end is as far as
// it can be.
func (s *Store) span(b *bolt.Bucket, part *activityPart) (first, last uint64, ok bool) {
	first, fe := s.edge(b, false)
	last, le := s.edge(b, true)
	if fe != nil && le != nil {
		return 0, 0, false
	}
	if fe != nil {
		first = last - min(last-1, 2*part.blocks)
	} else if le != nil {
		last = first + 2*part.blocks
	}
	return first, last, true
}

// activityWalk reads one part's entries, block by block: back from the newest,
// or on from the oldest. A block that does not read is passed over: the rest
// of the record still reads, and the check shows the break.
type activityWalk struct {
	s       *Store
	part    *activityPart
	b       *bolt.Bucket
	blocks  []uint64 // those it has not read yet, lowest first
	back    bool
	entries []activityEntry // of the block it stands on, not given yet
}

// next is the walk's next entry, which stays until taken; nil at its end.
func (w *activityWalk) next() *activityEntry {
	for len(w.entries) == 0 {
		if len(w.blocks) == 0 {
			return nil
		}
		n := w.blocks[0]
		if w.back {
			n, w.blocks = w.blocks[len(w.blocks)-1], w.blocks[:len(w.blocks)-1]
		} else {
			w.blocks = w.blocks[1:]
		}
		if block, _, e := w.s.readBlock(w.b, w.part, n); e == nil {
			w.entries = block.Entries
		}
	}
	if w.back {
		return &w.entries[len(w.entries)-1]
	}
	return &w.entries[0]
}

func (w *activityWalk) take() {
	if w.back {
		w.entries = w.entries[:len(w.entries)-1]
		return
	}
	w.entries = w.entries[1:]
}

// activityFrom walks all parts together: numbered below from, newest first
// (from zero: all), or, not back, from from on, oldest first.
func (s *Store) activityFrom(tx *bolt.Tx, from uint64, back bool) iter.Seq[activityEntry] {
	return func(yield func(activityEntry) bool) {
		var walks []*activityWalk
		for _, part := range activityParts {
			b := tx.Bucket(part.bucket)
			if b == nil {
				continue
			}
			blocks, ok := s.blockNumbers(b, part)
			if !ok || len(blocks) == 0 {
				continue
			}
			// When a block on the way to it does not read: from the end.
			if i, found := s.blockFor(b, part, blocks, from); found && from != 0 && back {
				blocks = blocks[:i+1]
			} else if found && from != 0 {
				blocks = blocks[i:]
			}
			walks = append(walks, &activityWalk{s: s, part: part, b: b, blocks: blocks, back: back})
		}
		for {
			var at *activityWalk
			var entry *activityEntry
			for _, w := range walks {
				e := w.next()
				for ; e != nil && from != 0 && (back && e.Seq >= from || !back && e.Seq < from); e = w.next() {
					w.take()
				}
				if e != nil && (entry == nil || back && e.Seq > entry.Seq || !back && e.Seq < entry.Seq) {
					at, entry = w, e
				}
			}
			if entry == nil {
				return
			}
			given := *entry
			at.take()
			if !yield(given) {
				return
			}
		}
	}
}

// activityLeft reports whether entries numbered after after have left a part
// that holds entries which alert: the reader that stands at after missed them.
func (s *Store) activityLeft(tx *bolt.Tx, after uint64) (bool, error) {
	m, e := s.meta(tx)
	if e != nil {
		return false, e
	}
	for _, part := range []*activityPart{recordMain, recordRefused} {
		if h := m.head(part); h.Anchor != nil && h.First > after+1 {
			return true, nil
		}
	}
	return false, nil
}
