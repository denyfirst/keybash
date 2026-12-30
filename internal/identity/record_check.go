package identity

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"errors"
	"slices"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The record's chains are followed some blocks at a time, each time in a short
// read of its own: a full record takes seconds, and neither a click nor a
// write may wait for that (ADR 0012).

// recordStep is how many blocks one such read follows.
const recordStep = 16

const (
	// activityRecheck is how old the last check may be when the Activity page
	// is opened. The page's own check goes on from where the last one came to.
	activityRecheck = 10 * time.Minute
	// recordWhole is how often the chains are followed from their beginning
	// while Keybash runs, as at every start.
	recordWhole = 24 * time.Hour
	// recordWait is how long the page waits for the first check after a start.
	recordWait = 8 * time.Second
)

// activityCheck is what following the chains found.
type activityCheck struct {
	Entries uint64
	Broken  bool
	At      uint64 // the first entry that does not follow, when broken
	Taken   int    // what no damage to the file explains: blocks that are not there, entries that do not follow
}

// chainWalk is where one part's chain has been followed to.
type chainWalk struct {
	block    uint64 // the block it stands in; zero before the first
	next     uint64 // the lowest number the next entry can have
	previous []byte // the HMAC the next entry follows
	entries  uint64
	recordBreaks
	taken int  // see activityCheck
	lost  bool // what the next entry follows is not known, and that was counted
}

// recordBreaks is how often a part's chain does not hold, the first entry that
// does not follow, and the numbers of those the chain goes on with, added up:
// more taken out beside a break moves one of them. Open: nothing follows the
// last break yet.
type recordBreaks struct {
	Count  int
	At, On uint64
	Open   bool
}

// after reports whether something was taken out or changed since was was found.
// Fewer than before, and none before them: some have left the record.
func (b recordBreaks) after(was recordBreaks) bool {
	switch {
	case b.Count == 0 || b == was:
		return false
	case b.Count != was.Count:
		return b.Count > was.Count || b.At < was.At
	}
	return b.At != was.At || b.On != was.On && !was.Open
}

// recordWalk has one chainWalk for each of activityParts.
type recordWalk []chainWalk

func newRecordWalk() recordWalk { return make(recordWalk, len(activityParts)) }

func (r recordWalk) check() (c activityCheck) {
	for _, w := range r {
		c.Entries, c.Taken = c.Entries+w.entries, c.Taken+w.taken
		if w.Count > 0 && (!c.Broken || w.At < c.At) {
			c.Broken, c.At = true, w.At
		}
	}
	return c
}

// broke counts a break before entry next. The entry after it is the first of
// what follows, so that a second break is found too.
func (w *chainWalk) broke() {
	if w.lost {
		return
	}
	if w.Count++; w.Count == 1 {
		w.At = w.next
	}
	w.lost, w.Open = true, true
}

// strayed counts a break where everything reads.
func (w *chainWalk) strayed() {
	if !w.lost {
		w.taken++
	}
	w.broke()
}

// checkActivity follows each part of the record from where it starts to its
// head: every entry must follow the one before it, every block its
// predecessor, and the last entry must be the head the metadata names.
func (s *Store) checkActivity(tx *bolt.Tx) activityCheck {
	walk, every := newRecordWalk(), int(^uint(0)>>1)
	if _, e := s.follow(tx, walk, every); e != nil {
		return activityCheck{Broken: true}
	}
	return walk.check()
}

// follow goes on along the chains for at most so many blocks, and reports
// whether it came to the head of every one.
func (s *Store) follow(tx *bolt.Tx, walk recordWalk, blocks int) (bool, error) {
	m, e := s.meta(tx)
	if e != nil {
		return false, e
	}
	for i, part := range activityParts {
		if !s.followPart(tx.Bucket(part.bucket), part, &walk[i], m.head(part), m.ActivityNext, &blocks) {
			return false, nil
		}
	}
	return true, nil
}

func (s *Store) followPart(b *bolt.Bucket, part *activityPart, w *chainWalk, h activityHead, end uint64, blocks *int) bool {
	numbers, ok := s.blockNumbers(b, part)
	begin := w.next == 0
	if begin || len(numbers) > 0 && numbers[0] > w.block {
		// Where the walk stood has left the record: it goes on from where the
		// record now starts, which cannot lie before that.
		if first := max(h.First, 1); begin || first >= w.next {
			// A walk that stood in the block that did not read has counted it.
			counted := h.Dropped && w.lost
			w.previous, w.next, w.lost, w.Open = h.Anchor, first, counted, counted && w.Open
			if h.Dropped {
				w.broke()
			}
		} else {
			w.strayed()
		}
	}
	if !ok {
		w.broke()
		return true
	}
	if begin && b != nil {
		if _, e := s.edge(b, false); e != nil { // also a key that is no block's number
			w.broke()
		}
	}
	for _, n := range numbers {
		if n < w.block {
			continue
		}
		if *blocks <= 0 {
			return false
		}
		*blocks--
		block, _, e := s.readBlock(b, part, n)
		again := n == w.block
		w.block = n
		if e != nil || block.First != block.Entries[0].Seq {
			if s.guard(func() error {
				if b.Get(blockKey(n)) == nil {
					return errRefused
				}
				return nil
			}) == errRefused {
				w.taken++
			}
			w.broke()
			continue
		}
		var stood []byte // the last entry of it that was followed before
		for _, entry := range block.Entries {
			if again && entry.Seq < w.next {
				stood = entry.MAC
				continue
			}
			if again && !w.lost && !hmac.Equal(stood, w.previous) {
				w.strayed()
			}
			again = false
			if entry.Seq < w.next || entry.Seq >= end || !entry.valid() || !w.lost && subtle.ConstantTimeCompare(entry.MAC, s.chain(part, w.previous, entry)) != 1 {
				w.strayed()
			}
			if w.lost {
				w.On, w.Open = w.On+entry.Seq, false
			}
			w.previous, w.next, w.lost = entry.MAC, entry.Seq+1, false
			w.entries++
		}
		if again && !w.lost && !hmac.Equal(stood, w.previous) {
			w.strayed()
		}
	}
	// The newest block never leaves: gone, it was taken out, also when the walk
	// has read it before.
	if w.block != 0 && (len(numbers) == 0 || numbers[len(numbers)-1] < w.block) || !w.lost && !hmac.Equal(w.previous, h.MAC) {
		w.strayed()
	}
	return true
}

// blockNumbers are the numbers of a part's blocks, lowest first. Blocks are
// numbered one after another, so the oldest and the newest say them all, also
// those on a page that does not read. Where these two cannot be right, for
// which one wrong bit is enough, the pages are asked for every number. It
// reports false when none can be read, and there may be some.
func (s *Store) blockNumbers(b *bolt.Bucket, part *activityPart) (numbers []uint64, ok bool) {
	if b == nil {
		return nil, true
	}
	first, last, ok := s.span(b, part)
	if !ok || last == 0 && first == 0 {
		return nil, ok
	}
	if first <= last && last-first <= 2*part.blocks {
		for n := first; n <= last; n++ {
			numbers = append(numbers, n)
		}
		return numbers, true
	}
	for _, back := range []bool{false, true} {
		_ = s.guard(func() error {
			c := b.Cursor()
			move, on := c.First, c.Next
			if back {
				move, on = c.Last, c.Prev
			}
			for k, _ := move(); k != nil; k, _ = on() {
				if len(k) == 8 {
					numbers = append(numbers, blockOf(k))
				}
			}
			return nil
		})
	}
	slices.Sort(numbers)
	return slices.Compact(numbers), true
}

// toldBreaks are the breaks of each part that an entry was written for.
func (m *storeMeta) toldBreaks() []recordBreaks {
	return append(slices.Clone(m.ActivityBreaks), make([]recordBreaks, len(activityParts))...)[:len(activityParts)]
}

// tellBreaks writes an entry, which alerts, for every part with a break that
// none was written for. A break stays until what is around it leaves the
// record, so what was said is kept with the record's heads.
func (s *Store) tellBreaks(walk recordWalk, now time.Time) error {
	found := make([]recordBreaks, len(activityParts))
	for i, w := range walk {
		found[i] = w.recordBreaks
	}
	same := false
	if e := s.view(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		same = slices.Equal(m.toldBreaks(), found)
		return e
	}); e != nil || same {
		return e
	}
	return s.updateWhy(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		if e != nil {
			return e
		}
		var notes []activityEntry
		for i, was := range m.toldBreaks() {
			if !found[i].after(was) {
				continue
			}
			note := activityEntry{Time: now.Unix(), Kind: "record-broken", Detail: map[string]string{"from": strconv.FormatUint(found[i].At, 10)}}
			switch activityParts[i] {
			case recordWork:
				note.Detail["of"] = "work"
			case recordRefused:
				note.Detail["of"] = "refused"
			}
			notes = append(notes, note)
		}
		m.ActivityBreaks = found
		if e := s.putMeta(tx, m); e != nil {
			return e
		}
		return s.appendActivity(tx, now, notes...)
	})
}

// recordState is what the gateway knows of the record's chains. The channel
// has room for one: whoever is in it follows them, and touches walk.
type recordState struct {
	turn chan struct{}
	walk recordWalk // where the last check came to
	// Under l.mu: what it found, when, and when one last began at the
	// beginning. The zero time: none has ended yet.
	found       activityCheck
	at, wholeAt time.Time
}

// startRecordCheck follows the chains from their beginning, as every start
// does. A small record is done before the first request; a large one goes on
// beside them.
func (l *Lab) startRecordCheck() {
	l.record.turn <- struct{}{}
	walk := newRecordWalk()
	if l.followRecord(walk, 1) {
		<-l.record.turn
		return
	}
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		defer func() { <-l.record.turn }()
		l.followRecord(walk, 0)
	}()
}

// checkRecord goes on along the chains from where the last check came to, or
// follows them from their beginning. It gives up when ctx ends before its turn
// comes. It is called without l.mu.
func (l *Lab) checkRecord(ctx context.Context, whole bool) {
	select {
	case l.record.turn <- struct{}{}:
	case <-ctx.Done():
		return
	case <-l.stop:
		return
	}
	defer func() { <-l.record.turn }()
	walk := slices.Clone(l.record.walk)
	if whole || walk == nil {
		walk = newRecordWalk()
	}
	l.followRecord(walk, 0)
}

// followRecord follows walk to its end in at most so many reads, zero for as
// many as it takes, and then keeps and tells what it found. It reports whether
// it came to the end. The caller has the turn.
func (l *Lab) followRecord(walk recordWalk, reads int) bool {
	for n, done := 1, false; !done; n++ {
		select {
		case <-l.stop:
			return false
		default:
		}
		if e := l.store.view(func(tx *bolt.Tx) (e error) { done, e = l.store.follow(tx, walk, recordStep); return e }); e != nil {
			l.recordFound(nil, activityCheck{Broken: true})
			return true
		}
		if !done && n == reads {
			return false
		}
	}
	check := walk.check()
	if check.Broken {
		l.store.tell(&l.store.toldBroken, "the activity record is not whole from entry "+strconv.FormatUint(check.At, 10)+" on: entries were taken out or changed outside Keybash, or a page of the file does not read")
	}
	l.mu.Lock()
	now := l.now()
	l.mu.Unlock()
	_ = l.store.tellBreaks(walk, now)
	l.recordFound(walk, check)
	return true
}

func (l *Lab) recordFound(walk recordWalk, check activityCheck) {
	l.record.walk = walk
	l.mu.Lock()
	defer l.mu.Unlock()
	l.record.found, l.record.at = check, l.now()
}

// recordDueLocked starts the daily check from the beginning. The expirer calls
// it every second.
func (l *Lab) recordDueLocked() {
	if l.store == nil || l.closed || l.record.at.IsZero() || l.now().Sub(l.record.wholeAt).Abs() < recordWhole {
		return
	}
	l.record.wholeAt = l.now()
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		l.checkRecord(context.Background(), true)
	}()
}

// errRecordUnknown: the first check after the start has not ended.
var errRecordUnknown = errors.New("the activity record is still being checked")

// recordChecked is whether the chains hold, for a page. It waits only for the
// first check after a start; later, a check under way answers the next one.
func (l *Lab) recordChecked(ctx context.Context) (activityCheck, error) {
	l.mu.Lock()
	found, at, now := l.record.found, l.record.at, l.now()
	l.mu.Unlock()
	if !at.IsZero() && now.Sub(at).Abs() < activityRecheck {
		return found, nil
	}
	ctx, cancel := context.WithTimeout(ctx, recordWait)
	defer cancel()
	if !at.IsZero() {
		select {
		case l.record.turn <- struct{}{}:
			<-l.record.turn
		default:
			return found, nil
		}
	}
	l.checkRecord(ctx, false)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.record.at.IsZero() {
		return activityCheck{}, errRecordUnknown
	}
	return l.record.found, nil
}
