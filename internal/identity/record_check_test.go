package identity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
	bolt "go.etcd.io/bbolt"
)

// fillPart gives part so many blocks more.
func fillPart(t *testing.T, s *Store, part *activityPart, blocks uint64, now time.Time) {
	t.Helper()
	for want := blocksOf(t, s, part) + blocks; blocksOf(t, s, part) < want; {
		if s.record(now, slices.Repeat([]activityEntry{lineOf(part)}, 4)...) != nil {
			t.Fatal("entry refused")
		}
	}
}

// outside changes a part's blocks as whoever can write the file would.
func outside(t *testing.T, s *Store, part *activityPart, change func(b *bolt.Bucket) error) {
	t.Helper()
	if s.update(func(tx *bolt.Tx) error { return change(tx.Bucket(part.bucket)) }) != nil {
		t.Fatal("the file was not changed")
	}
}

func cut(n func(first, last uint64) uint64) func(b *bolt.Bucket) error {
	return func(b *bolt.Bucket) error {
		first, _ := b.Cursor().First()
		last, _ := b.Cursor().Last()
		return b.Delete(blockKey(n(blockOf(first), blockOf(last))))
	}
}

// brokenNotes are the entries that say the record is not whole, oldest first.
func brokenNotes(t *testing.T, s *Store) []activityEntry {
	t.Helper()
	notes := entries(t, s, only("record-broken"))
	slices.Reverse(notes)
	return notes
}

// started is Keybash on s, with its journal; it plans no copy by itself.
func started(t *testing.T, s *Store) (*Lab, *journalled) {
	t.Helper()
	journal := &journalled{}
	s.backupQuiet = true
	l, e := NewPersistent("https://127.0.0.1:8443", s, Journal(journal))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = l.Close() })
	recordSettled(t, l)
	return l, journal
}

// recordSettled waits until no check of the record is under way.
func recordSettled(t *testing.T, l *Lab) {
	t.Helper()
	select {
	case l.record.turn <- struct{}{}:
		<-l.record.turn
	case <-time.After(20 * time.Second):
		t.Fatal("the record is still being checked")
	}
}

// The oldest block does not read, and leaves when the part is over its size.
// That Keybash took it out itself is no reason to tell of somebody else, nor
// to tell of the same break again; what is taken out beside it is one.
func TestABlockThatDidNotReadAndLeftIsNobodysDoing(t *testing.T) {
	s, _ := activityStore(t)
	now := time.Now()
	fillPart(t, s, recordWork, 4, now)
	walk := newRecordWalk()
	stepped := func(blocks int) {
		t.Helper()
		if s.view(func(tx *bolt.Tx) error { _, e := s.follow(tx, walk, blocks); return e }) != nil {
			t.Fatal("the record did not read")
		}
	}
	tell := func(want int) {
		t.Helper()
		whole := newRecordWalk()
		if s.view(func(tx *bolt.Tx) error { _, e := s.follow(tx, whole, 1000); return e }) != nil || s.tellBreaks(whole, now) != nil {
			t.Fatal("the record did not read")
		}
		if got := brokenNotes(t, s); len(got) != want {
			t.Fatalf("told %d times, want %d: %+v", len(got), want, got)
		}
	}
	outside(t, s, recordWork, func(b *bolt.Bucket) error { return b.Put(blockKey(1), []byte("does not read")) })
	stepped(int(blocksOf(t, s, recordMain)) + 1) // #nosec G115 -- it stands in that block now
	was := check(t, s)
	tell(1)
	lowerBlocks(t, recordWork, blocksOf(t, s, recordWork)-1)
	if s.record(now, lineOf(recordWork)) != nil || !headOf(t, s, recordWork).Dropped {
		t.Fatal("it did not leave")
	}
	if c := check(t, s); !c.Broken || c.Taken != 0 || c.At != was.At {
		t.Fatalf("after it left %+v, before %+v", c, was)
	}
	tell(1)
	if stepped(1000); walk.check().Taken != 0 || walk[slices.Index(activityParts, recordWork)].Count != 1 {
		t.Fatalf("in steps %+v", walk)
	}
	lowerBlocks(t, recordWork, 100)
	kept := make([][]byte, 1)
	outside(t, s, recordWork, func(b *bolt.Bucket) error {
		kept[0] = bytes.Clone(b.Get(blockKey(2)))
		return b.Delete(blockKey(2))
	})
	tell(2)
	outside(t, s, recordWork, func(b *bolt.Bucket) error { return b.Put(blockKey(2), kept[0]) })
	// Once the block after it has left too, everything follows something known.
	lowerBlocks(t, recordWork, 2)
	if s.record(now, lineOf(recordWork)) != nil {
		t.Fatal("entry refused")
	}
	if c := check(t, s); c.Broken || headOf(t, s, recordWork).Dropped {
		t.Fatalf("after the next left too: %+v", c)
	}
}

// What was taken out of the record, or changed, is told at the next start: in
// the record, by an alert, in the journal and on the page; and once.
func TestARecordThatIsNotWholeIsTold(t *testing.T) {
	for _, c := range []struct {
		name   string
		part   *activityPart
		of     string
		change func(b *bolt.Bucket) error
	}{
		{"the newest block taken out", recordMain, "", cut(func(_, last uint64) uint64 { return last })},
		{"one in the middle taken out", recordWork, "work", cut(func(first, _ uint64) uint64 { return first + 1 })},
		{"the oldest taken out", recordRefused, "refused", cut(func(first, _ uint64) uint64 { return first })},
		{"one that does not read", recordMain, "", func(b *bolt.Bucket) error { return b.Put(blockKey(2), []byte(`{"Version":1}`)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, key, dir := bootstrapped(t)
			now := time.Now()
			fillPart(t, s, c.part, 4, now)
			outside(t, s, c.part, c.change)
			at, reads := check(t, s).At, c.name != "one that does not read"
			if at == 0 || (check(t, s).Taken != 0) != reads {
				t.Fatalf("the change shows as %+v", check(t, s))
			}
			for start := range 3 {
				l, journal := started(t, s)
				notes := brokenNotes(t, s)
				if len(notes) != 1 || notes[0].Detail["from"] != strconv.FormatUint(at, 10) || notes[0].Detail["of"] != c.of {
					t.Fatalf("start %d: %+v, broken from %d on", start, notes, at)
				}
				if word, _ := alertOf(notes[0]); word != "record-broken" || alerts.Group(word) != "security" {
					t.Fatal("no alert")
				}
				if said := journal.all(); strings.Count(said, "\n") != 1 || !strings.Contains(said, "the activity record is not whole from entry "+strconv.FormatUint(at, 10)+" on") {
					t.Fatalf("the journal says %q", said)
				}
				if found, e := l.recordChecked(t.Context()); e != nil || !found.Broken || found.At != at {
					t.Fatalf("the page is told %+v, %v", found, e)
				}
				if l.Close() != nil || s.Close() != nil {
					t.Fatal("Keybash did not stop")
				}
				var e error
				if s, e = openStore(dir, key); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { _ = s.Close() })
			}
			// Another one is told too, before the first or after it.
			fillPart(t, s, c.part, 4, now)
			for more, n := range []func(first, last uint64) uint64{func(_, last uint64) uint64 { return last - 1 }, func(first, _ uint64) uint64 { return first }} {
				outside(t, s, c.part, cut(n))
				l, _ := started(t, s)
				if notes := brokenNotes(t, s); len(notes) != more+2 {
					t.Fatalf("after %d more: %+v", more+1, notes)
				}
				if l.Close() != nil || s.Close() != nil {
					t.Fatal("Keybash did not stop")
				}
				var e error
				if s, e = openStore(dir, key); e != nil {
					t.Fatal(e)
				}
			}
			if s.Close() != nil {
				t.Fatal("the store did not close")
			}
		})
	}
}

// A whole record is told of nowhere, and writes nothing at a start.
func TestAWholeRecordIsQuiet(t *testing.T) {
	s, _ := activityStore(t)
	for _, part := range activityParts {
		fillPart(t, s, part, 2, time.Now())
	}
	before := head(t, s)
	s.backupQuiet = true
	journal := &journalled{}
	l, e := NewPersistent("https://127.0.0.1:8443", s, Journal(journal))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = l.Close() })
	l.mu.Lock()
	begun := l.record.wholeAt
	l.mu.Unlock()
	if begun.IsZero() {
		t.Fatal("the start's own check does not count as the day's")
	}
	recordSettled(t, l)
	if found, e := l.recordChecked(t.Context()); e != nil || found.Broken || found.Entries == 0 || found.Taken != 0 {
		t.Fatalf("%+v, %v", found, e)
	}
	if head(t, s) != before || journal.all() != "" {
		t.Fatalf("a start wrote %d entries and %q", head(t, s)-before, journal.all())
	}
	made := writes(t, s)
	l.checkRecord(t.Context(), true)
	if writes(t, s) != made {
		t.Fatal("a check of a whole record writes")
	}
	// Once Keybash stops, a check under way ends without an answer.
	if l.Close() != nil || l.followRecord(newRecordWalk(), 0) {
		t.Fatal("the stop waits for the record")
	}
}

// While Keybash runs, the record is followed whole once a day, and at once
// when a copy finds that it does not hold.
func TestABreakIsFoundWhileKeybashRuns(t *testing.T) {
	for _, c := range []struct {
		name string
		meet func(t *testing.T, f *adminLab)
	}{
		{"the day's check", func(t *testing.T, f *adminLab) {
			second := func() {
				f.l.mu.Lock()
				f.l.everySecondLocked()
				f.l.mu.Unlock()
				time.Sleep(50 * time.Millisecond) // a check, if there is one, has the turn by now
				recordSettled(t, f.l)
			}
			f.advance(23 * time.Hour)
			second()
			if len(brokenNotes(t, f.store)) != 0 {
				t.Fatal("checked whole before the day was over")
			}
			f.advance(2 * time.Hour)
			second()
		}},
		{"a copy", func(t *testing.T, f *adminLab) { backUpNow(t, f, 202) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := adminFixture(t)
			f.alice.expect("POST", "/api/backups/schedule", inputJSON(map[string]string{"every": "off", "keep": "14"}), 204) // no copy but the one asked for
			fillPart(t, f.store, recordWork, 4, f.now)
			f.l.checkRecord(t.Context(), true) // what goes on from here does not look back
			outside(t, f.store, recordWork, cut(func(first, _ uint64) uint64 { return first + 1 }))
			c.meet(t, f)
			for until := time.Now().Add(10 * time.Second); len(brokenNotes(t, f.store)) == 0 && time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
			}
			if notes := brokenNotes(t, f.store); len(notes) != 1 || notes[0].Detail["of"] != "work" {
				t.Fatalf("told: %+v", notes)
			}
		})
	}
}

// Followed a block at a time, with entries written in between, the chains say
// what they say when they are followed at once.
func TestTheRecordIsFollowedInSteps(t *testing.T) {
	whole := func(t *testing.T, s *Store, blocks int) (activityCheck, int) {
		t.Helper()
		walk, steps := newRecordWalk(), 0
		for done := false; !done; steps++ {
			if s.view(func(tx *bolt.Tx) (e error) { done, e = s.follow(tx, walk, blocks); return e }) != nil || steps > 200 {
				t.Fatal("the record is not followed to its end")
			}
		}
		return walk.check(), steps
	}
	s, _ := activityStore(t)
	now := time.Now()
	for _, part := range activityParts {
		fillPart(t, s, part, 5, now)
	}
	for _, change := range []func(b *bolt.Bucket) error{nil, cut(func(first, _ uint64) uint64 { return first + 1 }), cut(func(_, last uint64) uint64 { return last })} {
		if change != nil {
			outside(t, s, recordWork, change)
		}
		want := check(t, s)
		if want.Broken != (change != nil) {
			t.Fatalf("at once: %+v", want)
		}
		got, steps := whole(t, s, 5)
		if got != want || steps < 2 {
			t.Fatalf("in %d steps %+v, at once %+v", steps, got, want)
		}
	}
	if want := check(t, s); want.Taken != 2 {
		t.Fatalf("%+v, and two blocks were taken out", want)
	}
}

// A walk goes on where it stood: over what was written since, and after what
// has left since; and what it had read and is gone, it misses.
func TestACheckGoesOnFromTheLast(t *testing.T) {
	walked := func(t *testing.T, s *Store, walk recordWalk) activityCheck {
		t.Helper()
		if s.view(func(tx *bolt.Tx) error {
			done, e := s.follow(tx, walk, 1000)
			if !done {
				t.Fatal("not followed to the end")
			}
			return e
		}) != nil {
			t.Fatal("the record did not read")
		}
		return walk.check()
	}
	now := time.Now()
	t.Run("on and on", func(t *testing.T) {
		s, _ := activityStore(t)
		walk := newRecordWalk()
		for range 6 {
			fillPart(t, s, recordWork, 1, now)
			if s.record(now, lineOf(recordMain), lineOf(recordRefused)) != nil {
				t.Fatal("entry refused")
			}
			if c := walked(t, s, walk); c != check(t, s) || c.Broken {
				t.Fatalf("%+v, and whole %+v", c, check(t, s))
			}
		}
	})
	t.Run("after what left", func(t *testing.T) {
		s, _ := activityStore(t)
		fillPart(t, s, recordWork, 2, now)
		walk := newRecordWalk()
		_ = walked(t, s, walk)
		lowerBlocks(t, recordWork, 2)
		fillPart(t, s, recordRefused, 1, now)
		for range 12 { // every block the walk has read leaves
			if s.record(now, slices.Repeat([]activityEntry{lineOf(recordWork)}, 4)...) != nil {
				t.Fatal("entry refused")
			}
		}
		if c := walked(t, s, walk); c.Broken || check(t, s).Broken {
			t.Fatalf("%+v", c)
		}
	})
	// A part the walk has read nothing of yet: it was empty, or the walk had
	// come only to where it begins. Then its oldest blocks leave.
	t.Run("before the first", func(t *testing.T) {
		s, _ := activityStore(t)
		lowerBlocks(t, recordWork, 3)
		fillPart(t, s, recordWork, 3, now)
		walk := newRecordWalk()
		if s.view(func(tx *bolt.Tx) error {
			done, e := s.follow(tx, walk, int(blocksOf(t, s, recordMain))) // #nosec G115 -- a few
			if done {
				t.Fatal("followed to the end")
			}
			return e
		}) != nil {
			t.Fatal("the record did not read")
		}
		lowerBlocks(t, recordRefused, 2)
		for _, part := range []*activityPart{recordWork, recordRefused} {
			for was := headOf(t, s, part).Anchor; bytes.Equal(headOf(t, s, part).Anchor, was); {
				if s.record(now, slices.Repeat([]activityEntry{lineOf(part)}, 4)...) != nil {
					t.Fatal("entry refused")
				}
			}
		}
		if c := walked(t, s, walk); c.Broken || check(t, s).Broken {
			t.Fatalf("%+v", c)
		}
	})
	newest := func(change func(t *testing.T, s *Store, b *bolt.Bucket, n uint64) error) func(t *testing.T) {
		return func(t *testing.T) {
			s, _ := activityStore(t)
			fillPart(t, s, recordWork, 3, now)
			var before []byte
			var n uint64
			outside(t, s, recordWork, func(b *bolt.Bucket) error {
				k, v := b.Cursor().Last()
				n, before = blockOf(k), slices.Clone(v)
				return nil
			})
			if s.record(now, lineOf(recordWork)) != nil {
				t.Fatal("entry refused")
			}
			walk := newRecordWalk()
			if walked(t, s, walk).Broken {
				t.Fatal("broken before anything happened")
			}
			outside(t, s, recordWork, func(b *bolt.Bucket) error {
				if change == nil {
					return b.Put(blockKey(n), before)
				}
				return change(t, s, b, n)
			})
			if c := walked(t, s, slices.Clone(walk)); !c.Broken || c.Taken != 1 {
				t.Fatalf("with nothing written since: %+v", c)
			}
			if s.record(now, lineOf(recordWork)) != nil {
				t.Fatal("entry refused")
			}
			if c := walked(t, s, walk); !c.Broken || c.Taken != 1 {
				t.Fatalf("with something written since: %+v", c)
			}
		}
	}
	t.Run("an earlier newest block", newest(nil))
	t.Run("all it has read, and the start not moved", func(t *testing.T) {
		s, _ := activityStore(t)
		fillPart(t, s, recordWork, 2, now)
		walk := newRecordWalk()
		_ = walked(t, s, walk)
		stood := walk[1]
		fillPart(t, s, recordWork, 2, now)
		outside(t, s, recordWork, func(b *bolt.Bucket) error {
			for n := uint64(1); n <= stood.block; n++ {
				if e := b.Delete(blockKey(n)); e != nil {
					return e
				}
			}
			return nil
		})
		if c := walked(t, s, walk); !c.Broken || c.At != stood.next {
			t.Fatalf("%+v, and it stood before %d", c, stood.next)
		}
	})
	t.Run("no newest block", newest(func(_ *testing.T, _ *Store, b *bolt.Bucket, n uint64) error { return b.Delete(blockKey(n)) }))
}

// The check holds up nobody: it goes on while others hold the gateway's lock,
// and does not hold it while it reads.
func TestTheCheckHoldsUpNobody(t *testing.T) {
	f := adminFixture(t)
	fillPart(t, f.store, recordWork, recordStep+4, f.now)
	f.l.checkRecord(t.Context(), true)
	// Closing waits for reads to end, and lets none begin: the check stands. The
	// gateway's lock is free meanwhile, and a page has the last answer. What
	// Keybash does every second reads too, and then stands with the lock in its
	// hands: that attempt says nothing, and the next one a second later does.
	type answer struct {
		found activityCheck
		e     error
	}
	stands := func() (a answer, free bool) {
		f.store.mu.Lock()
		open, ended := sync.OnceFunc(f.store.mu.Unlock), make(chan struct{})
		go func() { defer close(ended); f.l.checkRecord(context.Background(), true) }()
		defer func() { open(); <-ended }()
		for until := time.Now().Add(10 * time.Second); len(f.l.record.turn) == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(until) {
				t.Error("no check began")
				return a, false
			}
		}
		time.Sleep(20 * time.Millisecond)
		if !f.l.mu.TryLock() {
			return a, false
		}
		f.now = f.now.Add(10 * time.Minute)
		f.l.mu.Unlock()
		told := make(chan answer, 1)
		go func() { found, e := f.l.recordChecked(t.Context()); told <- answer{found, e} }()
		select {
		case a = <-told:
			return a, true
		case <-time.After(2 * time.Second):
			open()
			return <-told, false
		}
	}
	a, free := stands()
	for n := 1; !free && n < 5; n++ {
		a, free = stands()
	}
	if !free || a.e != nil || a.found.Broken || a.found.Entries == 0 {
		t.Fatalf("the lock was free: %v; the page was told %+v, %v", free, a.found, a.e)
	}
	// Before the first answer there is none, and nobody is told that all is well.
	f.l.mu.Lock()
	f.l.record.at = time.Time{}
	f.l.mu.Unlock()
	f.l.record.turn <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, e := f.l.recordChecked(ctx); !errors.Is(e, errRecordUnknown) {
		t.Fatalf("before the first check ended: %v", e)
	}
	f.alice.over = ctx
	f.alice.expect("POST", "/api/activity", inputJSON(map[string]string{"before": "", "person": "", "server": "", "what": "", "from": "", "to": ""}), 503)
	f.alice.over = nil
	<-f.l.record.turn
	if found, e := f.l.recordChecked(t.Context()); e != nil || found.Entries == 0 {
		t.Fatalf("after it: %+v, %v", found, e)
	}
}

// The page looks at what was written since, at most every ten minutes.
func TestThePageGoesOnEveryTenMinutes(t *testing.T) {
	f := adminFixture(t)
	fillPart(t, f.store, recordWork, 2, f.now)
	f.l.checkRecord(t.Context(), true)
	outside(t, f.store, recordWork, cut(func(_, last uint64) uint64 { return last }))
	for _, c := range []struct {
		after  time.Duration
		broken bool
	}{{0, false}, {9 * time.Minute, false}, {time.Minute, true}} {
		f.advance(c.after)
		if found, e := f.l.recordChecked(t.Context()); e != nil || found.Broken != c.broken {
			t.Fatalf("%v later: %+v, %v", c.after, found, e)
		}
	}
}

// A copy says from where on the record does not hold, and whether damage to
// the file explains it.
func TestACopySaysWhereTheRecordBreaks(t *testing.T) {
	for _, c := range []struct {
		change func(b *bolt.Bucket) error
		taken  int
	}{{cut(func(first, _ uint64) uint64 { return first + 1 }), 1},
		{func(b *bolt.Bucket) error { return b.Put(blockKey(2), []byte(`{"Version":1}`)) }, 0}} {
		s, _ := activityStore(t)
		fillPart(t, s, recordMain, 4, time.Now())
		outside(t, s, recordMain, c.change)
		want := check(t, s)
		made, e := s.Backup(io.Discard, time.Now())
		if e != nil || !made.ActivityBroken || made.ActivityFrom != want.At || made.ActivityTaken != c.taken || made.DamagedBlocks != 1-c.taken {
			t.Fatalf("%+v, %v, and broken from %d on", made, e, want.At)
		}
	}
}

// slowJournal takes a line only once it is let go.
type slowJournal chan struct{}

func (j slowJournal) Write(p []byte) (int, error) { <-j; return len(p), nil }

// A large record is not followed before Keybash starts, and a stop does not
// wait for it.
func TestAStartDoesNotWaitForALargeRecord(t *testing.T) {
	s, key, dir := bootstrapped(t)
	fillPart(t, s, recordWork, 2*recordStep, time.Now())
	outside(t, s, recordWork, cut(func(_, last uint64) uint64 { return last - 1 }))
	s.backupQuiet = true
	// The check cannot end before its line is in the journal.
	journal, begun := make(slowJournal), make(chan *Lab)
	go func() {
		l, e := NewPersistent("https://127.0.0.1:8443", s, Journal(journal))
		if e != nil {
			l = nil
		}
		begun <- l
	}()
	var l *Lab
	select {
	case l = <-begun:
	case <-time.After(10 * time.Second):
		t.Error("the start waits for the whole record")
		close(journal)
		l = <-begun
	}
	if l == nil {
		t.Fatal("Keybash did not start")
	}
	if !t.Failed() {
		close(journal)
	}
	recordSettled(t, l)
	if len(brokenNotes(t, s)) != 1 {
		t.Fatal("the rest was not followed")
	}
	if l.Close() != nil || s.Close() != nil {
		t.Fatal("Keybash did not stop")
	}
	s, e := openStore(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	s.backupQuiet = true
	if l, e = NewPersistent("https://127.0.0.1:8443", s); e != nil {
		t.Fatal(e)
	}
	if l.Close() != nil || s.Close() != nil { // at once, wherever the check is
		t.Fatal("Keybash did not stop")
	}
}
