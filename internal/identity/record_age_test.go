package identity

import (
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// ran is how long a store's program has run, moved by hand.
type ran struct{ d time.Duration }

func runBy(s *Store) *ran {
	r := &ran{}
	s.writing.Lock()
	defer s.writing.Unlock()
	s.running = func() time.Duration { return r.d }
	return r
}

// yearOld fills part with blocks of entries that are older than a year now.
func yearOld(t *testing.T, s *Store, part *activityPart, blocks uint64, now time.Time) {
	t.Helper()
	old := now.Add(-activityKeep - 48*time.Hour)
	for blocksOf(t, s, part) < blocks {
		if s.record(old, slices.Repeat([]activityEntry{lineOf(part)}, 4)...) != nil {
			t.Fatal("entry refused")
		}
	}
}

// shortLine takes next to no room in the main part.
var shortLine = activityEntry{Kind: "signed-out", Detail: map[string]string{"why": "idle"}}

// lineOf is an entry of part that nobody's room is taken for: a long one, of
// which few fill a block.
func lineOf(part *activityPart) activityEntry {
	long := strings.Repeat("x", 4000)
	switch part {
	case recordWork:
		return activityEntry{Kind: "command", Detail: map[string]string{"line": long}}
	case recordRefused:
		return activityEntry{Kind: "sign-in-refused", Source: "10.0.0.1", Detail: map[string]string{"count": long[:256], "step": long[:256]}}
	}
	return activityEntry{Kind: "access-requested", Detail: map[string]string{"reason": long}}
}

// A clock that is wrong for a moment, or for a while, does not empty the
// record: nothing leaves for its age before the clock has kept its time for a
// day, and then a little a day.
func TestAClockAheadDoesNotEmptyTheRecord(t *testing.T) {
	const had = 24
	lowerBlocks(t, recordMain, 4*ageShare) // four blocks a day
	for _, c := range []struct {
		name  string
		start bool // the clock is wrong from a start on
	}{{"while Keybash runs", false}, {"from a start on", true}} {
		t.Run(c.name, func(t *testing.T) {
			s, key, dir := bootstrapped(t)
			program := runBy(s)
			right := time.Now()
			for blocksOf(t, s, recordMain) < had {
				if s.record(right, slices.Repeat([]activityEntry{lineOf(recordMain)}, 4)...) != nil {
					t.Fatal("entry refused")
				}
			}
			if c.start {
				if s.Close() != nil {
					t.Fatal("the store did not close")
				}
				var e error
				if s, e = openStore(dir, key); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { _ = s.Close() })
				program = runBy(s)
			}
			write := func(at time.Time) uint64 {
				t.Helper()
				if s.record(at, lineOf(recordWork)) != nil {
					t.Fatal("entry refused")
				}
				return blocksOf(t, s, recordMain)
			}
			wrong := right.Add(400 * 24 * time.Hour)
			for i := range 30 { // a day of it, but for a moment
				at := time.Duration(i) * 48 * time.Minute
				program.d = at
				if n := write(wrong.Add(at)); n != had {
					t.Fatalf("%d of %d blocks are left, %v after the clock went wrong", n, had, at)
				}
			}
			// Put right, nothing is too old; nor does the way back start a day.
			program.d += ageEvery
			if n := write(right.Add(program.d)); n != had {
				t.Fatalf("%d of %d blocks are left once the clock is right", n, had)
			}
			program.d += ageEvery
			if n := write(right.Add(program.d)); n != had {
				t.Fatalf("%d of %d blocks are left, and none is a year old", n, had)
			}
			// It stays wrong: some leave each day, and never all at once.
			program.d += ageEvery
			write(wrong.Add(program.d))
			for day := range uint64(3) {
				program.d += ageEvery
				if n := write(wrong.Add(program.d)); n > had-4*day || n < had-4*(day+1) {
					t.Fatalf("day %d: %d of %d blocks are left", day, n, had)
				}
				for _, more := range []time.Duration{time.Second, 2 * time.Hour, 23 * time.Hour} {
					program.d += more
					if n := write(wrong.Add(program.d)); n < had-4*(day+1) {
						t.Fatalf("day %d, %v later: %d of %d blocks are left", day, more, n, had)
					}
					program.d -= more
				}
			}
			if check(t, s).Broken {
				t.Fatal("the chain broke")
			}
		})
	}
}

// A Keybash nobody touches for weeks is not a clock that went wrong.
func TestAQuietMonthIsNoWrongClock(t *testing.T) {
	const had = 5
	lowerBlocks(t, recordMain, ageShare)
	s, _ := activityStore(t)
	program, now := runBy(s), time.Now()
	yearOld(t, s, recordMain, had, now)
	if s.record(now, shortLine) != nil {
		t.Fatal("entry refused")
	}
	for i := range uint64(3) {
		now, program.d = now.Add(30*24*time.Hour), program.d+30*24*time.Hour
		if s.record(now, shortLine) != nil || blocksOf(t, s, recordMain) != had-1-i {
			t.Fatalf("month %d: %d of %d blocks are left", i, blocksOf(t, s, recordMain), had)
		}
	}
}

// Somebody who sets the clock forward again and again, each time by less than
// what is taken for a jump, gains nothing by it: a day is one Keybash ran.
func TestSmallStepsOfTheClockDoNotEmptyTheRecord(t *testing.T) {
	const had = 12
	lowerBlocks(t, recordMain, ageShare)
	s, _ := activityStore(t)
	program, now := runBy(s), time.Now()
	yearOld(t, s, recordMain, had, now)
	if s.record(now, shortLine) != nil { // the clock went on by a year
		t.Fatal("entry refused")
	}
	program.d += ageEvery
	for range 40 {
		now, program.d = now.Add(clockGap-time.Hour), program.d+10*time.Minute
		if s.record(now, shortLine) != nil {
			t.Fatal("entry refused")
		}
	}
	if n := blocksOf(t, s, recordMain); n < had-1 || n > had {
		t.Fatalf("%d of %d blocks are left", n, had)
	}
}

// Nor does starting Keybash again and again.
func TestStartsDoNotHurryTheRecord(t *testing.T) {
	const had = 8
	lowerBlocks(t, recordMain, ageShare)
	s, key, dir := bootstrapped(t)
	now := time.Now()
	yearOld(t, s, recordMain, had, now)
	program := runBy(s)
	if s.record(now, shortLine) != nil {
		t.Fatal("entry refused")
	}
	program.d, now = program.d+ageEvery, now.Add(ageEvery)
	left := uint64(0)
	for i := range 5 {
		if s.record(now, shortLine) != nil {
			t.Fatal("entry refused")
		}
		if n := blocksOf(t, s, recordMain); i == 0 {
			if left = n; n != had-1 {
				t.Fatalf("%d of %d blocks are left after a day", n, had)
			}
		} else if n != left {
			t.Fatalf("start %d: %d blocks are left, %d before it", i, n, left)
		}
		if s.Close() != nil {
			t.Fatal("the store did not close")
		}
		var e error
		if s, e = openStore(dir, key); e != nil {
			t.Fatal(e)
		}
		runBy(s)
		now = now.Add(2 * time.Hour)
	}
	// A start a day later goes on: a computer that is off every night too.
	now = now.Add(ageEvery)
	if s.record(now, shortLine) != nil || blocksOf(t, s, recordMain) != left-1 {
		t.Fatalf("%d blocks are left a day later, %d before", blocksOf(t, s, recordMain), left)
	}
	if s.Close() != nil {
		t.Fatal("the store did not close")
	}
}

// What a year brings leaves within a year, part by part.
func TestWhatIsTooOldGoesFasterThanItComes(t *testing.T) {
	for _, part := range activityParts {
		if share := max(1, part.blocks/ageShare); share*365 < 2*part.blocks {
			t.Errorf("%s holds %d blocks, and %d leave a day", part.seal, part.blocks, share)
		}
	}
}

// One wrong bit in a block's number, which the file does not notice: the rest
// reads, nothing is counted as too much, and writes go on.
func TestABlockUnderAWrongNumber(t *testing.T) {
	const had = 6
	for _, c := range []struct {
		name string
		to   func(first, last uint64) (from, to uint64)
	}{
		{"the newest, far too high", func(_, last uint64) (uint64, uint64) { return last, last | 1<<61 }},
		{"the newest, a little too high", func(_, last uint64) (uint64, uint64) { return last, last | 1<<9 }},
		{"one in the middle", func(first, _ uint64) (uint64, uint64) { return first + 2, (first + 2) | 1<<40 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			lowerBlocks(t, recordWork, 2*had)
			s, _ := activityStore(t)
			now := time.Now()
			for blocksOf(t, s, recordWork) < had {
				if s.record(now, slices.Repeat([]activityEntry{lineOf(recordWork)}, 4)...) != nil {
					t.Fatal("entry refused")
				}
			}
			all := len(entries(t, s, activityFilter{}))
			if s.update(func(tx *bolt.Tx) error {
				b := tx.Bucket(recordWork.bucket)
				k, _ := b.Cursor().First()
				l, _ := b.Cursor().Last()
				from, to := c.to(blockOf(k), blockOf(l))
				v := slices.Clone(b.Get(blockKey(from)))
				if e := b.Delete(blockKey(from)); e != nil {
					return e
				}
				return b.Put(blockKey(to), v)
			}) != nil {
				t.Fatal("no wrong number")
			}
			for range 3 {
				if s.record(now, lineOf(recordWork)) != nil {
					t.Fatal("nothing more is recorded")
				}
			}
			if n := blocksOf(t, s, recordWork); n < had || n > had+1 {
				t.Fatalf("%d blocks are left of %d", n, had)
			}
			back := entries(t, s, activityFilter{})
			on, more, _, e := s.activityAfter(0, 100000)
			if e != nil || more || len(on) != len(back) || len(back) < all*(had-2)/had || len(back) > all+3 {
				t.Fatalf("%d entries read back and %d on, of %d: %v", len(back), len(on), all, e)
			}
			if !check(t, s).Broken {
				t.Fatal("a block that is gone went unnoticed")
			}
			// Once it is full, what leaves is what is too much, and no more.
			for range 40 {
				if s.record(now, slices.Repeat([]activityEntry{lineOf(recordWork)}, 4)...) != nil {
					t.Fatal("nothing more is recorded once the part is full")
				}
			}
			if n := blocksOf(t, s, recordWork); n < 2*had || n > 2*had+1 {
				t.Fatalf("%d blocks of a part that holds %d", n, 2*had)
			}
		})
	}
}

// What is no block's number at all is taken for none: the part it is in takes
// nothing more when the newest cannot be told, and the others go on.
func TestAKeyThatIsNoBlock(t *testing.T) {
	s, _ := activityStore(t)
	if s.record(time.Now(), lineOf(recordWork)) != nil {
		t.Fatal("entry refused")
	}
	for i, key := range [][]byte{{0}, []byte("zzzzzzzzzzzz"), make([]byte, 8)} {
		if s.update(func(tx *bolt.Tx) error { return tx.Bucket(recordWork.bucket).Put(key, []byte("x")) }) != nil {
			t.Fatal("no such key")
		}
		if s.record(time.Now(), shortLine) != nil {
			t.Fatalf("%q stops what has nothing to do with it", key)
		}
		if last := i == 1; (s.record(time.Now(), lineOf(recordWork)) != nil) != last {
			t.Fatalf("%q as the newest: %v, and an entry beside it is not taken so", key, last)
		}
		if len(entries(t, s, only("signed-out"))) != i+1 || !check(t, s).Broken {
			t.Fatalf("%q goes unnoticed, or hides the other parts: %d entries, %+v", key, len(entries(t, s, only("signed-out"))), check(t, s))
		}
		if s.update(func(tx *bolt.Tx) error { return tx.Bucket(recordWork.bucket).Delete(key) }) != nil {
			t.Fatal("the key stayed")
		}
	}
}
