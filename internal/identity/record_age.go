package identity

import (
	"time"

	bolt "go.etcd.io/bbolt"
)

// The server's clock says how old an entry is, and a clock can be wrong: that
// of a machine that starts with no time of its own, or was asleep, or is told
// the time by somebody who should not. One second a year ahead must not empty
// the record, which nothing brings back (ADR 0035). So what is too old leaves a
// little at a time.
const (
	// ageShare: of so many blocks a part may hold, one leaves for its age in
	// ageEvery, and at least one. A part that takes a year to fill loses one in
	// 366 a day, so what is too old still goes faster than it comes.
	ageShare = 64
	ageEvery = 24 * time.Hour
	// clockGap is how far the clock may go at once. After more, nothing leaves
	// for its age until Keybash has run for ageEvery: time enough to put a
	// wrong clock right.
	clockGap = 7 * 24 * time.Hour
)

// recordClock is what the record knows of time beside the server's clock. Only
// a write touches it, under writing.
type recordClock struct {
	// running is how long this program has run, which setting the clock does
	// not change. Tests move it with their own clock.
	running func() time.Duration
	seen    time.Time     // the time of the last write
	seenAt  time.Duration // and how long the program had run then
	ageFrom time.Duration // nothing leaves for its age before it has run so long
}

// clockSeen compares the clock with how long Keybash has run since the last
// write. The first write after a start compares it with the newest entry.
func (s *Store) clockSeen(tx *bolt.Tx, now time.Time) {
	now = now.Round(0) // the wall clock alone, or a step of it would not show
	ran, gap := s.running(), time.Duration(0)
	if !s.seen.IsZero() {
		gap = now.Sub(s.seen) - (ran - s.seenAt)
	} else if newest := s.newestTime(tx); newest != 0 {
		gap = now.Sub(time.Unix(newest, 0))
	}
	if gap.Abs() > clockGap {
		s.ageFrom = ran + ageEvery
	}
	s.seen, s.seenAt = now, ran
}

// newestTime is when the record was last written to, zero when nobody knows.
func (s *Store) newestTime(tx *bolt.Tx) (newest int64) {
	for _, part := range activityParts {
		b := tx.Bucket(part.bucket)
		if b == nil {
			continue
		}
		if last, e := s.edge(b, true); e == nil && last != 0 {
			if block, _, e := s.readBlock(b, part, last); e == nil {
				newest = max(newest, block.Entries[len(block.Entries)-1].Time)
			}
		}
	}
	return newest
}

// mayAge reports whether blocks may leave for their age now: once in ageEvery,
// by the clock and by how long Keybash has run.
func (s *Store) mayAge(tx *bolt.Tx, now time.Time) (bool, error) {
	m, e := s.meta(tx)
	if e != nil {
		return false, e
	}
	return s.running() >= s.ageFrom && now.Sub(time.Unix(m.ActivityAged, 0)).Abs() >= ageEvery, nil
}

// agedNow notes that some have left.
func (s *Store) agedNow(tx *bolt.Tx, now time.Time) error {
	m, e := s.meta(tx)
	if e != nil {
		return e
	}
	m.ActivityAged = now.Unix()
	from := s.running() + ageEvery
	tx.OnCommit(func() { s.ageFrom = max(s.ageFrom, from) })
	return s.putMeta(tx, m)
}
