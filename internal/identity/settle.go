package identity

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	bolt "go.etcd.io/bbolt"
)

// What a failing disk leaves (ADR 0040).
//
// A write puts its records on free pages and syncs, then writes the page that
// names the new state and syncs again. When that last sync fails, the system's
// memory holds the new state and the disk perhaps the one before it. bbolt
// goes on from the new one and takes the pages of the one before as free, so
// a power cut after the next write could leave neither. Nor does a second
// sync help: Linux takes a page whose sync failed as written, says that all is
// well and writes nothing. So the page that names the state is written once
// more and synced, before anything else is written or erased.

// naming is the page of the file that names a state, to be written once more.
type naming struct {
	page []byte
	at   int64
	same bool // the state a write that failed made, and not the one before it
}

// ready reports whether a write may begin. It is called with s.writing and
// s.mu held.
func (s *Store) ready() bool {
	if s.stopped.Load() || !s.settle() {
		return false
	}
	// bbolt took the pages of the state before the write that failed as free
	// at once, also those that a read open since then is on.
	if s.over && s.reads.earlier() {
		return false
	}
	s.over = false
	return true
}

// settle makes sure that the disk holds the state this program reads, when
// that is in doubt: at an open, and after a commit that failed. It reports
// whether it does.
func (s *Store) settle() bool {
	if !s.unsure {
		return true
	}
	if s.newest == nil && s.keepNewest(0) != nil {
		return false
	}
	n, e := s.file.WriteAt(s.newest.page, s.newest.at)
	if e != nil || n != len(s.newest.page) || s.file.Sync() != nil {
		s.tell(&s.toldDisk, "the disk does not take the database's last state, so nothing more is changed until it does. Check this server's disk")
		return false
	}
	s.unsure, s.newest = false, nil
	return true
}

// keepNewest keeps the page that names the state this program reads. made is the
// state a write that failed was to make. The page is read once and kept: when
// the disk does not have it, the system may forget it at any time.
func (s *Store) keepNewest(made int) error {
	return s.guard(func() error {
		state := 0
		if e := s.db.View(func(tx *bolt.Tx) error { state = tx.ID(); return nil }); e != nil {
			return e
		}
		size := int64(s.db.Info().PageSize)
		n := naming{page: make([]byte, size), at: int64(state%2) * size, same: state == made}
		if read, e := s.file.ReadAt(n.page, n.at); read != len(n.page) {
			return errors.Join(errRefused, e)
		}
		// A page begins with 16 bytes of its own; the number of the state is
		// the last thing the page names but one.
		if binary.NativeEndian.Uint64(n.page[16+48:]) != uint64(state) { // #nosec G115 -- bbolt counts its writes from one
			return errRefused
		}
		s.newest = &n
		return nil
	})
}

// failed is called when a commit failed that was to make this state. It
// reports whether that state holds all the same: memory has it, and now the
// disk has too.
func (s *Store) failed(made int) bool {
	s.unsure, s.unsettled, s.newest = true, true, nil
	if s.keepNewest(made) != nil {
		s.stop()
		return false
	}
	same := s.newest.same
	s.over = s.over || same
	return s.settle() && same
}

// stop ends every change until Keybash starts again: what bbolt holds in
// memory can no longer be trusted, or it still waits inside a write.
func (s *Store) stop() {
	s.stopped.Store(true)
	s.tell(&s.toldStopped, "the database takes no more changes until Keybash starts again. Check this server's disk first")
}

// guard runs what reads or writes pages of the database. bbolt answers a page
// that is not what its number says with a panic, and the system one the disk
// does not give with a fault. Either would end every session there is, for one
// page that may be years old; here only what needed the page is refused.
func (s *Store) guard(fn func() error) (e error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if p := recover(); p != nil {
			e = damagedFile
			said := oneLine(p)
			if _, fault := p.(interface{ Addr() uintptr }); fault {
				said = "the disk does not give one of its pages" // Go's own words are of a nil pointer
			}
			s.tell(&s.toldDamage, "the database file is damaged ("+said+"). Check this server's disk, then restore the newest copy (docs/BACKUP-RESTORE.md)")
		}
	}()
	return fn()
}

// oneLine is what a panic said, short and on one line.
func oneLine(p any) string {
	said := strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, fmt.Sprint(p))
	if words := []rune(said); len(words) > 200 {
		said = string(words[:200])
	}
	return said
}

// tellTo says where lines for the server's journal go; before it is called
// they are dropped, since the command that opens the store says what is wrong.
func (s *Store) tellTo(line func(string)) {
	s.journalMu.Lock()
	defer s.journalMu.Unlock()
	s.journal = line
}

// tell writes a line to the journal, the first time.
func (s *Store) tell(told *atomic.Bool, line string) {
	s.journalMu.Lock()
	journal := s.journal
	s.journalMu.Unlock()
	if journal != nil && !told.Swap(true) {
		journal("keybash: " + line + ".\n")
	}
}

// storeNotes is what a store said, and where.
type storeNotes struct {
	journalMu                         sync.Mutex
	journal                           func(string)
	toldDamage, toldDisk, toldStopped atomic.Bool
	toldBroken                        atomic.Bool
}
