package identity

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sync"

	bolt "go.etcd.io/bbolt"
)

// What is removed leaves the database file (ADR 0035). bbolt never changes a
// page in place: a write puts the records it changes on pages that are free
// and frees the ones they were on, and those keep their bytes until some later
// write takes them. So a removed account's sealed key or password stayed in
// the file, and the instance key opened it. Now every write ends by putting
// zeros on the pages that hold nothing any more.
//
// Zeros there cannot harm what is stored: they are the pages bbolt itself
// writes the next records to.

// storeFile is what erasing needs of the open database file.
type storeFile interface {
	io.ReaderAt
	io.WriterAt
	Stat() (os.FileInfo, error)
	Sync() error
}

// openReads counts the reads that are open. A read sees the state it began
// with to its end, so only one that began before a commit can still be on a
// page that commit freed.
type openReads struct {
	mu      sync.Mutex
	state   uint64 // how many commits there were
	now     int    // reads that began after the last one
	before  int    // reads that began before it
	waiting bool   // erasing waits for the reads of before to end
}

// begin is called before a read opens its transaction. It returns what end is
// to be told.
func (r *openReads) begin() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now++
	return r.state
}

// end is called once a read's transaction is closed. It reports whether
// erasing waited for this read, the last of its kind.
func (r *openReads) end(state uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if state == r.state {
		r.now--
		return false
	}
	r.before--
	return r.waiting && r.before == 0
}

// committed is called after every commit.
func (r *openReads) committed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state++
	r.before, r.now = r.before+r.now, 0
}

// earlier reports whether a read is open that began before the last commit.
func (r *openReads) earlier() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.before > 0
}

// clear reports whether every free page may be erased. When it may not, the
// read it waits for says so at its end.
func (r *openReads) clear() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waiting = r.before > 0
	return !r.waiting
}

// eraseFreed takes out of the file what the writes so far removed or replaced.
// It is called with s.writing and s.mu held, after every commit. Nobody waits
// for a long read such as a backup's: when one began before the last commit,
// the pages are erased as it ends. What cannot be erased, when the disk
// refuses, waits for the next write, Close or open: each looks at every free
// page again. Nothing is erased before the disk holds the state that frees the
// pages (settle): the state before it uses them.
//
// The zeros are in the file at once, for every program that reads it. They get
// to the disk with the next commit, or within half a minute by the system; a
// power cut before that leaves them to the next open. So a write need not wait
// for the disk a second time.
func (s *Store) eraseFreed() {
	if s.stopped.Load() || !s.settle() || !s.reads.clear() {
		return
	}
	// Only a write transaction may ask which pages are free.
	var tx *bolt.Tx
	e := s.guard(func() (e error) {
		if tx, e = s.db.Begin(true); e != nil {
			return e
		}
		defer func() { _ = tx.Rollback() }()
		return s.zeroFreed(tx)
	})
	if errors.Is(e, damagedFile) && (tx == nil || tx.DB() != nil) {
		s.stop() // bbolt still holds its lock
	}
}

// eraseNow is eraseFreed without a write: at an open, and at the end of the
// read it waited for.
func (s *Store) eraseNow() {
	s.writing.Lock()
	defer s.writing.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.closed {
		s.eraseFreed()
	}
}

// zeroFreed writes the zeros.
func (s *Store) zeroFreed(tx *bolt.Tx) error {
	size, end := int64(s.db.Info().PageSize), tx.Size()
	if s.unsettled {
		// A commit that failed may have written past the last page in use.
		info, e := s.file.Stat()
		if e != nil {
			return e
		}
		end = info.Size()
	}
	page, zeros := make([]byte, size), make([]byte, size)
	// The first two pages are bbolt's own state.
	for at := 2 * size; at+size <= end; at += size {
		p, e := tx.Page(int(at / size))
		if e != nil {
			return e
		}
		if p != nil && p.Type != "free" {
			// The first page of a long record says how many follow it.
			at += int64(p.OverflowCount) * size
			continue
		}
		if _, e := s.file.ReadAt(page, at); e != nil {
			return e
		}
		if bytes.Equal(page, zeros) {
			continue
		}
		if _, e := s.file.WriteAt(zeros, at); e != nil {
			return e
		}
	}
	s.unsettled = false
	return nil
}
