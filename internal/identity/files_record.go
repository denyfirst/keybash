package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
)

// A Files operation is written down before the server is asked for it, and its
// entry (ADR 0012) once it is over: what the page, the link or Keybash itself
// does in between can then not hide it. What was asked waits in a namespace of
// its own, one record for each Files session under an ID made for this alone,
// and leaves it in the transaction that writes the entry. The namespace goes
// with its last record, so a store at rest has none.
var filesAskedBucket = []byte("files-asked-v1")

// maxFilesAsked is far more than the sessions that may be open at once.
const maxFilesAsked = 1024

var fileKinds = map[terminalweb.FileOp]string{
	terminalweb.OpGet: "file-downloaded", terminalweb.OpPut: "file-uploaded", terminalweb.OpReplace: "file-replaced",
	terminalweb.OpMkdir: "folder-made", terminalweb.OpRename: "renamed", terminalweb.OpRemove: "file-deleted", terminalweb.OpRmdir: "folder-deleted",
}

// fileOutcome puts how an operation ended, and the bytes it moved, into its
// entry's details. A download cut short says how much had left even when that
// is nothing.
func fileOutcome(detail map[string]string, op terminalweb.FileOp, how terminalweb.FileFailure, size uint64) {
	detail["outcome"] = "done"
	if how != "" {
		detail["outcome"] = string(how)
	}
	delete(detail, "size")
	moves := op == terminalweb.OpGet || op == terminalweb.OpPut || op == terminalweb.OpReplace
	if moves && (size > 0 || how == "" || op == terminalweb.OpGet && how == terminalweb.FileUnfinished) {
		detail["size"] = strconv.FormatUint(size, 10)
	}
}

// filesLog writes down one Files session's operations, in its name. The relay
// has one operation at a time.
type filesLog struct {
	l       *Lab
	started sessionRecord
	id      string // its record in files-asked-v1
	mu      sync.Mutex
	asked   *activityEntry // the operation the server was asked for
}

func (l *Lab) newFilesLog(started sessionRecord) (*filesLog, error) {
	id, e := randomID()
	return &filesLog{l: l, started: started, id: id}, e
}

func (f *filesLog) entry(r terminalweb.FileRequest) (activityEntry, bool) {
	kind, known := fileKinds[r.Op]
	e := f.started.entry
	e.Time, e.Kind, e.Detail = f.l.now().Unix(), kind, map[string]string{"path": r.Path}
	if r.Op == terminalweb.OpRename {
		e.Detail["to"] = r.To
	}
	return e, known && f.l.store != nil
}

// Asked writes the operation down as the entry it becomes if nothing more is
// ever heard of it. The server is asked only when this did not fail.
func (f *filesLog) Asked(r terminalweb.FileRequest) error {
	e, ok := f.entry(r)
	if !ok {
		return errRefused
	}
	fileOutcome(e.Detail, r.Op, terminalweb.FileUnknown, r.Size)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.asked != nil {
		return errRefused
	}
	e, err := f.l.store.fileAsked(f.id, e)
	if err != nil {
		return err
	}
	f.asked = &e
	return nil
}

// Ended writes the operation's entry. One the server was never asked for (a
// change on a server that allows downloads only) has no record waiting.
func (f *filesLog) Ended(r terminalweb.FileRequest, how terminalweb.FileFailure, size uint64) error {
	l := f.l
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.asked == nil {
		e, ok := f.entry(r)
		if !ok {
			return errRefused
		}
		fileOutcome(e.Detail, r.Op, how, size)
		return l.store.record(l.now(), e)
	}
	// The names are the ones it was asked under, whatever was renamed since.
	e, now := *f.asked, l.now()
	e.Time, e.Detail = now.Unix(), maps.Clone(e.Detail)
	fileOutcome(e.Detail, r.Op, how, size)
	f.asked = nil
	if err := l.store.fileEnded(f.id, now, e); err != nil {
		// Its record waits in the store: the entry is written as soon as the
		// store takes it, or at the next start.
		l.mu.Lock()
		l.filesOwed = append(l.filesOwed, owedFile{f.id, e})
		l.filesRetry = now.Add(filesRetry)
		l.mu.Unlock()
		return err
	}
	return nil
}

// owedFile is a finished operation whose entry could not be written yet.
type owedFile struct {
	id    string
	entry activityEntry
}

const filesRetry = time.Minute

// filesOwedLocked writes the entries still owed, and tries again a minute
// later when the store does not take one.
func (l *Lab) filesOwedLocked() {
	for now := l.now(); len(l.filesOwed) > 0 && !now.Before(l.filesRetry); l.filesOwed = l.filesOwed[1:] {
		owed := l.filesOwed[0]
		// None waiting: the write that seemed to fail had reached the disk.
		if e := l.store.fileEnded(owed.id, now, owed.entry); e != nil && !errors.Is(e, errMissing) {
			l.filesRetry = now.Add(filesRetry)
			return
		}
	}
}

// fileAsked keeps entry under id until fileEnded, with the names its IDs have
// now, and returns it as kept.
func (s *Store) fileAsked(id string, entry activityEntry) (activityEntry, error) {
	e := s.update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(filesAskedBucket)
		if e != nil || b.Get([]byte(id)) != nil {
			return errRefused
		}
		// Checked and fitted as it will be in the record, so its entry cannot
		// be refused only once the operation is done.
		if entry, _, e = s.fitted(nil, s.named(tx, entry, time.Unix(entry.Time, 0))); e != nil {
			return errRefused
		}
		entry.MAC = nil
		plain, e := json.Marshal(entry)
		if e != nil {
			return errRefused
		}
		sealed, e := s.seal(tx, "files-asked", s.instance, id, 1, plain)
		if e != nil {
			return e
		}
		return b.Put([]byte(id), sealed)
	})
	return entry, e
}

// fileEnded writes the entry of the operation waiting under id and forgets
// that it waited, together or not at all; errMissing when none waits there.
func (s *Store) fileEnded(id string, now time.Time, entry activityEntry) error {
	return s.updateWhy(func(tx *bolt.Tx) error {
		b := tx.Bucket(filesAskedBucket)
		if b == nil || b.Get([]byte(id)) == nil {
			return errMissing
		}
		if e := s.appendActivity(tx, now, entry); e != nil {
			return e
		}
		if b.Delete([]byte(id)) != nil {
			return errRefused
		}
		if k, _ := b.Cursor().First(); k != nil {
			return nil
		}
		return tx.DeleteBucket(filesAskedBucket)
	})
}

func (s *Store) readFileAsked(b *bolt.Bucket, id string) (activityEntry, error) {
	var entry activityEntry
	plain, _, e := s.unseal("files-asked", s.instance, id, b.Get([]byte(id)))
	if e != nil {
		return entry, errRefused
	}
	defer clear(plain)
	if decodeRecord(plain, &entry, activityEntryBytes) != nil || !entry.valid() {
		return activityEntry{}, errRefused
	}
	return entry, nil
}

// filesLeft is what was asked for and never answered when Keybash last
// stopped, oldest first: read at a start, before any Files session. A record
// that does not read stays where it is, and stops a backup's check.
func (s *Store) filesLeft() ([]owedFile, error) {
	var left []owedFile
	e := s.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(filesAskedBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, _ []byte) error {
			if entry, e := s.readFileAsked(b, string(k)); e == nil {
				left = append(left, owedFile{string(k), entry})
			}
			return nil
		})
	})
	slices.SortFunc(left, func(a, b owedFile) int {
		if a.entry.Time != b.entry.Time {
			return int(a.entry.Time - b.entry.Time)
		}
		return bytes.Compare([]byte(a.id), []byte(b.id))
	})
	return left, e
}
