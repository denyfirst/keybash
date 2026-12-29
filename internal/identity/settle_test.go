package identity

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	bolt "go.etcd.io/bbolt"
)

// boltField is a private field of an open database: bbolt has no way of its
// own to be shown a disk that fails.
func boltField[T any](db *bolt.DB, path ...string) *T {
	v := reflect.ValueOf(db).Elem()
	for _, name := range path {
		v = v.FieldByName(name)
	}
	return (*T)(unsafe.Pointer(v.UnsafeAddr())) // #nosec G103 -- a test's own database.
}

// The places where a commit can meet a disk that refuses, in their order.
const (
	failsNowhere = iota
	failsPage
	failsPageSync
	failsNaming
	failsNamingSync
)

// failingDisk stands between a store and its disk: it notes everything that
// is written and synced, by bbolt and by erasing and settling, and refuses
// what it is told to.
type failingDisk struct {
	storeFile // the store's own way to the file
	db        *bolt.DB
	real      *os.File // bbolt's way to it
	closed    *os.File // a file that refuses every sync
	next      int      // where the next commit fails
	refuse    int      // so many of the store's own writes and syncs are refused
	note      func(kind string, at int64, data []byte)
	owed      bool // a sync of bbolt's was refused, and is not noted yet
	size      int64
}

// sizeNow notes what is only seen afterwards.
func (d *failingDisk) sizeNow() {
	if d.owed {
		d.owed = false
		d.note("sync refused", 0, nil)
	}
	if info, e := d.storeFile.Stat(); e == nil && info.Size() != d.size {
		d.size = info.Size()
		d.note("size", d.size, nil)
	}
}

func (d *failingDisk) refused() bool {
	if d.refuse > 0 {
		d.refuse--
		return true
	}
	return false
}

func (d *failingDisk) WriteAt(p []byte, at int64) (int, error) {
	d.sizeNow()
	if d.refused() {
		return 0, errors.New("the disk refused")
	}
	n, e := d.storeFile.WriteAt(p, at)
	d.note("write", at, p[:n])
	return n, e
}

func (d *failingDisk) Sync() error {
	if d.refused() {
		d.note("sync refused", 0, nil)
		return errors.New("the disk refused")
	}
	e := d.storeFile.Sync()
	d.note("sync", 0, nil)
	return e
}

// putUnder puts a failing disk under an open store.
func putUnder(t *testing.T, s *Store, note func(string, int64, []byte)) *failingDisk {
	t.Helper()
	if note == nil {
		note = func(string, int64, []byte) {}
	}
	closed, e := os.Create(filepath.Join(t.TempDir(), "closed"))
	if e != nil || closed.Close() != nil {
		t.Fatal("no closed file")
	}
	file, write := boltField[*os.File](s.db, "file"), boltField[func([]byte, int64) (int, error)](s.db, "ops", "writeAt")
	d := &failingDisk{storeFile: s.file, db: s.db, real: *file, closed: closed, note: note}
	d.sizeNow()
	s.file = d
	disk := *write
	*write = func(p []byte, at int64) (int, error) {
		d.owed = false // it is still the same write's
		d.sizeNow()
		// The first two pages name the last two states.
		if at < 2*int64(s.db.Info().PageSize) {
			d.note("sync", 0, nil) // bbolt's own, after the pages and before this
			if d.next == failsNaming {
				return 0, errors.New("the disk refused")
			}
			if d.next == failsNamingSync {
				*file = d.closed
			}
		} else if d.next == failsPage {
			return 0, errors.New("the disk refused")
		} else if d.next == failsPageSync {
			*file = d.closed
		}
		n, e := disk(p, at)
		d.note("write", at, p[:n])
		d.owed = *file == d.closed
		return n, e
	}
	return d
}

// change runs one write that fails at a place.
func (d *failingDisk) change(s *Store, place int, fn func(*bolt.Tx) error) error {
	d.next = place
	file := boltField[*os.File](s.db, "file")
	e := s.update(func(tx *bolt.Tx) error {
		tx.OnCommit(func() { d.note("sync", 0, nil) })
		return fn(tx)
	})
	d.sizeNow()
	d.next, *file = failsNowhere, d.real
	return e
}

// stateOf is everything a store holds, in short.
func stateOf(tx *bolt.Tx) string {
	h := sha256.New()
	_ = tx.ForEach(func(name []byte, b *bolt.Bucket) error {
		fmt.Fprintf(h, "%q\n", name)
		return b.ForEach(func(k, v []byte) error { fmt.Fprintf(h, "%x %x\n", k, sha256.Sum256(v)); return nil })
	})
	return fmt.Sprintf("%x", h.Sum(nil)[:8])
}

func stateNow(t *testing.T, s *Store) (state string) {
	t.Helper()
	if s.view(func(tx *bolt.Tx) error { state = stateOf(tx); return nil }) != nil {
		t.Fatal("the store does not read")
	}
	return state
}

// A write whose last sync failed holds in memory. Once the disk has taken the
// page that names it, it is a write like any other; until then nothing more is
// written, and nobody is told that a change was made that a power cut could
// still take back.
func TestAWriteTheDiskLeavesInDoubt(t *testing.T) {
	s, _, _, _ := custodyFixture(t)
	c := newChanges(21)
	for range 10 {
		if s.update(c.step) != nil {
			t.Fatal("write refused")
		}
	}
	d := putUnder(t, s, nil)
	journal := &journalled{}
	s.tellTo(func(line string) { _, _ = journal.Write([]byte(line)) })
	put := func(k string) func(*bolt.Tx) error {
		return func(tx *bolt.Tx) error { return tx.Bucket(eraseBucket).Put([]byte(k), []byte(k)) }
	}
	has := func(k string) (found bool) {
		_ = s.view(func(tx *bolt.Tx) error { found = tx.Bucket(eraseBucket).Get([]byte(k)) != nil; return nil })
		return found
	}
	for name, test := range map[string]struct {
		place  int
		stands bool // the change was made, and says so
	}{
		"a page":                      {failsPage, false},
		"the pages' sync":             {failsPageSync, false},
		"the page that names it":      {failsNaming, false},
		"the sync of that page alone": {failsNamingSync, true},
	} {
		if e := d.change(s, test.place, put(name)); (e == nil) != test.stands || has(name) != test.stands || s.unsure {
			t.Errorf("%s was refused by the disk: answered %v, there %v, in doubt %v", name, e, has(name), s.unsure)
		}
		if d.change(s, failsNowhere, put("after "+name)) != nil {
			t.Errorf("after %s no write goes on", name)
		}
	}
	if said := journal.all(); said != "" {
		t.Fatalf("what is settled at once is told: %q", said)
	}
	// The disk goes on refusing: the change is not said to be made, and no
	// other begins, at any number of tries.
	d.refuse = 6
	if d.change(s, failsNamingSync, put("in doubt")) == nil || !s.unsure {
		t.Fatal("a change in doubt was said to be made")
	}
	for i := range 5 {
		if s.update(func(*bolt.Tx) error { t.Error("a write began over a state in doubt"); return nil }) == nil {
			t.Fatalf("try %d changed something", i)
		}
	}
	if said := journal.all(); strings.Count(said, "\n") != 1 || !strings.Contains(said, "does not take the database's last state") {
		t.Fatalf("the journal says %q", said)
	}
	// It takes it again: what memory had is what stands.
	if s.update(put("later")) != nil || s.unsure || !has("in doubt") || !has("later") {
		t.Fatal("the store did not go on once the disk did")
	}
}

// bbolt takes the pages of the state before a write that failed at its end as
// free at once. A read that is open since then goes on seeing what it saw, so
// the next write waits until it ends.
func TestNoWriteGoesUnderAReadAfterADiskFailed(t *testing.T) {
	s, _, _, _ := custodyFixture(t)
	c := newChanges(22)
	// A large map from the start: bbolt makes a write that grows it wait.
	if s.update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucket(eraseBucket)
		if e != nil {
			return e
		}
		return b.Put([]byte("big"), make([]byte, 8<<20))
	}) != nil || s.update(func(tx *bolt.Tx) error { return tx.Bucket(eraseBucket).Delete([]byte("big")) }) != nil {
		t.Fatal("the map did not grow")
	}
	for range 20 {
		if s.update(c.step) != nil {
			t.Fatal("write refused")
		}
	}
	d := putUnder(t, s, nil)
	for _, place := range []int{failsNamingSync, failsPage} {
		began, finish, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(ended)
			if s.view(func(tx *bolt.Tx) error {
				first := stateOf(tx)
				close(began)
				<-finish
				if stateOf(tx) != first {
					t.Error("what a read sees changed while it was open")
				}
				return nil
			}) != nil {
				t.Error("a read was refused")
			}
		}()
		<-began
		e := d.change(s, place, c.step)
		// Only a state that was named frees the pages the read is on.
		if stands := place == failsNamingSync; (e == nil) != stands || (s.update(c.step) == nil) == stands {
			t.Errorf("failed at %d: the write after it was refused %v", place, !stands)
		}
		close(finish)
		<-ended
		if s.update(c.step) != nil {
			t.Errorf("failed at %d: no write after the read ended", place)
		}
	}
}

// diskOp is one thing a disk was asked, and the states the file may hold when
// the power is cut before it.
type diskOp struct {
	kind string
	at   int64
	data []byte
	may  []string
}

// Whatever a disk refuses, and whenever the power is cut after it, the file
// opens with the last change that was said to be made, or with the one that
// was on its way. A disk that failed a sync is modelled as Linux leaves it:
// what that sync held is never written again by a later one, and may be there
// or not. bbolt alone loses the whole file here.
func TestNoPowerCutAfterADiskFailedLosesTheDatabase(t *testing.T) {
	seeds, cuts, failures := uint64(3), 0, 0
	if testing.Short() {
		seeds = 1
	}
	var mu sync.Mutex
	t.Run("seeds", func(t *testing.T) {
		for seed := range seeds {
			for _, starts := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d, starts again %v", seed, starts), func(t *testing.T) {
					t.Parallel()
					n, failed := powerCuts(t, 100+seed, starts)
					mu.Lock()
					defer mu.Unlock()
					cuts, failures = cuts+n, failures+failed
				})
			}
		}
	})
	if cuts < 500 || failures < 10 {
		t.Fatalf("%d power cuts after %d failures: the model saw too little", cuts, failures)
	}
	t.Logf("%d power cuts, %d writes that failed", cuts, failures)
}

func powerCuts(t *testing.T, seed uint64, starts bool) (cuts, failures int) {
	s, key, dir, _ := custodyFixture(t)
	c, random := newChanges(seed), mathrand.New(mathrand.NewPCG(seed, 5))
	first := databaseFile(t, dir)
	var ops []diskOp
	may := []string{stateNow(t, s)}
	note := func(kind string, at int64, data []byte) {
		ops = append(ops, diskOp{kind, at, bytes.Clone(data), slices.Clone(may)})
	}
	d := putUnder(t, s, note)
	const writes = 40
	for i := range writes {
		place := failsNowhere
		if d.refuse = 0; random.IntN(3) == 0 && i < writes-1 {
			place = 1 + random.IntN(failsNamingSync)
			d.refuse = random.IntN(3)
		}
		before, live := slices.Clone(may), map[string][]byte{}
		for k, v := range c.live {
			live[k] = v
		}
		next := ""
		e := d.change(s, place, func(tx *bolt.Tx) error {
			if e := c.step(tx); e != nil {
				return e
			}
			next = stateOf(tx)
			may = append(slices.Clone(before), next)
			return nil
		})
		now := stateNow(t, s)
		if e == nil && now != next {
			t.Fatalf("write %d was said to be made and is not there", i)
		}
		if e != nil {
			failures++
		}
		if now != next {
			c.live = live
		}
		if s.unsure {
			may = append(before, now)
		} else {
			may = []string{now}
		}
		if e != nil && starts && random.IntN(2) == 0 {
			// Stopped, and started again on what the system's memory holds.
			d.refuse = 0
			_ = s.db.Close()
			_ = s.root.Close()
			var oe error
			if s, oe = openDB(dir, key, ""); oe != nil {
				t.Fatalf("write %d: the store did not open again: %v", i, oe)
			}
			d = putUnder(t, s, note)
			if s.takeOver() != nil {
				t.Fatalf("write %d: the store was not taken over", i)
			}
			may = []string{stateNow(t, s)}
		}
	}
	if s.unsure {
		t.Fatal("the last write left a state in doubt")
	}
	c.check(t, s, "at the end")
	note("end", 0, nil)
	defer s.Close()

	// The disk, as a power cut leaves it at any of these moments.
	put := func(image []byte, at int64, data []byte) []byte {
		if need := int(at) + len(data) - len(image); need > 0 {
			image = append(image, make([]byte, need)...)
		}
		copy(image[at:], data)
		return image
	}
	sure, pending, limbo := bytes.Clone(first), []diskOp{}, []diskOp{}
	folder := t.TempDir()
	cut := func(when int, op diskOp, whole func() bool, torn bool) {
		image := bytes.Clone(sure)
		for _, w := range slices.Concat(limbo, pending) {
			if !torn {
				if whole() {
					image = put(image, w.at, w.data)
				}
				continue
			}
			for at := 0; at < len(w.data); at += 512 {
				if whole() {
					image = put(image, w.at+int64(at), w.data[at:min(at+512, len(w.data))])
				}
			}
		}
		cuts++
		if said := opensAs(filepath.Join(folder, fmt.Sprint(cuts)), image, op.may); said != "" {
			t.Fatalf("power cut before step %d (%s): %s", when, op.kind, said)
		}
	}
	half := func() bool { return random.IntN(2) == 0 }
	for i, op := range ops {
		if len(limbo) > 0 && op.kind != "size" && i%3 == 0 || i%17 == 0 || op.kind == "end" {
			cut(i, op, func() bool { return false }, false)
			cut(i, op, func() bool { return true }, false)
			cut(i, op, half, false)
			cut(i, op, half, true)
		}
		switch op.kind {
		case "write":
			pending = append(pending, op)
		case "size":
			if n := int(op.at) - len(sure); n > 0 {
				sure = append(sure, make([]byte, n)...)
			}
		case "sync":
			for _, w := range pending {
				sure = put(sure, w.at, w.data)
				limbo = slices.DeleteFunc(limbo, func(l diskOp) bool { return l.at >= w.at && l.at+int64(len(l.data)) <= w.at+int64(len(w.data)) })
			}
			pending = nil
		case "sync refused":
			for _, w := range pending {
				for at := 0; at < len(w.data); at += 4096 {
					limbo = append(limbo, diskOp{at: w.at + int64(at), data: w.data[at:min(at+4096, len(w.data))]})
				}
			}
			pending = nil
		}
	}
	return cuts, failures
}

// opensAs says what is wrong with a file that should open as one of these
// states, or nothing.
func opensAs(path string, image []byte, may []string) (said string) {
	if e := os.WriteFile(path, image, 0600); e != nil {
		return e.Error()
	}
	defer os.Remove(path)
	defer func() {
		if p := recover(); p != nil {
			said = "bbolt broke: " + oneLine(p)
		}
	}()
	db, e := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if e != nil {
		return "it does not open: " + e.Error()
	}
	defer db.Close()
	e = db.View(func(tx *bolt.Tx) error {
		if state := stateOf(tx); !slices.Contains(may, state) {
			return errors.New("it holds another state than one that was made")
		}
		for e := range tx.Check() {
			return e
		}
		return nil
	})
	if e != nil {
		return e.Error()
	}
	return ""
}
