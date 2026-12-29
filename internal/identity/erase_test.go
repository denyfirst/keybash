package identity

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// databaseFile is the whole file as a copy made at this moment holds it.
func databaseFile(t *testing.T, dir string) []byte {
	t.Helper()
	data, e := os.ReadFile(filepath.Join(dir, "custody.db"))
	if e != nil || len(data) == 0 {
		t.Fatal("the database file does not read")
	}
	return data
}

// storedIn is every value of a namespace, as it stands in the file: sealed.
func storedIn(t *testing.T, s *Store, name []byte) [][]byte {
	t.Helper()
	var values [][]byte
	if s.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(name)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error { values = append(values, bytes.Clone(v)); return nil })
	}) != nil {
		t.Fatal("the records do not read")
	}
	return values
}

func holds(list [][]byte, value []byte) bool {
	return slices.ContainsFunc(list, func(v []byte) bool { return bytes.Equal(v, value) })
}

// What an administrator or a person removes or replaces is gone from the
// database file when the page hears that it is done: no copy of the file made
// after that holds the sealed record, which the instance key would open.
func TestWhatIsRemovedLeavesTheDatabaseFile(t *testing.T) {
	f := newAcrossFixture(t)
	withSender(f.adminLab, &fakeSender{})
	dir, bob, account := f.store.root.Name(), f.bob, f.b
	password := f.make("password", "deploy", "A password for deploy", []string{f.one, f.two}, account.ID)
	key := f.make("ssh-key", "ops", "", []string{f.one})
	f.alice.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken), 204)
	f.alice.expect("POST", "/api/alerts/mail", goodMail, 204)
	for _, step := range []struct {
		name   string
		bucket []byte
		do     func()
	}{
		{"an account with a password", serverAccountBucket, func() { f.alice.expect("DELETE", "/api/accounts/"+password, "{}", 204) }},
		{"an account with a key", serverAccountBucket, func() { f.alice.expect("DELETE", "/api/accounts/"+key, "{}", 204) }},
		{"a bot token replaced", installationBucket, func() {
			f.alice.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken2), 204)
		}},
		{"a mail password forgotten", installationBucket, func() {
			f.alice.expect("POST", "/api/alerts/off", inputJSON(map[string]string{"channel": "mail"}), 204)
		}},
		{"a password changed", accountBucket, func() {
			bob.expect("POST", "/api/password", inputJSON(map[string]string{"password": bobPassword, "next": nextPassword}), 204)
		}},
		{"a phone reset", accountBucket, func() { f.alice.expect("POST", "/api/users/"+account.ID+"/reset", "{}", 200) }},
		{"a person deleted", accountBucket, func() { f.alice.expect("DELETE", "/api/users/"+account.ID, "{}", 204) }},
	} {
		before := storedIn(t, f.store, step.bucket)
		file := databaseFile(t, dir)
		for _, v := range before {
			if !bytes.Contains(file, v) {
				t.Fatalf("%s: a record in use is not in the file, so this test sees nothing", step.name)
			}
		}
		step.do()
		after := storedIn(t, f.store, step.bucket)
		file = databaseFile(t, dir)
		gone := 0
		for _, v := range before {
			if holds(after, v) {
				continue
			}
			gone++
			if bytes.Contains(file, v) {
				t.Errorf("%s: what it was is still in the file", step.name)
			}
		}
		if gone == 0 {
			t.Errorf("%s: nothing went", step.name)
		}
		for _, v := range after {
			if !bytes.Contains(file, v) {
				t.Errorf("%s: a record in use left the file", step.name)
			}
		}
	}
}

// eraseBucket is a namespace of the tests below. A store with it in it is
// never backed up.
var eraseBucket = []byte("erase-test")

// changes puts, replaces and deletes random records of every size, from ones
// that share a page to ones over many, and keeps what should be there.
type changes struct {
	random *mathrand.Rand
	live   map[string][]byte
	gone   int // how many went
	next   int
}

func newChanges(seed uint64) *changes {
	return &changes{random: mathrand.New(mathrand.NewPCG(seed, 35)), live: map[string][]byte{}} // #nosec G404 -- a repeatable workload, not a secret.
}

// value is unlike every other: its first bytes repeat all through it, so a
// single page of it left anywhere is found.
func (c *changes) value() []byte {
	c.next++
	mark := fmt.Sprintf("<value %08d>", c.next)
	return bytes.Repeat([]byte(mark), 1+c.random.IntN([]int{4, 40, 400, 3000}[c.random.IntN(4)]))
}

func mark(value []byte) []byte { return value[:16] }

func (c *changes) step(tx *bolt.Tx) error {
	b, e := tx.CreateBucketIfNotExists(eraseBucket)
	if e != nil {
		return e
	}
	for range 1 + c.random.IntN(6) {
		k := fmt.Sprintf("key %02d", c.random.IntN(40))
		if _, ok := c.live[k]; ok {
			c.gone++
			delete(c.live, k)
			if c.random.IntN(2) == 0 {
				if e := b.Delete([]byte(k)); e != nil {
					return e
				}
				continue
			}
		}
		v := c.value()
		if e := b.Put([]byte(k), v); e != nil {
			return e
		}
		c.live[k] = v
	}
	return nil
}

// check fails unless the open store holds exactly what is live and its pages
// are sound.
func (c *changes) check(t *testing.T, s *Store, when string) {
	t.Helper()
	if s.view(func(tx *bolt.Tx) error {
		n := 0
		if e := tx.Bucket(eraseBucket).ForEach(func(k, v []byte) error {
			n++
			if !bytes.Equal(c.live[string(k)], v) {
				t.Errorf("%s: %s is not what was put", when, k)
			}
			return nil
		}); e != nil {
			return e
		}
		if n != len(c.live) {
			t.Errorf("%s: %d records, want %d", when, n, len(c.live))
		}
		for e := range tx.Check() {
			t.Errorf("%s: %v", when, e)
		}
		return nil
	}) != nil {
		t.Fatalf("%s: the store does not read", when)
	}
}

// marksIn is every mark in a file, and which of them no live record has.
func (c *changes) marksIn(file []byte) (all map[string]bool, left int) {
	all, live := map[string]bool{}, map[string]bool{}
	for _, v := range c.live {
		live[string(mark(v))] = true
	}
	start := []byte("<value ")
	for at := bytes.Index(file, start); at >= 0; {
		if m := string(file[at:min(at+16, len(file))]); !all[m] {
			all[m] = true
			if !live[m] {
				left++
			}
		}
		next := bytes.Index(file[at+1:], start)
		if next < 0 {
			break
		}
		at += 1 + next
	}
	return all, left
}

func (c *changes) leftIn(file []byte) int { _, left := c.marksIn(file); return left }

// openCopy opens a copy of a database file in a folder of its own.
func openCopy(t *testing.T, file, key []byte) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if os.Mkdir(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "custody.db"), file, 0600) != nil {
		t.Fatal("the copy was not made")
	}
	s, e := openStore(dir, key)
	if e != nil {
		t.Fatal("the copy does not open")
	}
	return s, dir
}

// Through hundreds of writes of every size, no part of anything removed or
// replaced is in the file after any of them, and everything else is.
func TestNothingRemovedStaysThroughManyWrites(t *testing.T) {
	s, key, dir, _ := custodyFixture(t)
	c := newChanges(1)
	for i := range 200 {
		if s.update(c.step) != nil {
			t.Fatalf("write %d refused", i)
		}
		file := databaseFile(t, dir)
		marks, left := c.marksIn(file)
		if left != 0 {
			t.Fatalf("after write %d, %d of %d removed records are in the file", i, left, c.gone)
		}
		for k, v := range c.live {
			if !marks[string(mark(v))] {
				t.Fatalf("after write %d, %s is not in the file", i, k)
			}
		}
		if i%60 == 0 {
			copied, _ := openCopy(t, file, key)
			c.check(t, copied, fmt.Sprintf("a copy after write %d", i))
			_ = copied.Close()
		}
	}
	c.check(t, s, "at the end")
	if s.Close() != nil {
		t.Fatal("close failed")
	}
	s, e := openStore(dir, key)
	if e != nil {
		t.Fatal("reopen failed")
	}
	defer s.Close()
	c.check(t, s, "after a reopen")
}

// committed writes as a program stopped between its commit and its erasing
// does, or one from before there was any.
func committed(s *Store, fn func(*bolt.Tx) error) error {
	s.writing.Lock()
	defer s.writing.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.commit(fn)
}

// A power cut while the zeros are being written loses nothing: whichever of
// them reached the disk, the file opens with every record, and what was left
// goes at that open.
func TestAPowerCutWhileErasingLosesNothing(t *testing.T) {
	s, key, dir, _ := custodyFixture(t)
	c := newChanges(2)
	erased := 0
	for i := range 40 {
		if committed(s, c.step) != nil {
			t.Fatalf("write %d refused", i)
		}
		before := databaseFile(t, dir)
		s.eraseNow()
		after := databaseFile(t, dir)
		if len(before) != len(after) {
			t.Fatal("erasing changed the size of the file")
		}
		if i < 8 || i%4 != 0 {
			continue
		}
		erased += c.leftIn(before)
		if left := c.leftIn(after); left != 0 {
			t.Fatalf("write %d: %d removed records after erasing", i, left)
		}
		cut := bytes.Clone(before)
		const sector = 512
		for at := 0; at < len(cut); at += sector {
			if c.random.IntN(2) == 0 {
				copy(cut[at:at+sector], after[at:at+sector])
			}
		}
		opened, copyDir := openCopy(t, cut, key)
		c.check(t, opened, fmt.Sprintf("cut after write %d", i))
		if left := c.leftIn(databaseFile(t, copyDir)); left != 0 {
			t.Fatalf("cut after write %d: %d removed records are there after the open", i, left)
		}
		_ = opened.Close()
	}
	if erased == 0 {
		t.Fatal("there was nothing to erase, so this test saw nothing")
	}
}

// What a program from before ADR 0035 left goes at the first open, even past
// the last page in use, where only a commit that failed writes.
func TestAnOpenErasesWhatWasLeft(t *testing.T) {
	s, key, dir, _ := custodyFixture(t)
	c := newChanges(3)
	for range 30 {
		if committed(s, c.step) != nil {
			t.Fatal("write refused")
		}
	}
	var used int64
	if s.view(func(tx *bolt.Tx) error { used = tx.Size(); return nil }) != nil {
		t.Fatal("the store does not read")
	}
	// As a program that is stopped at once leaves it.
	file := databaseFile(t, dir)
	_ = s.Close()
	const past = "written by a commit that failed"
	if c.leftIn(file) == 0 || int(used)+8192 > len(file) {
		t.Fatal("nothing was left, or the file has no room past its last page")
	}
	copy(file[used+4096:], past)
	opened, copyDir := openCopy(t, file, key)
	defer opened.Close()
	c.check(t, opened, "after the open")
	file = databaseFile(t, copyDir)
	if left := c.leftIn(file); left != 0 || bytes.Contains(file, []byte(past)) {
		t.Fatalf("after the open %d removed records are there", left)
	}
}

// A Close leaves nothing behind either, unless the disk still refuses the
// state that the last write left in doubt.
func TestACloseErasesWhatIsLeft(t *testing.T) {
	for _, failed := range []bool{false, true} {
		s, _, dir, _ := custodyFixture(t)
		c := newChanges(7)
		for range 30 {
			if committed(s, c.step) != nil {
				t.Fatal("write refused")
			}
		}
		s.unsure, s.file = failed, &watchedFile{storeFile: s.file, refuseSync: failed}
		if c.leftIn(databaseFile(t, dir)) == 0 || s.Close() != nil {
			t.Fatal("nothing was left, or the close failed")
		}
		if left := c.leftIn(databaseFile(t, dir)); (left > 0) != failed {
			t.Fatalf("in doubt %v: %d removed records are there after the close", failed, left)
		}
	}
}

// A backup of a large store reads for seconds. No write waits for it, and
// neither does any other read: what those writes removed goes the moment the
// last read that could still be on it ends, and until then it stands as that
// read found it.
func TestALongReadIsNotWaitedFor(t *testing.T) {
	s, _, dir, _ := custodyFixture(t)
	defer s.Close()
	c := newChanges(8)
	write := func(n int) {
		t.Helper()
		for range n {
			if s.update(c.step) != nil {
				t.Fatal("write refused")
			}
		}
	}
	// bbolt itself makes a write that must grow the file's map wait for every
	// open read, so the map is large from the start here.
	big := []byte("big")
	if s.update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucket(eraseBucket)
		if e != nil {
			return e
		}
		return b.Put(big, make([]byte, 8<<20))
	}) != nil || s.update(func(tx *bolt.Tx) error { return tx.Bucket(eraseBucket).Delete(big) }) != nil {
		t.Fatal("the map did not grow")
	}
	write(20)
	// open begins a read that goes on until its end is called, and then sees
	// what it saw at its start.
	var ends []func()
	defer func() {
		for _, end := range ends {
			end()
		}
	}()
	open := func() (end func()) {
		began, finish, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(ended)
			all := func(tx *bolt.Tx) (seen map[string]string) {
				seen = map[string]string{}
				_ = tx.Bucket(eraseBucket).ForEach(func(k, v []byte) error { seen[string(k)] = string(v); return nil })
				return seen
			}
			if s.view(func(tx *bolt.Tx) error {
				first := all(tx)
				close(began)
				<-finish
				if !maps.Equal(first, all(tx)) {
					t.Error("what a read sees changed while it was open")
				}
				return nil
			}) != nil {
				t.Error("a read was refused")
			}
		}()
		<-began
		end = sync.OnceFunc(func() { close(finish); <-ended })
		ends = append(ends, end)
		return end
	}
	first, second := open(), open()
	write(5)
	third := open()
	left := func() int { return c.leftIn(databaseFile(t, dir)) }
	if left() == 0 {
		t.Fatal("pages went under an open read")
	}
	first()
	if left() == 0 {
		t.Fatal("pages went under the second read")
	}
	second()
	if n := left(); n != 0 {
		t.Fatalf("%d removed records are there after the last read that could see them", n)
	}
	// One that began after the last write is on none of its pages.
	fourth := open()
	third()
	write(1)
	if left() == 0 {
		t.Fatal("pages went under the fourth read")
	}
	fourth()
	if n := left(); n != 0 || s.reads.now != 0 || s.reads.before != 0 {
		t.Fatalf("%d removed records are there with no read open", n)
	}
	c.check(t, s, "at the end")
}

// watchedFile passes everything on and notes the order; it can refuse.
type watchedFile struct {
	storeFile
	did                   []string
	refuseSync, refuseAll bool
}

func (w *watchedFile) Sync() error {
	if w.refuseSync {
		return errors.New("the disk refused")
	}
	w.did = append(w.did, "sync")
	return w.storeFile.Sync()
}

func (w *watchedFile) WriteAt(p []byte, at int64) (int, error) {
	if w.refuseAll {
		return 0, errors.New("the disk refused")
	}
	what := "zeros"
	if slices.Max(p) != 0 {
		what = fmt.Sprintf("page %d", at/int64(len(p)))
	}
	if n := len(w.did); n == 0 || w.did[n-1] != what {
		w.did = append(w.did, what)
	}
	return w.storeFile.WriteAt(p, at)
}

// The zeros go out only over a state that is on the disk, and a write does not
// wait for the disk again after them. When the disk refuses the zeros, the
// change stands and the next write erases.
func TestErasingWaitsForTheDisk(t *testing.T) {
	s, _, dir, _ := custodyFixture(t)
	defer s.Close()
	c := newChanges(4)
	for range 20 {
		if s.update(c.step) != nil {
			t.Fatal("write refused")
		}
	}
	w := &watchedFile{storeFile: s.file}
	s.file = w
	did := func() string { d := strings.Join(w.did, " "); w.did = nil; return d }
	// An ordinary write: bbolt's own commit is on the disk already.
	if s.update(c.step) != nil || did() != "zeros" {
		t.Fatal("an ordinary write erased out of order")
	}
	// Once erased, there is nothing more to write.
	s.eraseNow()
	if did() != "" {
		t.Fatal("empty pages were erased again")
	}
	// A write that is refused changes nothing, so there is nothing to erase.
	if s.update(func(*bolt.Tx) error { return errRefused }) == nil || did() != "" || s.unsettled {
		t.Fatal("a refused write touched the file")
	}
	// The disk refuses the zeros: the change stands, and the next erases both.
	w.refuseAll = true
	if s.update(c.step) != nil || c.leftIn(databaseFile(t, dir)) == 0 {
		t.Fatal("a disk that refuses the zeros failed the change")
	}
	w.refuseAll = false
	if s.update(c.step) != nil || did() != "zeros" || c.leftIn(databaseFile(t, dir)) != 0 {
		t.Fatal("what could not be erased stayed")
	}
	// A commit that fails: the page that names the state goes out once more,
	// and as long as the disk refuses that, nothing is erased or changed.
	names := func() string {
		var state int
		_ = s.view(func(tx *bolt.Tx) error { state = tx.ID(); return nil })
		return fmt.Sprintf("page %d", state%2)
	}
	full := func() {
		t.Helper()
		limit := s.db.MaxSize
		s.db.MaxSize = 1
		if s.update(func(tx *bolt.Tx) error {
			return tx.Bucket(eraseBucket).Put([]byte("huge"), bytes.Repeat([]byte("x"), 8<<20))
		}) == nil {
			t.Fatal("a commit past the largest size went through")
		}
		s.db.MaxSize = limit
	}
	w.refuseSync = true
	full()
	if did() != names() || !s.unsure || !s.unsettled {
		t.Fatal("a state in doubt was not written again")
	}
	s.eraseNow()
	if s.update(func(*bolt.Tx) error { t.Error("a write began over a state in doubt"); return nil }) == nil || strings.Contains(did(), "zeros") || !s.unsure {
		t.Fatal("a state in doubt was written over")
	}
	w.refuseSync = false
	name := names()
	s.eraseNow()
	if got := did(); got != name+" sync zeros" && got != name+" sync" || s.unsure || s.unsettled {
		t.Fatalf("once the disk took it, Keybash did %q", got)
	}
	full()
	if got := did(); got != name+" sync" || s.unsure || !s.unsettled {
		t.Fatalf("a commit that failed was followed by %q", got)
	}
	if s.update(c.step) != nil || did() != "zeros" || s.unsettled || c.leftIn(databaseFile(t, dir)) != 0 {
		t.Fatal("the next write did not go on as any other")
	}
	c.check(t, s, "at the end")
}

// An open begins by writing the page that names the state again and a sync:
// the program before it may have been stopped in the middle of a commit, whose
// pages only the system's memory holds.
func TestAnOpenIsNotSettled(t *testing.T) {
	s, _, _, _ := custodyFixture(t)
	defer s.Close()
	w := &watchedFile{storeFile: s.file}
	s.file = w
	c := newChanges(5)
	for range 10 {
		if committed(s, c.step) != nil {
			t.Fatal("write refused")
		}
	}
	if s.takeOver() != nil {
		t.Fatal("the store was not taken over")
	}
	if got := strings.Join(w.did, " "); got != "page 0 sync zeros" && got != "page 1 sync zeros" {
		t.Fatalf("an open did %q", got)
	}
}

// People go on reading while records are removed: a read that began before a
// removal sees its state whole to the end.
func TestReadersGoOnWhileTheFileIsErased(t *testing.T) {
	s, _, _, _ := custodyFixture(t)
	defer s.Close()
	c := newChanges(6)
	for range 20 {
		if s.update(c.step) != nil {
			t.Fatal("write refused")
		}
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	var reads [4]int
	for i := range reads {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if s.view(func(tx *bolt.Tx) error {
					for range 2 {
						if e := tx.Bucket(eraseBucket).ForEach(func(k, v []byte) error {
							if len(v)%16 != 0 || !bytes.Equal(v, bytes.Repeat(mark(v), len(v)/16)) || !bytes.HasPrefix(v, []byte("<value ")) {
								return fmt.Errorf("%s is torn", k)
							}
							return nil
						}); e != nil {
							return e
						}
						time.Sleep(time.Millisecond)
					}
					return nil
				}) != nil {
					t.Error("a reader saw a page go under it")
					return
				}
				reads[i]++
			}
		}()
	}
	var writers sync.WaitGroup
	for i := range 3 {
		writers.Add(1)
		go func() {
			defer writers.Done()
			own := newChanges(uint64(10 + i)) // #nosec G115 -- a small loop index.
			for range 12 {
				if s.update(func(tx *bolt.Tx) error {
					own.live = map[string][]byte{}
					return own.step(tx)
				}) != nil {
					t.Error("a write was refused")
					return
				}
			}
		}()
	}
	writers.Wait()
	close(stop)
	readers.Wait()
	for i, n := range reads {
		if n == 0 {
			t.Errorf("reader %d never read", i)
		}
	}
	// With the last read ended, the file holds what is live and nothing else.
	now := &changes{live: map[string][]byte{}}
	for i, v := range storedIn(t, s, eraseBucket) {
		now.live[fmt.Sprint(i)] = v
	}
	if left := now.leftIn(databaseFile(t, s.root.Name())); left != 0 {
		t.Errorf("%d removed records are there with no read open", left)
	}
}

// BenchmarkUpdate is one ordinary change in a store with a year of activity
// beside it, with and without the erasing.
func BenchmarkUpdate(b *testing.B) {
	for _, records := range []int{10, 1000} {
		dir := filepath.Join(b.TempDir(), "data")
		if os.Mkdir(dir, 0700) != nil {
			b.Fatal("no folder")
		}
		s, _, e := createStore(dir, bytes.Repeat([]byte{7}, 32))
		if e != nil {
			b.Fatal("no store")
		}
		if s.update(func(tx *bolt.Tx) error {
			bucket, e := tx.CreateBucket(eraseBucket)
			for i := range records {
				if e == nil {
					e = bucket.Put(fmt.Appendf(nil, "%08d", i), bytes.Repeat([]byte{byte(i)}, 40<<10))
				}
			}
			return e
		}) != nil {
			b.Fatal("not filled")
		}
		change := func(tx *bolt.Tx) error {
			return tx.Bucket(eraseBucket).Put([]byte("00000005"), bytes.Repeat([]byte{1}, 40<<10))
		}
		b.Run(fmt.Sprintf("%d records, commit alone", records), func(b *testing.B) {
			for b.Loop() {
				if committed(s, change) != nil {
					b.Fatal("refused")
				}
			}
		})
		b.Run(fmt.Sprintf("%d records, erasing", records), func(b *testing.B) {
			for b.Loop() {
				if s.update(change) != nil {
					b.Fatal("refused")
				}
			}
		})
		_ = s.Close()
	}
}
