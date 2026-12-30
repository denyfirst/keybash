package identity

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// pagesOf is every page of a kind in an open store's file, in order: where it
// begins and how long it is.
func pagesOf(t *testing.T, s *Store, kind string) (pages [][2]int64) {
	t.Helper()
	tx, e := s.db.Begin(true)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = tx.Rollback() }()
	size := int64(s.db.Info().PageSize)
	for id := 0; ; id++ {
		p, e := tx.Page(id)
		if e != nil {
			t.Fatal(e)
		}
		if p == nil {
			return pages
		}
		if p.Type == kind {
			pages = append(pages, [2]int64{int64(id) * size, int64(p.OverflowCount+1) * size})
		}
		id += p.OverflowCount
	}
}

// pageWith is where the page begins that holds these bytes.
func pageWith(t *testing.T, s *Store, part []byte) int64 {
	t.Helper()
	at := int64(bytes.Index(databaseFile(t, s.root.Name()), part))
	for _, p := range pagesOf(t, s, "leaf") {
		if at >= p[0] && at < p[0]+p[1] {
			return p[0]
		}
	}
	t.Fatal("no page holds it")
	return 0
}

// lose puts zeros on the first sector of a page, as a bad disk gives them.
func lose(t *testing.T, s *Store, at int64) {
	t.Helper()
	if _, e := s.file.WriteAt(make([]byte, 512), at); e != nil {
		t.Fatal(e)
	}
}

// journalled notes what a store writes to the journal.
type journalled struct {
	mu    sync.Mutex
	lines []string
}

func (j *journalled) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines = append(j.lines, string(p))
	return len(p), nil
}

func (j *journalled) all() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return strings.Join(j.lines, "")
}

// One page of the file that does not read, of an old part of the record: the
// copy that needs it fails and says why, and everything else goes on.
func TestADamagedPageStopsOnlyWhatNeedsIt(t *testing.T) {
	journal := &journalled{}
	f := adminFixtureWith(t, "https://127.0.0.1:8443", Journal(journal))
	line := strings.Repeat("x", 900)
	for range 200 {
		if f.store.record(f.now, activityEntry{Time: f.now.Unix(), Kind: "command", Detail: map[string]string{"line": line}}) != nil {
			t.Fatal("the record was not filled")
		}
	}
	// The third block is on the page after the one with the oldest.
	var old []byte
	if f.store.view(func(tx *bolt.Tx) error {
		old = bytes.Clone(tx.Bucket(recordWork.bucket).Get(blockKey(3)))
		return nil
	}) != nil || len(old) < 1024 {
		t.Fatal("no old block")
	}
	lose(t, f.store, pageWith(t, f.store, old[256:512]))

	for range 2 {
		f.advance(backupEvery)
		backUpNow(t, f, 202)
		if v := backupsOf(t, f.alice); v.Outcome != "store-file" || len(v.Copies) != 0 {
			t.Fatalf("the copy: %+v", v)
		}
	}
	// The Activity page shows what is newer than the damage, and says that the
	// record is not whole.
	w := f.alice.expect("POST", "/api/activity", inputJSON(map[string]string{"before": "", "person": "", "server": "", "what": "backups", "from": "", "to": ""}), 200)
	var page activityPage
	if json.Unmarshal(w.Body.Bytes(), &page) != nil || !page.Broken || page.More != "" || len(page.Entries) != 2 || page.Entries[0].Kind != "backup-failed" || page.Entries[0].Detail["why"] != "store-file" {
		t.Fatalf("recorded %s", w.Body)
	}
	if notes := brokenNotes(t, f.store); len(notes) != 1 || notes[0].Detail["of"] != "work" {
		t.Fatalf("told: %+v", notes)
	}
	// What meets the page is refused, and only that; a write takes itself back.
	if f.store.update(func(tx *bolt.Tx) error {
		return tx.Bucket(recordWork.bucket).ForEach(func(_, _ []byte) error { return nil })
	}) == nil {
		t.Fatal("a write went over a page that does not read")
	}
	if f.store.stopped.Load() || f.store.dead.Load() || f.store.unsure {
		t.Fatal("one page stopped the whole store")
	}
	if f.store.record(f.now, activityEntry{Time: f.now.Unix(), Kind: "restored"}) != nil {
		t.Fatal("nothing more is recorded")
	}
	f.person("bob", roleUser)
	// The rest of the record reads, on both sides of the page, either way.
	numbers := map[uint64]bool{}
	after, _, _, e := f.store.activityAfter(0, 1000)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range after {
		numbers[entry.Seq] = true
	}
	back := entries(t, f.store, activityFilter{})
	if len(back) != len(after) || len(back) < 60 || len(back) > 170 || !numbers[1] {
		t.Fatalf("%d entries read back and %d on", len(back), len(after))
	}
	for _, entry := range back {
		if !numbers[entry.Seq] {
			t.Fatalf("entry %d reads one way only", entry.Seq)
		}
	}
	// Taking the oldest out would need the damaged page: the part grows, and
	// the writes go on, whether for its size or for its age.
	lowerBlocks(t, recordWork, 2)
	before := partBlocks(t, f.store, recordWork)
	late := f.now.Add(activityKeep + 48*time.Hour)
	for _, at := range []time.Time{f.now, late} {
		for range 60 {
			if f.store.record(at, activityEntry{Time: at.Unix(), Kind: "command", Detail: map[string]string{"line": line}}) != nil {
				t.Fatal("nothing more is recorded once the part is full")
			}
		}
	}
	if now := partBlocks(t, f.store, recordWork); now <= before+2 {
		t.Fatalf("%d blocks of the part, %d before", now, before)
	}
	if said := journal.all(); strings.Count(said, "the database file is damaged (") != 1 || strings.Count(said, "the activity record is not whole from entry ") != 1 || strings.Count(said, "\n") != 2 || !strings.Contains(said, "BACKUP-RESTORE.md") {
		t.Fatalf("the journal says %q", said)
	}
}

// partBlocks is how many blocks a part spans.
func partBlocks(t *testing.T, s *Store, part *activityPart) (n uint64) {
	t.Helper()
	if e := s.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(part.bucket)
		first, e := s.edge(b, false)
		last, le := s.edge(b, true)
		n = last - first + 1
		return errors.Join(e, le)
	}); e != nil {
		t.Fatal(e)
	}
	return n
}

// The page with a part's oldest or newest block does not read: the others do.
func TestTheEndOfAPartThatDoesNotRead(t *testing.T) {
	for _, newest := range []bool{false, true} {
		s, alice := activityStore(t)
		now, line := time.Now(), strings.Repeat("z", 900)
		for range 180 {
			if s.record(now, activityEntry{Time: now.Unix(), Kind: "command", Actor: alice, Detail: map[string]string{"line": line}}) != nil {
				t.Fatal("the record was not filled")
			}
		}
		whole := entries(t, s, only("command"))
		var sealed []byte
		_ = s.view(func(tx *bolt.Tx) error {
			_, v := tx.Bucket(recordWork.bucket).Cursor().First()
			if newest {
				_, v = tx.Bucket(recordWork.bucket).Cursor().Last()
			}
			sealed = bytes.Clone(v)
			return nil
		})
		lose(t, s, pageWith(t, s, sealed[256:512]))
		left := entries(t, s, only("command"))
		if len(left) == 0 || len(left) >= len(whole) || (left[0].Seq == whole[0].Seq) == newest || (left[len(left)-1].Seq == whole[len(whole)-1].Seq) != newest {
			t.Fatalf("newest %v: %d of %d entries, from %d to %d", newest, len(left), len(whole), left[0].Seq, left[len(left)-1].Seq)
		}
		after, _, _, e := s.activityAfter(0, 1000)
		if e != nil || len(after) < len(left) {
			t.Fatalf("newest %v: %d entries on, %v", newest, len(after), e)
		}
		// Sign-ins go to another part of the record.
		if s.record(now.Add(2*time.Hour), activityEntry{Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": "phone"}}) != nil {
			t.Fatalf("newest %v: no sign-in is recorded", newest)
		}
		if got := s.record(now, activityEntry{Time: now.Unix(), Kind: "command", Actor: alice, Detail: map[string]string{"line": line}}); (got == nil) == newest {
			t.Fatalf("newest %v: another line: %v", newest, got)
		}
	}
}

// bbolt cannot even take a write back when the page of its free pages is
// gone. It then holds its lock for good: no write may wait for it, and what
// only reads goes on.
func TestAWriteThatCannotBeTakenBackIsTheLast(t *testing.T) {
	s, _, _, _ := custodyFixture(t)
	journal := &journalled{}
	s.tellTo(func(line string) { _, _ = journal.Write([]byte(line)) })
	c := newChanges(31)
	for range 5 {
		if s.update(c.step) != nil {
			t.Fatal("write refused")
		}
	}
	free := pagesOf(t, s, "freelist")
	if len(free) != 1 {
		t.Fatalf("%d pages of free pages", len(free))
	}
	lose(t, s, free[0][0])
	d := putUnder(t, s, nil)
	if d.change(s, failsPage, c.step) == nil || !s.stopped.Load() {
		t.Fatal("bbolt took the write back, so this test saw nothing")
	}
	for range 3 {
		if s.update(func(*bolt.Tx) error { t.Error("a write began"); return nil }) == nil {
			t.Fatal("a write went through")
		}
		s.eraseNow()
	}
	stateNow(t, s)
	if said := journal.all(); !strings.Contains(said, "takes no more changes until Keybash starts again") {
		t.Fatalf("the journal says %q", said)
	}
	if s.Close() == nil {
		t.Fatal("the close says that all is well")
	}
	// Only this test goes on after it: a lab's folder must be removed.
	boltField[sync.Mutex](s.db, "rwlock").Unlock()
	_ = s.db.Close()
}

// When neither page that names a state reads, bbolt breaks as it begins to
// read, inside its own lock. Nobody may wait for that lock either.
func TestAReadThatCannotBeginIsTheLast(t *testing.T) {
	s, _, _, _ := custodyFixture(t)
	size := int64(s.db.Info().PageSize)
	lose(t, s, 0)
	lose(t, s, size)
	for range 3 {
		if s.view(func(*bolt.Tx) error { t.Error("a read began"); return nil }) == nil || s.update(func(*bolt.Tx) error { t.Error("a write began"); return nil }) == nil {
			t.Fatal("a store with no state was used")
		}
		s.eraseNow()
	}
	if !s.dead.Load() || !s.stopped.Load() || s.Close() == nil {
		t.Fatal("the store goes on")
	}
	boltField[sync.Mutex](s.db, "metalock").Unlock()
	boltField[sync.RWMutex](s.db, "mmaplock").RUnlock()
	_ = s.db.Close()
}

// A start on a file that is damaged says so, instead of ending with a trace
// or blaming the key.
func TestAStartSaysThatTheFileIsDamaged(t *testing.T) {
	s, key, dir := bootstrapped(t)
	size := int64(s.db.Info().PageSize)
	free := pagesOf(t, s, "freelist")[0][0]
	var state []byte
	_ = s.view(func(tx *bolt.Tx) error { state = bytes.Clone(tx.Bucket(metaBucket).Get(metaKey)); return nil })
	first := pageWith(t, s, state[:64])
	if s.Close() != nil {
		t.Fatal("close failed")
	}
	whole := databaseFile(t, dir)
	// The page that names the last state has the higher number of its write. The
	// state before that one, which bbolt then falls back to, is not whole since
	// its pages were erased (ADR 0035).
	newest := int64(0)
	if at := int64(16 + 48); binary.LittleEndian.Uint64(whole[size+at:]) > binary.LittleEndian.Uint64(whole[at:]) {
		newest = size
	}
	for name, pages := range map[string][]int64{"both pages that name a state": {0, size}, "the page that names the last state": {newest}, "the free pages": {free}, "the first record": {first}} {
		if strings.HasPrefix(name, "the free") || strings.HasPrefix(name, "the page") {
			if runtime.GOOS == "windows" {
				continue // bbolt breaks with the file still mapped, and Windows cannot remove it then
			}
		}
		data := bytes.Clone(whole)
		for _, at := range pages {
			clear(data[at : at+512])
		}
		copied := filepath.Join(t.TempDir(), "data")
		if os.Mkdir(copied, 0700) != nil || os.WriteFile(filepath.Join(copied, "custody.db"), data, 0600) != nil {
			t.Fatal("no copy")
		}
		opened, e := openStore(copied, key)
		var why DamagedRecord
		if opened != nil || !errors.As(e, &why) || why != damagedFile {
			t.Errorf("%s: %v", name, e)
		}
	}
	// The disk does not take the last state again: Keybash does not begin.
	s, e := openDB(dir, key, "")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	good := s.file
	s.file = &watchedFile{storeFile: good, refuseSync: true}
	if e := s.takeOver(); e != damagedDisk || !errors.Is(e, errRefused) || !strings.Contains(damagedDisk.Sentence(), "disk") || !strings.Contains(damagedFile.Sentence(), "damaged") {
		t.Errorf("a disk that takes no write: %v", e)
	}
	s.file = good
	if s.takeOver() != nil {
		t.Error("the disk takes writes again, and Keybash does not begin")
	}
}

// A copy is put together, sealed and checked where it stands: the gateway,
// which holds everybody's sessions, needs its size once and not five times.
func TestACopyNeedsItsOwnSizeOnce(t *testing.T) {
	f := adminFixture(t)
	line := strings.Repeat("y", 900)
	if f.store.update(func(tx *bolt.Tx) error {
		for range 2500 {
			if e := f.store.appendActivity(tx, f.now, activityEntry{Time: f.now.Unix(), Kind: "command", Detail: map[string]string{"line": line}}); e != nil {
				return e
			}
		}
		return nil
	}) != nil {
		t.Fatal("the record was not filled")
	}
	takes := func(fn func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	// Reading every record to check it costs what it costs.
	checks := takes(func() {
		if f.store.view(func(tx *bolt.Tx) error {
			_, e := f.store.verifyAll(tx)
			_ = f.store.damagedLooks(tx)
			return e
		}) != nil {
			t.Fatal("the store does not verify")
		}
	})
	var made backupCopy
	all := takes(func() {
		var e error
		if made, e = f.store.makeCopy(f.now); e != nil {
			t.Fatal(e)
		}
	})
	if size := uint64(made.Size); size < 2<<20 || all < checks || all-checks > size*3/2 { // #nosec G115 -- a file's size
		t.Fatalf("a copy of %d bytes took %d bytes of memory beside its checks", size, all-checks)
	}
}

// More records than a restore reads make no copy.
func TestACopyLargerThanARestoreReadsIsNotMade(t *testing.T) {
	f := adminFixture(t)
	var out bytes.Buffer
	if _, e := f.store.Backup(&out, f.now); e != nil {
		t.Fatal(e)
	}
	room := backupRoom
	defer func() { backupRoom = room }()
	for _, less := range []int{64, 0} {
		backupRoom = 0
		if f.store.view(func(tx *bolt.Tx) error {
			return eachBackupEntry(tx, nil, func(_ uint8, k, v []byte) error {
				backupRoom += entryOverhead + len(k) + len(v)
				return nil
			})
		}) != nil {
			t.Fatal("the records did not read")
		}
		backupRoom -= less
		out.Reset()
		if _, e := f.store.Backup(&out, f.now); (e == nil) != (less == 0) || (out.Len() == 0) != (less != 0) {
			t.Fatalf("%d bytes too few: %v, %d bytes written", less, e, out.Len())
		}
	}
}

// What a panic said goes into the journal short, and on one line.
func TestWhatBrokeIsSaidOnOneLine(t *testing.T) {
	if got := oneLine("a\nb\x1b[31m\tc"); got != "a b [31m c" {
		t.Errorf("%q", got)
	}
	if got := oneLine(strings.Repeat("ə", 900)); got != strings.Repeat("ə", 200) {
		t.Errorf("%d bytes", len(got))
	}
}
