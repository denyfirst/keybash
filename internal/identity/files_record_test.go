package identity

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
)

// waiting is how many Files operations the store holds without an answer, and
// whether their namespace is there at all.
func waiting(t *testing.T, s *Store) (n int, there bool) {
	t.Helper()
	if s.view(func(tx *bolt.Tx) error {
		if b := tx.Bucket(filesAskedBucket); b != nil {
			there = true
			return b.ForEach(func(_, _ []byte) error { n++; return nil })
		}
		return nil
	}) != nil {
		t.Fatal("the store did not read")
	}
	return n, there
}

func fileFixture(t *testing.T) (*Store, []byte, string, activityEntry) {
	t.Helper()
	s, key, dir := bootstrapped(t)
	alice := mustLookup(t, s, "alice")
	server, e := s.addServer(alice.ID, "Build", "10.20.0.7", 22, hostKeyFixture(t).Marshal(), time.Now())
	if e != nil {
		t.Fatal("fixture server refused")
	}
	return s, key, dir, activityEntry{Time: time.Now().Unix(), Kind: "file-deleted", Actor: alice.ID, Server: server, Source: "10.0.0.9",
		Detail: map[string]string{"path": "/srv/a", "outcome": "unknown"}}
}

// An operation is in the store from the moment before the server is asked
// until its entry is written, in one transaction, and leaves nothing behind.
func TestAFileOperationWaitsInTheStoreUntilItsEntryIsWritten(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	first, second := strings.Repeat("1", 32), strings.Repeat("2", 32)
	asked, e := s.fileAsked(first, entry)
	if e != nil || asked.ActorName != "alice" || asked.ServerName != "Build" {
		t.Fatalf("asked = %+v, %v", asked, e)
	}
	if _, e = s.fileAsked(first, entry); e == nil {
		t.Fatal("a second operation took the place of one still waiting")
	}
	if _, e = s.fileAsked(second, entry); e != nil {
		t.Fatal("another session's operation was refused")
	}
	if n, _ := waiting(t, s); n != 2 {
		t.Fatalf("%d waiting, want 2", n)
	}
	if got := entries(t, s, activityFilter{}); len(got) != 0 {
		t.Fatalf("recorded before their answer: %+v", got)
	}
	now := time.Now()
	asked.Detail["outcome"] = "done"
	if s.fileEnded(first, now, asked) != nil {
		t.Fatal("the entry was refused")
	}
	// An entry that is refused leaves its operation waiting.
	broken := asked
	broken.Kind = "no such kind"
	if e := s.fileEnded(second, now, broken); e == nil {
		t.Fatal("an entry of no known kind was written")
	}
	if n, _ := waiting(t, s); n != 1 {
		t.Fatalf("%d waiting after one answer and one refused entry, want 1", n)
	}
	if e := s.fileEnded(first, now, asked); !errors.Is(e, errMissing) {
		t.Fatalf("an operation ended twice beside one that waits: %v", e)
	}
	if s.fileEnded(second, now, asked) != nil {
		t.Fatal("the second entry was refused")
	}
	if e := s.fileEnded(second, now, asked); !errors.Is(e, errMissing) {
		t.Fatalf("an operation ended twice: %v", e)
	}
	if n, there := waiting(t, s); n != 0 || there {
		t.Fatalf("%d waiting, namespace left: %v", n, there)
	}
	if got := entries(t, s, activityFilter{}); len(got) != 2 {
		t.Fatalf("%d entries for two operations", len(got))
	}
	if c := check(t, s); c.Broken {
		t.Fatalf("the chain broke: %+v", c)
	}
}

// A path no entry could hold whole is shortened before the server is asked,
// so the operation cannot be done and then go unrecorded.
func TestALongPathFitsBeforeTheServerIsAsked(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	id := strings.Repeat("1", 32)
	entry.Kind = "renamed"
	entry.Detail = map[string]string{"path": "/" + strings.Repeat("\x01", 4080) + "/old name", "to": "/" + strings.Repeat("\x01", 4080) + "/new name", "outcome": "unknown"}
	asked, e := s.fileAsked(id, entry)
	if e != nil || asked.Detail["cut"] != "yes" {
		t.Fatalf("a long path was refused: %v", e)
	}
	if s.fileEnded(id, time.Now(), asked) != nil {
		t.Fatal("its entry was refused")
	}
	if got := entries(t, s, activityFilter{}); len(got) != 1 || !strings.HasSuffix(got[0].Detail["path"], "\x01/old name") || !strings.HasSuffix(got[0].Detail["to"], "\x01/new name") {
		t.Fatal("its entry does not say which file")
	}
}

// A stop in the middle of an operation, however hard, leaves its entry to the
// next start: with the time it was asked at, the names of then, and that no
// answer came. A backup taken in the middle carries it the same way.
func TestAStartRecordsTheOperationsAStopCutOff(t *testing.T) {
	s, key, dir, entry := fileFixture(t)
	alice, _, _ := enrollFixture(t, s, "alice", time.Now())
	asked := time.Now().Add(-time.Hour).Unix()
	later := entry
	entry.Time, later.Time = asked, asked+60
	later.Detail = map[string]string{"path": "/srv/b", "outcome": "unknown"}
	// Their IDs are the other way round than their times.
	if _, e := s.fileAsked(strings.Repeat("2", 32), entry); e != nil {
		t.Fatal(e)
	}
	if _, e := s.fileAsked(strings.Repeat("1", 32), later); e != nil {
		t.Fatal(e)
	}
	if s.renameServer(alice.ID, entry.Server, "Renamed since") != nil {
		t.Fatal("fixture rename refused")
	}
	var copied bytes.Buffer
	if _, e := s.Backup(&copied, time.Now()); e != nil {
		t.Fatal("a backup was refused in the middle of an operation")
	}
	started := func(name string, s *Store) {
		t.Helper()
		l, e := NewPersistent(origin, s)
		if e != nil {
			t.Fatalf("%s: no start", name)
		}
		defer l.Close()
		if n, there := waiting(t, s); n != 0 || there {
			t.Fatalf("%s: %d still waiting", name, n)
		}
		got := entries(t, s, activityFilter{Kinds: map[string]bool{"file-deleted": true}})
		if len(got) != 2 || got[1].Detail["path"] != "/srv/a" || got[0].Detail["path"] != "/srv/b" {
			t.Fatalf("%s: recorded %+v", name, got)
		}
		if e := got[1]; e.Time != asked || e.Detail["outcome"] != "unknown" || e.ActorName != "alice" || e.ServerName != "Build" || e.Source != "10.0.0.9" {
			t.Errorf("%s: the entry reads %+v", name, e)
		}
		if c := check(t, s); c.Broken {
			t.Errorf("%s: the chain broke", name)
		}
	}
	if s.Close() != nil {
		t.Fatal("close failed")
	}
	s, e := openStore(dir, key)
	if e != nil {
		t.Fatal("the store did not open again")
	}
	defer s.Close()
	started("after a stop", s)
	restored, _, _, e := restoreStore(emptyDataDir(t), key, copied.Bytes(), time.Now())
	if e != nil {
		t.Fatal("the backup did not restore")
	}
	defer restored.Close()
	started("after a restore", restored)
}

// A record of a waiting operation that does not read stops no start, and a
// backup refuses it as it does every other.
func TestADamagedWaitingOperationIsNotBackedUp(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	id := strings.Repeat("1", 32)
	if _, e := s.fileAsked(id, entry); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Backup(&bytes.Buffer{}, time.Now()); e != nil {
		t.Fatal("a whole record was not backed up")
	}
	// Sealed as it should be and no entry inside, then not sealed at all.
	for name, damage := range map[string]func(tx *bolt.Tx) ([]byte, error){
		"no entry": func(tx *bolt.Tx) ([]byte, error) {
			return s.seal(tx, "files-asked", s.instance, id, 1, []byte(`{"time":1,"kind":"no-such-kind"}`))
		},
		"no seal": func(*bolt.Tx) ([]byte, error) { return []byte(`{"Version":1}`), nil },
	} {
		if s.update(func(tx *bolt.Tx) error {
			value, e := damage(tx)
			if e != nil {
				return e
			}
			return tx.Bucket(filesAskedBucket).Put([]byte(id), value)
		}) != nil {
			t.Fatal("fixture change failed")
		}
		if _, e := s.Backup(&bytes.Buffer{}, time.Now()); e == nil {
			t.Fatalf("%s: a damaged record was backed up", name)
		}
	}
	l, e := NewPersistent(origin, s)
	if e != nil {
		t.Fatal("a damaged record stopped the start")
	}
	_ = l.Close()
	if n, _ := waiting(t, s); n != 1 {
		t.Fatal("the damaged record is gone without a word")
	}
}

// What the store does not take when an operation ends is written as soon as it
// does, once, with the outcome it had.
func TestAnEntryTheStoreRefusedIsWrittenLater(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	l, e := NewPersistent(origin, s)
	if e != nil {
		t.Fatal("no lab")
	}
	defer l.Close()
	now := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	log, e := l.newFilesLog(sessionRecord{entry: activityEntry{Kind: "session-started", Actor: entry.Actor, Server: entry.Server}, at: now})
	if e != nil {
		t.Fatal(e)
	}
	r := terminalweb.FileRequest{ID: 1, Op: terminalweb.OpGet, Path: "/srv/a", Size: 9}
	if log.Asked(r) != nil {
		t.Fatal("asked refused")
	}
	// Until it ends, the store says that no answer came.
	if left, e := s.filesLeft(); e != nil || len(left) != 1 || left[0].entry.Kind != "file-downloaded" || left[0].entry.Time != now.Unix() || left[0].entry.Detail["outcome"] != "unknown" {
		t.Fatalf("waiting: %+v, %v", left, e)
	}
	// It ends a while after it was asked for. A server's ID no entry can hold
	// makes the store refuse this one.
	l.mu.Lock()
	now = now.Add(20 * time.Second)
	l.mu.Unlock()
	log.asked.Server = "no such ID"
	if log.Ended(r, terminalweb.FailCancelled, 7) == nil {
		t.Fatal("an entry the store cannot hold was written")
	}
	ended := now.Unix()
	tick := func(after time.Duration) int {
		l.mu.Lock()
		now = now.Add(after)
		l.everySecondLocked()
		l.mu.Unlock()
		return len(entries(t, s, activityFilter{Kinds: map[string]bool{"file-downloaded": true}}))
	}
	l.mu.Lock()
	owed := len(l.filesOwed)
	// Before it stands one that waits no more: its write had reached the disk.
	l.filesOwed = append([]owedFile{{strings.Repeat("9", 32), entry}}, l.filesOwed...)
	l.mu.Unlock()
	if owed != 1 {
		t.Fatalf("%d entries owed, want 1", owed)
	}
	if n := tick(filesRetry); n != 0 {
		t.Fatal("an entry the store cannot hold was written")
	}
	l.mu.Lock()
	owed = len(l.filesOwed)
	if owed == 1 {
		l.filesOwed[0].entry.Server = entry.Server // the store takes it now
	}
	l.mu.Unlock()
	if owed != 1 {
		t.Fatalf("%d entries owed after another refusal, want 1", owed)
	}
	if n := tick(filesRetry - time.Second); n != 0 {
		t.Fatal("the store was asked again before its minute")
	}
	if n := tick(time.Second); n != 1 {
		t.Fatalf("%d entries after the minute, want 1", n)
	}
	if n := tick(time.Hour); n != 1 {
		t.Fatalf("%d entries an hour later, want 1", n)
	}
	got := entries(t, s, activityFilter{Kinds: map[string]bool{"file-downloaded": true}})[0]
	if got.Time != ended || got.Detail["outcome"] != "cancelled" || got.Detail["size"] != "7" {
		t.Fatalf("the entry reads %+v", got)
	}
}

// An operation whose entry the store could not hold is refused before the
// server is asked, and one after it goes on as any other.
func TestAnOperationTheStoreCannotHoldIsNotAsked(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	l, e := NewPersistent(origin, s)
	if e != nil {
		t.Fatal("no lab")
	}
	defer l.Close()
	log, e := l.newFilesLog(sessionRecord{entry: activityEntry{Kind: "session-started", Actor: entry.Actor, Server: "no such ID"}, at: time.Now()})
	if e != nil {
		t.Fatal(e)
	}
	r := terminalweb.FileRequest{ID: 1, Op: terminalweb.OpRemove, Path: "/srv/a"}
	if log.Asked(r) == nil {
		t.Fatal("an operation no entry can hold was let through")
	}
	if n, there := waiting(t, s); n != 0 || there || log.asked != nil {
		t.Fatalf("a refused operation waits: %d", n)
	}
	log.started.entry.Server = entry.Server
	if log.Asked(r) != nil || log.Ended(r, "", 0) != nil {
		t.Fatal("the next operation was refused")
	}
	if got := entries(t, s, activityFilter{Kinds: map[string]bool{"file-deleted": true}}); len(got) != 1 || got[0].Detail["outcome"] != "done" {
		t.Fatalf("recorded %+v", got)
	}
}

// Each outcome's details: what a download let out is said however it ended.
func TestAFileEntrySaysHowMuchMoved(t *testing.T) {
	for _, c := range []struct {
		op   terminalweb.FileOp
		how  terminalweb.FileFailure
		size uint64
		want string
	}{
		{terminalweb.OpGet, "", 0, "done 0"},
		{terminalweb.OpGet, "", 5, "done 5"},
		{terminalweb.OpGet, terminalweb.FailCancelled, 5, "cancelled 5"},
		{terminalweb.OpGet, terminalweb.FailDenied, 0, "denied "},
		{terminalweb.OpGet, terminalweb.FileUnfinished, 0, "unfinished 0"},
		{terminalweb.OpGet, terminalweb.FileUnknown, 0, "unknown "},
		{terminalweb.OpPut, "", 0, "done 0"},
		{terminalweb.OpReplace, terminalweb.FileUnknown, 9, "unknown 9"},
		{terminalweb.OpPut, terminalweb.FileUnfinished, 0, "unfinished "},
		{terminalweb.OpRemove, "", 0, "done "},
	} {
		detail := map[string]string{"path": "/a", "size": "77", "outcome": "unknown"}
		fileOutcome(detail, c.op, c.how, c.size)
		if got := detail["outcome"] + " " + detail["size"]; got != c.want {
			t.Errorf("%s %q %d reads %q, want %q", c.op, c.how, c.size, got, c.want)
		}
		if e := (activityEntry{Time: 1, Kind: fileKinds[c.op], Detail: detail}); !e.valid() {
			t.Errorf("%s %q %d is no entry", c.op, c.how, c.size)
		}
	}
}

// What a Files session did past its person's room is in Activity as a count
// once the session is over.
func TestAFilesSessionPastTheRoomLeavesItsCount(t *testing.T) {
	f := filesFixture(t)
	f.setFiles("both")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn := f.socket(ctx, "/api/remote/files-socket", f.lease("/api/remote/files", 200))
	if _, _, e := conn.Read(ctx); e != nil {
		t.Fatal("no ready")
	}
	leaveRoom(t, f.store, mustLookup(t, f.store, "bob").ID, recordWork, 0, time.Now())
	for _, id := range []string{"1", "2"} {
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"remove","id":`+id+`,"path":"/srv/deploy/a"}`))
		if _, reply, e := conn.Read(ctx); e != nil || !bytes.Contains(reply, []byte(`"done"`)) {
			t.Fatalf("not done past the room: %s, %v", reply, e)
		}
	}
	_ = conn.Close(websocket.StatusNormalClosure, "")
	var kinds []string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		page := readActivityPage(t, f.alice, "")
		if kinds = kindsOf(page)[:2]; kinds[0] == "session-ended" {
			if got, _ := findKind(page, "files-not-listed"); got.Detail["count"] != "2" || got.ActorName != "bob" {
				t.Errorf("the count reads %+v", got)
			}
			break
		}
	}
	if !slices.Equal(kinds, []string{"session-ended", "files-not-listed"}) {
		t.Fatalf("recorded %v", kinds)
	}
}

// The whole way: a page that goes right after asking leaves its entry, before
// the session's end, whether the server answered after it or not at all.
func TestAPageThatGoesRightAfterAskingLeavesItsEntry(t *testing.T) {
	f := filesFixture(t)
	f.setFiles("both")
	for i, c := range []struct {
		late bool
		want string
	}{{true, "done"}, {false, "unknown"}} {
		f.worker.mu.Lock()
		f.worker.late, f.worker.never = c.late, !c.late
		f.worker.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn := f.socket(ctx, "/api/remote/files-socket", f.lease("/api/remote/files", 200))
		if _, _, e := conn.Read(ctx); e != nil {
			t.Fatal("no ready")
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"remove","id":1,"path":"/srv/deploy/a"}`))
		_ = conn.Close(websocket.StatusNormalClosure, "")
		cancel()
		var kinds []string
		var got activityEntry
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			page := readActivityPage(t, f.alice, "")
			ends := 0
			for _, e := range page.Entries {
				if e.Kind == "session-ended" {
					ends++
				}
			}
			if ends == i+1 {
				kinds = kindsOf(page)[:2]
				got, _ = findKind(page, "file-deleted")
				break
			}
		}
		if !slices.Equal(kinds, []string{"session-ended", "file-deleted"}) {
			t.Fatalf("late answer %v: recorded %v", c.late, kinds)
		}
		if got.Detail["outcome"] != c.want || got.Detail["path"] != "/srv/deploy/a" || got.ActorName != "bob" || got.AccountName != "deploy" || got.ServerName != "Build" {
			t.Errorf("late answer %v: the entry reads %+v", c.late, got)
		}
		if n, there := waiting(t, f.store); n != 0 || there {
			t.Errorf("late answer %v: %d still waiting", c.late, n)
		}
	}
}
