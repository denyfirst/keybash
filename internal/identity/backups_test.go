package identity

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// makeCopy writes, checks and names one copy without recording it, as the
// tests of the copy itself need.
func (s *Store) makeCopy(now time.Time) (backupCopy, error) {
	pending, e := s.prepareCopy(now)
	if e != nil {
		return backupCopy{}, e
	}
	if e := pending.keep(); e != nil {
		return backupCopy{}, e
	}
	return pending.copy, nil
}

func backupsOf(t *testing.T, c *custodyClient) backupsView {
	t.Helper()
	var v backupsView
	if json.Unmarshal(c.expect("GET", "/api/backups", "", 200).Body.Bytes(), &v) != nil {
		t.Fatal("the backups view is not JSON")
	}
	return v
}

// backupsSettled waits for a copy being made to end.
func backupsSettled(t *testing.T, l *Lab) {
	t.Helper()
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		making := l.backup.making
		l.mu.Unlock()
		if !making {
			return
		}
	}
	t.Fatal("the copy did not end")
}

func backUpNow(t *testing.T, f *adminLab, status int) {
	t.Helper()
	f.alice.expect("POST", "/api/backups/now", "{}", status)
	backupsSettled(t, f.l)
}

// folderNames is every name in the backup folder, copies or not.
func folderNames(t *testing.T, s *Store) []string {
	t.Helper()
	list, e := os.ReadDir(s.backupPath())
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		t.Fatal("the folder does not read")
	}
	var names []string
	for _, entry := range list {
		names = append(names, entry.Name())
	}
	return names
}

func downloadPath(name string) string { return "/api/backups/" + name + "/download" }

func backupFailedOf(t *testing.T, c *custodyClient) bool {
	t.Helper()
	var data struct {
		BackupFailed *bool `json:"backup_failed"`
	}
	if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &data) != nil {
		t.Fatal("session unreadable")
	}
	return data.BackupFailed != nil && *data.BackupFailed
}

// A copy is the file `keybash backup` writes: private, named for when it was
// made, and restored by the offline command with the instance key.
func TestACopyRestoresWithTheOfflineCommand(t *testing.T) {
	s, key, _ := bootstrapped(t)
	now := time.Now()
	made, e := s.makeCopy(now)
	if e != nil || made.Name != copyName(now) || made.Size <= 0 {
		t.Fatalf("makeCopy: %+v %v", made, e)
	}
	path := filepath.Join(s.backupPath(), made.Name)
	info, e := os.Stat(path)
	if e != nil || info.Size() != made.Size {
		t.Fatal("the copy is not on disk")
	}
	if runtime.GOOS == "linux" {
		folder, _ := os.Stat(s.backupPath())
		if info.Mode().Perm() != 0600 || folder.Mode().Perm() != 0700 {
			t.Fatalf("modes: copy %v, folder %v", info.Mode().Perm(), folder.Mode().Perm())
		}
	}
	data, e := os.ReadFile(path) // #nosec G304 -- the fixture's own copy
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("fixture directory failed")
	}
	restored, codes, summary, e := restoreStore(dir, key, data, now)
	if e != nil || len(codes) != 1 || summary.Accounts != 1 || summary.Instance != s.instance {
		t.Fatalf("restore: %d codes, %+v, %v", len(codes), summary, e)
	}
	_ = restored.Close()
	// The same second makes no second copy over the first.
	if _, e := s.makeCopy(now); e != whyWrite {
		t.Fatalf("a second copy in the same second: %v", e)
	}
}

// Users and auditors are refused every route, and never told a copy failed.
func TestOnlyAdministratorsUseBackups(t *testing.T) {
	f := adminFixture(t)
	dave, _ := f.person("dave", roleAuditor)
	bob, _ := f.person("bob", roleUser)
	backUpNow(t, f, 202)
	name := backupsOf(t, f.alice).Copies[0].Name
	for _, c := range []*custodyClient{dave, bob} {
		c.expect("GET", "/api/backups", "", 403)
		c.expect("POST", "/api/backups/now", "{}", 403)
		c.expect("POST", "/api/backups/schedule", inputJSON(map[string]string{"every": "off", "keep": "7"}), 403)
		c.expect("POST", downloadPath(name), "{}", 403)
	}
	(&custodyClient{t: t, l: f.l}).expect("GET", "/api/backups", "", 401)
	f.l.mu.Lock()
	f.l.backup.outcome = string(whyRoom)
	f.l.mu.Unlock()
	if !backupFailedOf(t, f.alice) || backupFailedOf(t, dave) || backupFailedOf(t, bob) {
		t.Fatal("a failed copy is told to the wrong people")
	}
	if got := len(entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}})); got != 1 {
		t.Fatalf("%d copies recorded", got)
	}
}

// Back up now makes a checked copy at once, at most once a minute, and
// records who made it.
func TestBackUpNowIsLimitedAndRecorded(t *testing.T) {
	f := adminFixture(t)
	if v := backupsOf(t, f.alice); v.Every != "day" || v.Keep != 14 || len(v.Copies) != 0 || !v.Listed || v.Outcome != "" {
		t.Fatalf("before any copy: %+v", v)
	}
	backUpNow(t, f, 202)
	v := backupsOf(t, f.alice)
	if len(v.Copies) != 1 || v.Outcome != "made" || v.Wait <= 0 || v.Wait > 60 || v.Folder != f.store.backupPath() || v.Copies[0].Name != copyName(f.now) {
		t.Fatalf("after a copy: %+v", v)
	}
	backUpNow(t, f, 429)
	f.advance(backupEvery)
	backUpNow(t, f, 202)
	if got := backupsOf(t, f.alice).Copies; len(got) != 2 || got[0].Name != copyName(f.now) {
		t.Fatalf("copies %+v", got)
	}
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}})
	alice := mustLookup(t, f.store, "alice").ID
	if len(found) != 2 || found[0].Actor != alice || found[0].Detail["copy"] != copyName(f.now) || found[0].Detail["replaces"] != "0" {
		t.Fatalf("recorded %+v", found)
	}
	if backupFailedOf(t, f.alice) {
		t.Fatal("a made copy is told as failed")
	}
	// A copy may replace the oldest, so making one needs the phone like any
	// change: pressed again and again it would otherwise replace them all.
	f.advance(freshProof)
	backUpNow(t, f, 428)
	if got := backupsOf(t, f.alice).Copies; len(got) != 2 {
		t.Fatalf("a copy was made without the phone: %+v", got)
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	backUpNow(t, f, 202)
	if got := backupsOf(t, f.alice).Copies; len(got) != 3 {
		t.Fatalf("no copy after the phone: %+v", got)
	}
}

// Only the newest copies are kept, and only once the new one is checked and
// recorded. Files in the folder that are not copies are left alone.
func TestOnlyTheNewestCopiesAreKept(t *testing.T) {
	f := adminFixture(t)
	r, e := f.store.backupRoot(true)
	if e != nil {
		t.Fatal(e)
	}
	// A copy's shape with a date that never was is not a copy either.
	others := []string{"notes.txt", "keybash-2020.backup", "keybash-20200101T000000Z.backup.part", "keybash-20261301T000000Z.backup"}
	for _, name := range others {
		if r.WriteFile(name, []byte("not a copy"), 0600) != nil {
			t.Fatal("fixture write failed")
		}
	}
	// A folder with a copy's name is not a copy either.
	if r.Mkdir("keybash-20200101T000000Z.backup", 0700) != nil {
		t.Fatal("fixture folder failed")
	}
	_ = r.Close()
	var made []string
	for i := range 9 {
		at := f.now.Add(time.Duration(i) * time.Hour)
		c, e := f.store.backupOnce(at, 7, activityEntry{Time: at.Unix(), Kind: "backup-made"})
		if e != nil {
			t.Fatalf("copy %d: %v", i, e)
		}
		made = append(made, c.Name)
	}
	copies, e := f.store.listCopies(f.now.Add(8 * time.Hour))
	if e != nil || len(copies) != 7 || copies[0].Name != made[8] || copies[6].Name != made[2] {
		t.Fatalf("kept %+v", copies)
	}
	names := strings.Join(folderNames(t, f.store), " ")
	for _, name := range append(others, "keybash-20200101T000000Z.backup") {
		if !strings.Contains(names, name) {
			t.Fatalf("%s was removed", name)
		}
	}
	for _, gone := range made[:2] {
		if strings.Contains(names, gone) {
			t.Fatalf("%s was kept", gone)
		}
	}
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}})
	if len(found) != 9 || found[0].Detail["replaces"] != "1" || found[1].Detail["replaces"] != "1" || found[2].Detail["replaces"] != "0" || found[0].Actor != "" {
		t.Fatalf("recorded %+v", found)
	}
}

// A copy that does not read back as written, that would leave the disk too
// full, or whose entry cannot be recorded, is not kept, and the failure is
// told.
func TestACopyThatFailsIsNotKept(t *testing.T) {
	f := adminFixture(t)
	failed := func(why backupWhy) {
		t.Helper()
		v := backupsOf(t, f.alice)
		names := folderNames(t, f.store)
		if v.Outcome != string(why) || len(v.Copies) != 0 || len(names) != 0 || !backupFailedOf(t, f.alice) {
			t.Fatalf("after %s: %+v, folder %v", why, v, names)
		}
		f.advance(backupEvery)
	}
	f.store.backupWritten = func(r *os.Root, name string) {
		data, e := r.ReadFile(name)
		if e != nil {
			t.Error("the copy did not read")
			return
		}
		data[len(data)-1] ^= 1
		if r.WriteFile(name, data, 0600) != nil {
			t.Error("the copy could not be changed")
		}
	}
	backUpNow(t, f, 202)
	failed(whyCheck)
	// Another copy of this installation opens and parses, but is not what was
	// sealed: it fails the check too.
	f.store.backupWritten = nil
	older, e := f.store.makeCopy(f.now.Add(-time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	other, e := os.ReadFile(filepath.Join(f.store.backupPath(), older.Name)) // #nosec G304 -- the fixture's own copy
	if e != nil || f.store.removeCopy(older.Name) != nil {
		t.Fatal("fixture copy failed")
	}
	// Something is recorded after it, so the next copy holds more.
	if f.store.record(f.now, activityEntry{Time: f.now.Unix(), Kind: "release-unverified"}) != nil {
		t.Fatal("fixture entry failed")
	}
	f.store.backupWritten = func(r *os.Root, name string) {
		if r.WriteFile(name, other, 0600) != nil {
			t.Error("the copy could not be replaced")
		}
	}
	backUpNow(t, f, 202)
	failed(whyCheck)
	// What was written is read back as it is, but does not open with this
	// installation's key.
	key := f.store.backupKey
	f.store.backupWritten = func(*os.Root, string) { f.store.backupKey[0] ^= 1 }
	backUpNow(t, f, 202)
	f.store.backupKey = key
	failed(whyCheck)
	f.store.backupWritten = nil
	// Room for the database to record is kept free.
	f.store.backupFree = func(*os.Root) (uint64, bool) { return backupReserve, true }
	backUpNow(t, f, 202)
	failed(whyRoom)
	f.store.backupFree = func(*os.Root) (uint64, bool) { return 1 << 40, false }
	backUpNow(t, f, 202)
	failed(whyRoom)
	f.store.backupFree = nil
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-failed": true}})
	alice := mustLookup(t, f.store, "alice").ID
	if len(found) != 5 || found[3].Detail["why"] != "check" || found[2].Detail["why"] != "check" || found[0].Detail["why"] != "room" || found[0].Actor != alice {
		t.Fatalf("recorded %+v", found)
	}
	// An address no entry can hold makes the entry refuse: the copy goes.
	f.l.mu.Lock()
	for _, s := range f.l.sessions {
		s.source = strings.Repeat("9", 100)
	}
	f.l.mu.Unlock()
	backUpNow(t, f, 202)
	failed(whyRecord)
	if got := len(entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}})); got != 0 {
		t.Fatalf("%d copies recorded", got)
	}
}

// A copy that fails removes no older one: the oldest go only once a new copy
// is recorded.
func TestAFailedCopyRemovesNoOlderOne(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	for i := range 2 {
		at := now.Add(time.Duration(i) * time.Hour)
		if _, e := s.backupOnce(at, 2, activityEntry{Time: at.Unix(), Kind: "backup-made"}); e != nil {
			t.Fatal(e)
		}
	}
	// An actor that is no ID makes the entry refuse.
	at := now.Add(2 * time.Hour)
	if _, e := s.backupOnce(at, 1, activityEntry{Time: at.Unix(), Kind: "backup-made", Actor: "not-an-id"}); e != whyRecord {
		t.Fatalf("an unrecorded copy: %v", e)
	}
	if copies, e := s.listCopies(at); e != nil || len(copies) != 2 || copies[0].Made.Equal(at.UTC().Truncate(time.Second)) {
		t.Fatalf("after a failed copy: %+v", copies)
	}
}

// The schedule makes a copy when the newest is as old as the interval; after
// a start, 10 to 20 minutes later. A failed one is tried again in an hour.
// Starting writes nothing.
func TestTheScheduleMakesACopyWhenOneIsDue(t *testing.T) {
	f := adminFixture(t)
	tick := func() {
		f.l.mu.Lock()
		f.l.scheduledBackupLocked()
		f.l.mu.Unlock()
		backupsSettled(t, f.l)
	}
	next := func() time.Time {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		return f.l.backup.next
	}
	// A gateway started on a fixture's store plans nothing (backupQuiet).
	if !next().IsZero() {
		t.Fatal("a quiet fixture planned a copy")
	}
	f.l.mu.Lock()
	f.l.planBackupLocked(f.store.newestCopy(f.now))
	f.l.mu.Unlock()
	first := next().Sub(f.now)
	if first < backupFirstMin || first >= backupFirstMax {
		t.Fatalf("the first copy in %v", first)
	}
	f.advance(first - time.Second)
	tick()
	if len(folderNames(t, f.store)) != 0 {
		t.Fatal("a copy was made early")
	}
	f.advance(time.Second)
	tick()
	copies, e := f.store.listCopies(f.now)
	if e != nil || len(copies) != 1 || !next().Equal(copies[0].Made.Add(24*time.Hour)) {
		t.Fatalf("after the first copy: %+v, next %v", copies, next())
	}
	if found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}}); len(found) != 1 || found[0].Actor != "" {
		t.Fatalf("recorded %+v", found)
	}
	// A failed copy is tried again in an hour, and told. (The disk is set
	// before the clock moves: the expirer may start the copy at once.)
	f.store.backupFree = func(*os.Root) (uint64, bool) { return 0, true }
	f.advance(24 * time.Hour)
	tick()
	// A day on, the administrator's sign-in has ended: the gateway's own
	// state is read instead.
	state := func() (string, int) {
		t.Helper()
		f.l.mu.Lock()
		outcome := f.l.backup.outcome
		f.l.mu.Unlock()
		copies, e := f.store.listCopies(f.now)
		if e != nil {
			t.Fatal(e)
		}
		return outcome, len(copies)
	}
	if outcome, n := state(); outcome != "room" || n != 1 || !next().Equal(f.now.Add(backupRetry)) {
		t.Fatalf("after a failed copy: %s, %d copies, next %v", outcome, n, next())
	}
	f.store.backupFree = nil
	f.advance(backupRetry)
	tick()
	if outcome, n := state(); outcome != "made" || n != 2 {
		t.Fatalf("after the retry: %s, %d copies", outcome, n)
	}

	// A gateway started on this store plans from the newest copy, and writes
	// nothing while it starts. It runs on the real clock, which the
	// fixture's has run ahead of, so the newest copy is made two hours ago
	// by the real one.
	if copies, e := f.store.listCopies(f.now); e == nil {
		for _, c := range copies {
			if f.store.removeCopy(c.Name) != nil {
				t.Fatal("fixture remove failed")
			}
		}
	}
	earlier := time.Now().Add(-2 * time.Hour)
	if _, e := f.store.backupOnce(earlier, 14, activityEntry{Time: earlier.Unix(), Kind: "backup-made"}); e != nil {
		t.Fatal(e)
	}
	f.store.backupQuiet = false
	// The first gateway stops first: a day on, its expirer would record the
	// end of alice's sign-in in the middle of the measurement.
	_ = f.l.Close()
	var before, after int
	_ = f.store.view(func(tx *bolt.Tx) error { before = tx.ID(); return nil })
	again, e := NewPersistent("https://127.0.0.1:8443", f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	_ = f.store.view(func(tx *bolt.Tx) error { after = tx.ID(); return nil })
	newest, _ := f.store.listCopies(time.Now())
	again.mu.Lock()
	planned := again.backup.next
	again.mu.Unlock()
	if before != after || !planned.Equal(newest[0].Made.Add(24*time.Hour)) {
		t.Fatalf("a restart: transactions %d→%d, next %v, newest %v", before, after, planned, newest[0].Made)
	}
	// With no copy at all, a start makes one 10 to 20 minutes later.
	for _, c := range newest {
		if f.store.removeCopy(c.Name) != nil {
			t.Fatal("fixture remove failed")
		}
	}
	fresh, e := NewPersistent("https://127.0.0.1:8443", f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	fresh.mu.Lock()
	in := fresh.backup.next.Sub(fresh.now())
	fresh.mu.Unlock()
	if in < backupFirstMin-time.Second || in >= backupFirstMax {
		t.Fatalf("a start with no copy plans one in %v", in)
	}
}

// The schedule is an administrator's choice, made with a fresh factor and
// recorded with the setting; off makes none.
func TestTheBackupScheduleIsAnAdministratorsRecordedChoice(t *testing.T) {
	f := adminFixture(t)
	set := func(every, keep string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/backups/schedule", inputJSON(map[string]string{"every": every, "keep": keep}), status)
	}
	for _, bad := range [][2]string{{"month", "14"}, {"DAY", "14"}, {"", "14"}, {"day", "15"}, {"day", "014"}, {"day", ""}, {"day", "-7"}, {"day", "7.0"}} {
		set(bad[0], bad[1], 400)
	}
	f.alice.expect("POST", "/api/backups/schedule", "{}", 400)
	set("day", "14", 204) // unchanged: nothing written
	f.advance(freshProof)
	set("week", "30", 428)
	if f.store.currentBackups() != defaultBackups {
		t.Fatal("changed without the phone")
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	set("week", "30", 204)
	v := backupsOf(t, f.alice)
	if f.store.currentBackups() != (backupSettings{Every: "week", Keep: 30}) || v.Every != "week" || v.Keep != 30 || v.Next == "" {
		t.Fatalf("after the change: %+v", v)
	}
	set("off", "30", 204)
	if v := backupsOf(t, f.alice); v.Every != "off" || v.Next != "" {
		t.Fatalf("off: %+v", v)
	}
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backups-changed": true}})
	alice := mustLookup(t, f.store, "alice").ID
	if len(found) != 2 || found[0].Detail["every"] != "off" || found[1].Detail["every"] != "week" || found[1].Detail["keep"] != "30" || found[0].Actor != alice {
		t.Fatalf("recorded %+v", found)
	}
}

// The schedule's record is checked like every record: a backup carries it,
// and a changed one reads as the default and stops a backup.
func TestTheBackupScheduleIsCheckedLikeEveryRecord(t *testing.T) {
	f := adminFixture(t)
	f.alice.expect("POST", "/api/backups/schedule", inputJSON(map[string]string{"every": "week", "keep": "7"}), 204)
	verify := func() error {
		return f.store.view(func(tx *bolt.Tx) error { _, e := f.store.verifyAll(tx); return e })
	}
	if e := verify(); e != nil {
		t.Fatalf("a store with the schedule does not verify: %v", e)
	}
	var sealed []byte
	_ = f.store.view(func(tx *bolt.Tx) error {
		sealed = append([]byte{}, tx.Bucket(installationBucket).Get(backupsKey)...)
		return nil
	})
	sealed[len(sealed)/2] ^= 1
	if f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Put(backupsKey, sealed) }) != nil {
		t.Fatal("fixture write failed")
	}
	if verify() == nil || f.store.currentBackups() != defaultBackups {
		t.Fatal("a changed schedule verified, or did not read as the default")
	}
	if _, e := f.store.makeCopy(f.now); e != whyStore+"-setting" {
		t.Fatalf("a store that does not verify was copied: %v", e)
	}
}

// Downloading a copy needs a fresh factor, is limited, and is recorded before
// a byte is sent. Nothing but a copy in the folder can be downloaded.
func TestDownloadingACopyNeedsAFreshFactorAndIsRecordedFirst(t *testing.T) {
	f := adminFixture(t)
	backUpNow(t, f, 202)
	name := backupsOf(t, f.alice).Copies[0].Name
	want, e := os.ReadFile(filepath.Join(f.store.backupPath(), name)) // #nosec G304 -- the fixture's own copy
	if e != nil {
		t.Fatal(e)
	}
	f.alice.expect("GET", downloadPath(name), "", 404)
	f.advance(freshProof)
	f.alice.expect("POST", downloadPath(name), "{}", 428)
	if len(entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-downloaded": true}})) != 0 {
		t.Fatal("a refused download is recorded")
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	w := f.alice.expect("POST", downloadPath(name), "{}", 200)
	if !bytes.Equal(w.Body.Bytes(), want) || w.Header().Get("Content-Type") != "application/octet-stream" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="`+name+`"` || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the download: %d bytes, headers %v", w.Body.Len(), w.Header())
	}
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-downloaded": true}})
	if len(found) != 1 || found[0].Actor != mustLookup(t, f.store, "alice").ID || found[0].Detail["copy"] != name {
		t.Fatalf("recorded %+v", found)
	}

	// Only a copy in the folder: no other name, no folder, no link.
	r, e := f.store.backupRoot(false)
	if e != nil {
		t.Fatal(e)
	}
	folder := "keybash-20200101T000000Z.backup"
	if r.Mkdir(folder, 0700) != nil {
		t.Fatal("fixture folder failed")
	}
	_ = r.Close()
	bad := []string{"custody.db", "../custody.db", "..", "keybash-20261301T000000Z.backup", "keybash-20200102T000000Z.backup", folder, strings.ToUpper(name), name + ".part"}
	if runtime.GOOS == "linux" {
		link := "keybash-20200103T000000Z.backup"
		if os.Symlink(filepath.Join("..", "custody.db"), filepath.Join(f.store.backupPath(), link)) != nil {
			t.Fatal("fixture link failed")
		}
		bad = append(bad, link)
	}
	for _, other := range bad {
		f.alice.expect("POST", downloadPath(other), "{}", 404)
	}

	// An entry that cannot be written sends nothing.
	f.l.mu.Lock()
	for _, s := range f.l.sessions {
		s.source = strings.Repeat("9", 100)
	}
	f.l.mu.Unlock()
	if w := f.alice.expect("POST", downloadPath(name), "{}", 503); bytes.Contains(w.Body.Bytes(), want[:64]) {
		t.Fatal("an unrecorded download sent the copy")
	}
	if got := len(entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-downloaded": true}})); got != 1 {
		t.Fatalf("%d downloads recorded", got)
	}
}

// Downloading counts against the same limit as every other change.
func TestDownloadingIsLimitedLikeOtherChanges(t *testing.T) {
	f := adminFixture(t)
	backUpNow(t, f, 202)
	name := backupsOf(t, f.alice).Copies[0].Name
	limited := false
	for range userAttempts + 1 {
		if w := f.alice.call("POST", downloadPath(name), "{}"); w.Code == 429 {
			limited = true
			break
		} else if w.Code != 200 {
			t.Fatalf("a download got %d", w.Code)
		}
	}
	if !limited {
		t.Fatal("downloads are not limited")
	}
}

// The folder must be private and not a link (Linux, where Keybash runs).
func TestABackupFolderThatIsNotPrivateIsRefused(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("modes and owners are checked on Linux")
	}
	s, _, dir := bootstrapped(t)
	folder := filepath.Join(dir, backupFolder)
	if os.Mkdir(folder, 0700) != nil || os.Chmod(folder, 0750) != nil {
		t.Fatal("fixture folder failed")
	}
	if _, e := s.makeCopy(time.Now()); e != whyFolder {
		t.Fatalf("a shared folder: %v", e)
	}
	if _, e := s.listCopies(time.Now()); e == nil {
		t.Fatal("a shared folder was listed")
	}
	if os.Remove(folder) != nil || os.Symlink(t.TempDir(), folder) != nil {
		t.Fatal("fixture link failed")
	}
	if _, e := s.makeCopy(time.Now()); e != whyFolder {
		t.Fatalf("a linked folder: %v", e)
	}
}

// A copy has its name only once it is checked and its entry written. What a
// copy cut short leaves is never listed, kept or counted, and a start sweeps
// it, and nothing else.
func TestACopyIsNamedOnlyOnceCheckedAndRecorded(t *testing.T) {
	f := adminFixture(t)
	var partial string
	var during []backupCopy
	f.store.backupWritten = func(r *os.Root, name string) {
		partial = name
		during, _ = readCopies(r, f.now)
	}
	// Just before its entry is written, it has no copy's name yet either.
	var recording []backupCopy
	f.store.backupRecording = func() { recording, _ = f.store.listCopies(f.now) }
	backUpNow(t, f, 202)
	f.store.backupWritten, f.store.backupRecording = nil, nil
	if !partialPattern.MatchString(partial) || copyPattern.MatchString(partial) || len(during) != 0 || len(recording) != 0 {
		t.Fatalf("while it was checked: %q, listed %+v, then %+v", partial, during, recording)
	}
	if names := folderNames(t, f.store); len(names) != 1 || !copyPattern.MatchString(names[0]) {
		t.Fatalf("after a copy the folder holds %v", names)
	}
	r, e := f.store.backupRoot(false)
	if e != nil {
		t.Fatal(e)
	}
	left := ".keybash-partial-" + strings.Repeat("a", 32)
	others := []string{".keybash-partial-x", ".keybash-partial-" + strings.Repeat("g", 32), "notes.txt"}
	for _, name := range append([]string{left}, others...) {
		if r.WriteFile(name, []byte("cut short"), 0600) != nil {
			t.Fatal("fixture write failed")
		}
	}
	_ = r.Close()
	if copies, e := f.store.listCopies(f.now); e != nil || len(copies) != 1 {
		t.Fatalf("a copy cut short was listed: %+v", copies)
	}
	// Keeping one, the next copy replaces the one copy, not the one cut short.
	at := f.now.Add(time.Hour)
	made, e := f.store.backupOnce(at, 1, activityEntry{Time: at.Unix(), Kind: "backup-made"})
	if e != nil {
		t.Fatal(e)
	}
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}})
	if len(found) != 2 || found[0].Detail["replaces"] != "1" {
		t.Fatalf("recorded %+v", found)
	}
	again, e := NewPersistent("https://127.0.0.1:8443", f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	names := strings.Join(folderNames(t, f.store), " ")
	if strings.Contains(names, left) || !strings.Contains(names, made.Name) {
		t.Fatalf("after a start the folder holds %s", names)
	}
	for _, name := range others {
		if !strings.Contains(names, name) {
			t.Fatalf("%s was swept", name)
		}
	}
}

// A copy named after now (the clock once ran ahead) does not hold the schedule
// back: the next is due as if it were not there.
func TestACopyFromTheFutureDoesNotHoldTheScheduleBack(t *testing.T) {
	f := adminFixture(t)
	r, e := f.store.backupRoot(true)
	if e != nil || r.WriteFile(copyName(f.now.Add(30*24*time.Hour)), []byte("from the future"), 0600) != nil {
		t.Fatal("fixture copy failed")
	}
	_ = r.Close()
	f.l.mu.Lock()
	f.l.planBackupLocked(f.store.newestCopy(f.now))
	next := f.l.backup.next
	f.l.mu.Unlock()
	if next.Before(f.now.Add(backupFirstMin)) || !next.Before(f.now.Add(backupFirstMax)) {
		t.Fatalf("the next copy is planned for %v", next)
	}
}

// A large copy downloads whole over a slow link: the server's short write
// limit for an answer is lifted for it, sized to the copy.
func TestALargeCopyDownloadsWholeOverASlowLink(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	f := adminFixtureAt(t, "https://"+server.Listener.Addr().String())
	server.Config.Handler = f.l
	server.Config.WriteTimeout = 300 * time.Millisecond
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	// A large file with a copy's name: a download sends its bytes as they are.
	name := copyName(f.now.Add(-time.Hour))
	big := make([]byte, 24<<20)
	if _, e := rand.Read(big); e != nil {
		t.Fatal(e)
	}
	r, e := f.store.backupRoot(true)
	if e != nil || r.WriteFile(name, big, 0600) != nil {
		t.Fatal("fixture copy failed")
	}
	_ = r.Close()
	request, e := http.NewRequest("POST", server.URL+downloadPath(name), strings.NewReader("{}"))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Origin", f.l.origin)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Keybash-Request", "1")
	request.Header.Set("X-Keybash-CSRF", f.alice.csrf)
	showPageKey(request, f.alice.page)
	request.AddCookie(f.alice.cookie)
	response, e := server.Client().Do(request)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("download: %d", response.StatusCode)
	}
	// Read at about 12 MB a second, 256 KiB at a time: two seconds for the
	// whole copy, past the server's 300 ms.
	var got bytes.Buffer
	part := make([]byte, 256<<10)
	for {
		n, e := io.ReadFull(response.Body, part)
		got.Write(part[:n])
		if e != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !bytes.Equal(got.Bytes(), big) {
		t.Fatalf("the download was cut at %d of %d bytes", got.Len(), len(big))
	}
	if downloadTime(int64(len(big))) != time.Minute+192*time.Second || downloadTime(MaxBackupFile) > 20*time.Minute || downloadTime(0) != time.Minute {
		t.Fatal("the download's limit is not sized to the copy")
	}
}
