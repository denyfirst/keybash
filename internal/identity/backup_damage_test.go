package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// flipBit damages one record as a failing disk does: one bit in its middle.
func flipBit(t *testing.T, db *bolt.DB, bucket, key []byte) {
	t.Helper()
	if e := db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b == nil || b.Get(key) == nil {
			return errRefused
		}
		worse := bytes.Clone(b.Get(key))
		worse[len(worse)/2] ^= 1
		return b.Put(key, worse)
	}); e != nil {
		t.Fatal("the fixture record is not there")
	}
}

// firstKey is the first key of a bucket.
func firstKey(t *testing.T, s *Store, bucket []byte) []byte {
	t.Helper()
	var key []byte
	_ = s.view(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bucket); b != nil {
			k, _ := b.Cursor().First()
			key = bytes.Clone(k)
		}
		return nil
	})
	if key == nil {
		t.Fatalf("the fixture has nothing in %s", bucket)
	}
	return key
}

// Whoever becomes an administrator on the console, or as the only account
// there is, is no approver any more: they leave every account's approvers, as
// on the Users page. Left there, they refused every backup.
func TestWhoIsMadeAnAdministratorLeavesTheApprovers(t *testing.T) {
	x := newAcrossFixture(t)
	_, c := x.person("carol", roleApprover)
	_, d := x.person("dave", roleApprover)
	account := x.make("password", "deploy", "one-password", []string{x.one}, x.b.ID)
	for _, id := range []string{c.ID, d.ID} {
		x.call(x.alice, "POST", "/api/servers/"+x.one+"/accounts/"+account+"/approver-grant", inputJSON(map[string]string{"person": id}), 204)
	}
	copied := func(when string) {
		t.Helper()
		if _, e := x.store.Backup(&bytes.Buffer{}, x.now); e != nil {
			t.Fatalf("%s: no backup: %v", when, e)
		}
	}
	copied("before")
	// A new password alone changes no role, and takes nobody off.
	if _, e := x.store.RecoverAccount("carol", bobPassword, false, false); e != nil {
		t.Fatal(e)
	}
	if got := x.account(account).Approvers; len(got) != 2 {
		t.Fatalf("a new password left %d approvers", len(got))
	}
	if _, e := x.store.RecoverAccount("carol", bobPassword, false, true); e != nil {
		t.Fatal(e)
	}
	if got := x.account(account).Approvers; mustLookup(t, x.store, "carol").Role != roleAdmin || !slices.Equal(got, []string{d.ID}) {
		t.Fatalf("after the console made carol an administrator: approvers %v", got)
	}
	copied("after the console")

	// The only account of a store is made its administrator at a start.
	s, _, _ := bootstrapped(t)
	alice := mustLookup(t, s, "alice")
	server, e := s.addServer(alice.ID, "Web", "10.20.0.7", 22, hostKeyFixture(t).Marshal(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	id, e := s.addServerAccount(alice.ID, []string{server}, "password", "deploy", "synthetic", nil, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e := s.update(func(tx *bolt.Tx) error {
		alice.Role = roleApprover
		alice.Revision++
		if e := s.saveAccount(tx, alice); e != nil {
			return e
		}
		a, revision, e := s.serverAccount(tx, id)
		if e != nil {
			return e
		}
		a.Approvers = []string{alice.ID}
		return s.putServerAccount(tx, a, revision)
	}); e != nil {
		t.Fatal(e)
	}
	if s.adoptSoleAdmin() != nil || mustLookup(t, s, "alice").Role != roleAdmin {
		t.Fatal("the only account was not made an administrator")
	}
	if _, e := s.Backup(&bytes.Buffer{}, time.Now()); e != nil {
		t.Fatalf("after a start: no backup: %v", e)
	}
}

// One flipped bit in a record of each kind: what Keybash goes on without does
// not stop a backup, and for the rest the refusal says which kind it was, to
// the backup and to a start that is refused.
func TestADamagedRecordIsPassedOrNamed(t *testing.T) {
	s, key, dir := bootstrapped(t)
	now := time.Now()
	alice := mustLookup(t, s, "alice")
	if _, e := s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal(e)
	}
	bob := mustLookup(t, s, "bob")
	folder, e := s.addServer(alice.ID, "One", "10.20.0.7", 22, hostKeyFixture(t).Marshal(), now)
	if e != nil {
		t.Fatal(e)
	}
	account, e := s.addServerAccount(alice.ID, []string{folder}, "password", "deploy", "synthetic", []string{alice.ID}, now)
	if e != nil {
		t.Fatal(e)
	}
	if s.changePreferences(alice.ID, func(p *preferences) { p.Theme = "dark" }) != nil ||
		s.setBackups(backupSettings{Every: "week", Keep: 7}, activityEntry{Kind: "backups-changed", Actor: alice.ID}) != nil {
		t.Fatal("no look or schedule")
	}
	request, asked := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if e := s.update(func(tx *bolt.Tx) error {
		if e := s.putRequest(tx, accessRequest{ID: request, Account: account, Person: bob.ID, Seconds: 3600, Reason: "a synthetic reason", Asked: now.Unix(), State: "waiting"}, 0); e != nil {
			return e
		}
		b, e := tx.CreateBucketIfNotExists(filesAskedBucket)
		if e != nil {
			return e
		}
		return b.Put([]byte(asked), []byte("a record of a file operation"))
	}); e != nil {
		t.Fatal(e)
	}
	records := []struct {
		name        string
		bucket, key []byte
		says        DamagedRecord // "" when a backup is made all the same
		opens       bool          // the database opens
		starts      bool          // the gateway starts
	}{
		{"nothing", nil, nil, "", true, true},
		{"the state", metaBucket, metaKey, damagedState, false, false},
		{"a person", accountBucket, []byte(bob.ID), damagedPerson, true, false},
		{"a username", nameBucket, s.nameIndex("bob"), damagedName, true, true},
		{"a server", serverBucket, []byte(folder), damagedServer, false, false},
		{"a server account", serverAccountBucket, []byte(account), damagedAccount, true, true},
		{"a request", requestBucket, []byte(request), damagedRequest, true, true},
		{"a setting", installationBucket, backupsKey, damagedSetting, true, true},
		{"a look", preferenceBucket, preferenceKey(alice.ID), "", true, true},
		{"a block", recordMain.bucket, firstKey(t, s, recordMain.bucket), "", true, true},
	}
	// The operation asked for does not read as it stands: it is named, and
	// then taken away for the others.
	if _, e := s.Backup(&bytes.Buffer{}, now); e != error(damagedFiles) {
		t.Fatalf("a file operation that does not read: %v", e)
	}
	if s.update(func(tx *bolt.Tx) error { return tx.DeleteBucket(filesAskedBucket) }) != nil {
		t.Fatal("fixture")
	}
	// What is damaged while the database is open is named by the next copy.
	// The same bit flipped again mends it.
	flipBit(t, s.db, metaBucket, metaKey)
	if _, e := s.Backup(&bytes.Buffer{}, now); e != error(damagedState) {
		t.Fatalf("a state that went bad: %v", e)
	}
	flipBit(t, s.db, metaBucket, metaKey)
	// A username that names nobody is one that does not read.
	nobodys := s.nameIndex("nobody")
	if s.update(func(tx *bolt.Tx) error { return tx.Bucket(nameBucket).Put(nobodys, []byte(strings.Repeat("d", 32))) }) != nil {
		t.Fatal("fixture")
	}
	if _, e := s.Backup(&bytes.Buffer{}, now); e != error(damagedName) {
		t.Fatalf("a username that names nobody: %v", e)
	}
	if s.update(func(tx *bolt.Tx) error { return tx.Bucket(nameBucket).Delete(nobodys) }) != nil {
		t.Fatal("fixture")
	}
	if _, e := s.Backup(&bytes.Buffer{}, now); e != nil || s.Close() != nil {
		t.Fatalf("the fixture is not whole: %v", e)
	}
	whole, e := os.ReadFile(filepath.Join(dir, "custody.db"))
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range records {
		t.Run(strings.ReplaceAll(r.name, " ", "-"), func(t *testing.T) {
			dir := emptyDataDir(t)
			path := filepath.Join(dir, "custody.db")
			if os.WriteFile(path, whole, 0600) != nil {
				t.Fatal("fixture copy failed")
			}
			if r.bucket != nil {
				db, e := bolt.Open(path, 0600, nil)
				if e != nil {
					t.Fatal(e)
				}
				flipBit(t, db, r.bucket, r.key)
				_ = db.Close()
			}
			named := func(what string, e error) {
				t.Helper()
				var damaged DamagedRecord
				if !errors.As(e, &damaged) || damaged != r.says || !errors.Is(e, errRefused) || strings.Contains(damaged.Sentence(), "could not be read whole") {
					t.Fatalf("%s refused with %v, want %q", what, e, r.says)
				}
			}
			s, e := openStore(dir, key)
			if (e == nil) != r.opens {
				t.Fatalf("the database opens: %v", e)
			}
			if e != nil {
				named("the database", e)
				return
			}
			defer s.Close()
			var out bytes.Buffer
			_, e = s.Backup(&out, now)
			made, ce := s.makeCopy(now)
			if r.says != "" {
				named("a backup", e)
				if ce != whyStore+"-"+backupWhy(r.says) || out.Len() != 0 {
					t.Fatalf("a copy on this server refused with %v", ce)
				}
			} else if e != nil || ce != nil || made.Size == 0 {
				t.Fatalf("no backup: %v, %v", e, ce)
			}
			l, e := NewPersistent("https://127.0.0.1:8443", s)
			if (e == nil) != r.starts {
				t.Fatalf("the gateway starts: %v", e)
			}
			if e != nil {
				named("a start", e)
				return
			}
			_ = l.Close()
		})
	}
}

// A block of the activity record that does not read goes into a copy as it is,
// and the copy says so: to the page, to Activity and to the command. It
// restores to the same record with the same gap, which the check still shows.
func TestADamagedBlockGoesIntoTheCopy(t *testing.T) {
	f := adminFixture(t)
	long := strings.Repeat("x", 3000)
	for range 60 {
		if f.store.record(f.now, activityEntry{Time: f.now.Unix(), Kind: "file-uploaded", Detail: map[string]string{"path": "/" + long}}) != nil {
			t.Fatal("fixture entry failed")
		}
	}
	bucket := partOf(activityEntry{Kind: "file-uploaded"}).bucket
	first := firstKey(t, f.store, bucket)
	flipBit(t, f.store.db, bucket, first)
	kept := func(s *Store) (n int) {
		_ = s.view(func(tx *bolt.Tx) error { n = tx.Bucket(bucket).Stats().KeyN; return nil })
		return n
	}
	if kept(f.store) < 3 {
		t.Fatal("the fixture's record is too short")
	}
	var out bytes.Buffer
	summary, e := f.store.Backup(&out, f.now)
	if e != nil || summary.DamagedBlocks != 1 || summary.DamagedLooks != 0 || !summary.ActivityBroken {
		t.Fatalf("the backup: %+v, %v", summary, e)
	}
	backUpNow(t, f, 202)
	v := backupsOf(t, f.alice)
	if v.Outcome != "made" || v.Blocks != 1 || v.Looks != 0 || len(v.Copies) != 1 || backupFailedOf(t, f.alice) {
		t.Fatalf("the page: %+v", v)
	}
	found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}})
	if len(found) != 1 || found[0].Detail["blocks"] != "1" || found[0].Detail["looks"] != "" {
		t.Fatalf("recorded %+v", found)
	}

	key := f.key
	restored, _, back, e := restoreStore(emptyDataDir(t), key, out.Bytes(), f.now)
	if e != nil || back.DamagedBlocks != 1 || !back.ActivityBroken || back.Accounts != summary.Accounts {
		t.Fatalf("the restore: %+v, %v", back, e)
	}
	defer restored.Close()
	var was, is []byte
	_ = f.store.view(func(tx *bolt.Tx) error { was = bytes.Clone(tx.Bucket(bucket).Get(first)); return nil })
	_ = restored.view(func(tx *bolt.Tx) error { is = bytes.Clone(tx.Bucket(bucket).Get(first)); return nil })
	if len(was) == 0 || !bytes.Equal(was, is) || kept(restored) < 3 {
		t.Fatal("the block did not come back as it was")
	}
	if restored.record(f.now, activityEntry{Time: f.now.Unix(), Kind: "file-uploaded", Detail: map[string]string{"path": "/after"}}) != nil {
		t.Fatal("the restored record takes no entry")
	}
	if got := entries(t, restored, activityFilter{Kinds: map[string]bool{"file-uploaded": true}}); len(got) < 10 || got[0].Detail["path"] != "/after" {
		t.Fatalf("%d entries read after the restore", len(got))
	}

	// The next copy fails: nothing is said of what the one before went past.
	_, bob := f.person("bob", roleUser)
	flipBit(t, f.store.db, accountBucket, []byte(bob.ID))
	f.advance(backupEvery)
	backUpNow(t, f, 202)
	if v = backupsOf(t, f.alice); v.Outcome != "store-person" || v.Blocks != 0 || v.Looks != 0 {
		t.Fatalf("after a copy that failed: %+v", v)
	}
}

// How somebody's pages look is worth no backup: a look that does not read is
// left out, and the next choice takes its place.
func TestADamagedLookIsLeftOut(t *testing.T) {
	f := adminFixture(t)
	_, bob := f.person("bob", roleUser)
	alice := mustLookup(t, f.store, "alice")
	for _, id := range []string{alice.ID, bob.ID} {
		if f.store.setPreferences(id, preferences{Theme: "dark", Servers: "list"}) != nil {
			t.Fatal("fixture look failed")
		}
	}
	key := f.key
	before := backupOf(t, f.store, f.now)
	flipBit(t, f.store.db, preferenceBucket, preferenceKey(alice.ID))
	// One that is nobody's, one that is under another's name, and one under
	// what is the key of an account.
	stray := []byte(strings.Repeat("c", 32) + "/" + strings.Repeat("c", 32))
	crossed := []byte(bob.ID + "/" + alice.ID)
	if f.store.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(preferenceBucket)
		sealed := bytes.Clone(b.Get(preferenceKey(bob.ID)))
		return errors.Join(b.Put(stray, sealed), b.Put(crossed, sealed), b.Put([]byte(alice.ID), sealed))
	}) != nil {
		t.Fatal("fixture looks failed")
	}
	var out bytes.Buffer
	summary, e := f.store.Backup(&out, f.now)
	if e != nil || summary.DamagedLooks != 4 || summary.DamagedBlocks != 0 {
		t.Fatalf("the backup: %+v, %v", summary, e)
	}
	_, _, copied := openBackup(t, f.store, out.Bytes())
	inCopy := map[uint8][]string{}
	for _, entry := range copied {
		inCopy[entry.Bucket] = append(inCopy[entry.Bucket], string(entry.Key))
	}
	for _, bucket := range backupBuckets {
		if got := inCopy[bucket.id]; bytes.Equal(bucket.name, preferenceBucket) && !slices.Equal(got, []string{string(preferenceKey(bob.ID))}) ||
			bytes.Equal(bucket.name, accountBucket) && !slices.Contains(got, alice.ID) {
			t.Fatalf("the copy holds in %s: %v", bucket.name, got)
		}
	}
	backUpNow(t, f, 202)
	if v := backupsOf(t, f.alice); v.Outcome != "made" || v.Looks != 4 || v.Blocks != 0 {
		t.Fatalf("the page: %+v", v)
	}
	if found := entries(t, f.store, activityFilter{Kinds: map[string]bool{"backup-made": true}}); len(found) != 1 || found[0].Detail["looks"] != "4" || found[0].Detail["blocks"] != "" {
		t.Fatalf("recorded %+v", found)
	}
	looks := func(s *Store) (keys []string) {
		_ = s.view(func(tx *bolt.Tx) error {
			return tx.Bucket(preferenceBucket).ForEach(func(k, _ []byte) error { keys = append(keys, string(k)); return nil })
		})
		return keys
	}
	dark := preferences{Theme: "dark", Servers: "list"}
	restored, _, back, e := restoreStore(emptyDataDir(t), key, out.Bytes(), f.now)
	if e != nil || back.DamagedLooks != 0 {
		t.Fatalf("the restore: %+v, %v", back, e)
	}
	if got := looks(restored); !slices.Equal(got, []string{string(preferenceKey(bob.ID))}) || restored.preferencesOf(bob.ID) != dark {
		t.Fatalf("the restore holds the looks %v", got)
	}
	_ = restored.Close()
	// A copy that carries one all the same brings it back to nobody.
	header, _, list := openBackup(t, f.store, before)
	for i, entry := range list {
		if string(entry.Key) == string(preferenceKey(alice.ID)) {
			list[i].Value = append(bytes.Clone(entry.Value[:len(entry.Value)-1]), entry.Value[len(entry.Value)-1]^1)
		}
	}
	restored, _, _, e = restoreStore(emptyDataDir(t), key, sealBackup(t, f.store, header, encodeBody(backupSchema, "keybash", list)), f.now)
	if e != nil {
		t.Fatalf("a copy with a look that does not read: %v", e)
	}
	if got := looks(restored); !slices.Equal(got, []string{string(preferenceKey(bob.ID))}) {
		t.Fatalf("that restore holds the looks %v", got)
	}
	_ = restored.Close()
	// Alice's pages look as Keybash's own until she chooses again.
	if got := f.store.preferencesOf(alice.ID); got != (preferences{}) {
		t.Fatalf("a look that does not read is %+v", got)
	}
	f.alice.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 204)
	if got := f.store.preferencesOf(alice.ID); got != (preferences{Theme: "light"}) {
		t.Fatalf("after a new choice: %+v", got)
	}
	// Nobody who is not there gets one.
	if f.store.setPreferences(strings.Repeat("c", 32), dark) == nil {
		t.Fatal("a look for nobody was saved")
	}
}

// The clock was ahead while a copy was made. The next one is due soon after it
// is put right, not after as long as it was ahead, whether Keybash went on
// running or was started again.
func TestAClockThatWasAheadStopsNoCopies(t *testing.T) {
	f := adminFixture(t)
	tick := func() bool {
		f.l.mu.Lock()
		f.l.scheduledBackupLocked()
		started := f.l.backup.making
		f.l.mu.Unlock()
		backupsSettled(t, f.l)
		return started
	}
	next := func() time.Duration {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		return f.l.backup.next.Sub(f.now)
	}
	right := f.now
	f.advance(180 * 24 * time.Hour)
	f.l.mu.Lock()
	f.l.startBackupLocked(nil)
	f.l.mu.Unlock()
	backupsSettled(t, f.l)
	if in := next(); in > 24*time.Hour || in < 24*time.Hour-time.Second {
		t.Fatalf("the next copy is due in %v", in)
	}
	f.l.mu.Lock()
	f.now = right
	f.l.mu.Unlock()
	if tick() || next() < backupFirstMin || next() >= backupFirstMax {
		t.Fatalf("once the clock is right, the next copy is due in %v", next())
	}
	f.advance(next())
	if !tick() {
		t.Fatal("no copy was made when it was due")
	}
	copies, e := f.store.listCopies(f.now)
	if e != nil || len(copies) != 2 || copies[0].Ahead || !copies[1].Ahead || copies[0].Name != copyName(f.now) {
		t.Fatalf("the copies are %+v", copies)
	}
	// Alice's sign-in ended long ago: what the page is told is asked here.
	if v := f.store.withCopies(backupsView{}, f.now); len(v.Copies) != 2 || v.Copies[0].Ahead || !v.Copies[1].Ahead {
		t.Fatalf("the page is told %+v", v.Copies)
	}
	if in := next(); in > 24*time.Hour || in < 24*time.Hour-time.Second {
		t.Fatalf("then the next copy is due in %v", in)
	}
	// A start counts from the copy whose time is known, or from none.
	plan := func() time.Duration {
		f.l.mu.Lock()
		f.l.planBackupLocked(f.store.newestCopy(f.now))
		f.l.mu.Unlock()
		return next()
	}
	f.advance(5 * time.Hour)
	if in := plan(); in > 19*time.Hour || in < 19*time.Hour-time.Second {
		t.Fatalf("a start with a copy of five hours plans the next in %v", in)
	}
	if f.store.removeCopy(copies[0].Name) != nil {
		t.Fatal("fixture remove failed")
	}
	if in := plan(); in < backupFirstMin || in >= backupFirstMax {
		t.Fatalf("a start with only a copy named after now plans the next in %v", in)
	}
}

// A machine that starts without the time plans a copy that is not due. Once
// the clock is right the newest copy counts again, and none is made.
func TestACopyThatIsNotDueAfterAllIsNotMade(t *testing.T) {
	f := adminFixture(t)
	if _, e := f.store.makeCopy(f.now.Add(-time.Hour)); e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		name, every string
		due         bool
	}{{"day", "day", false}, {"week", "week", false}} {
		f.l.mu.Lock()
		f.l.backup.settings.Every = c.every
		f.l.backup.next = f.now
		f.l.scheduledBackupLocked()
		f.l.mu.Unlock()
		backupsSettled(t, f.l)
		copies, _ := f.store.listCopies(f.now)
		f.l.mu.Lock()
		in := f.l.backup.next.Sub(f.now)
		f.l.mu.Unlock()
		if want := backupInterval(c.every) - time.Hour; len(copies) != 1 || in > want || in < want-time.Second {
			t.Fatalf("every %s: %d copies, the next in %v", c.every, len(copies), in)
		}
	}
	// An administrator's copy is made whenever they ask.
	backUpNow(t, f, 202)
	if copies, _ := f.store.listCopies(f.now); len(copies) != 2 {
		t.Fatalf("%d copies after Back up now", len(copies))
	}
}

// Copies named after now take no place of one whose time is known: they are
// the first to go.
func TestCopiesFromTheFutureGoFirst(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	const keep = 7
	put := func(at time.Time) {
		t.Helper()
		if _, e := s.backupOnce(at, keep, activityEntry{Time: at.Unix(), Kind: "backup-made"}); e != nil {
			t.Fatal(e)
		}
	}
	ahead := now.Add(30 * 24 * time.Hour)
	for i := range keep {
		put(ahead.Add(time.Duration(i) * time.Minute))
	}
	for day := range 10 {
		at := now.Add(time.Duration(day) * 24 * time.Hour)
		put(at)
		copies, e := s.listCopies(at)
		if e != nil || len(copies) != keep {
			t.Fatalf("day %d: %d copies, %v", day, len(copies), e)
		}
		for i, c := range copies {
			if real := i < min(day+1, keep); c.Ahead == real || real && !c.Made.Equal(at.Add(-time.Duration(i)*24*time.Hour).UTC().Truncate(time.Second)) {
				t.Fatalf("day %d: copy %d is %+v", day, i, c)
			}
		}
	}
}
