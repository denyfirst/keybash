package identity

import (
	"encoding/binary"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/denyfirst/keybash/web"
	bolt "go.etcd.io/bbolt"
)

func activityStore(t *testing.T) (*Store, string) {
	t.Helper()
	store, _, _ := bootstrapped(t)
	alice := mustLookup(t, store, "alice")
	return store, alice.ID
}

func entries(t *testing.T, s *Store, filter activityFilter) []activityEntry {
	t.Helper()
	var all []activityEntry
	for before := uint64(0); ; {
		page, more, e := s.readActivity(before, 50, filter)
		if e != nil {
			t.Fatal("the record did not read")
		}
		all = append(all, page...)
		if more == 0 {
			return all
		}
		before = more
	}
}

func check(t *testing.T, s *Store) activityCheck {
	t.Helper()
	var c activityCheck
	if s.view(func(tx *bolt.Tx) error { c = s.checkActivity(tx); return nil }) != nil {
		t.Fatal("the store did not read")
	}
	return c
}

// Entries chain one to the next across blocks, read back newest first in
// pages, and filter by person, server and kind.
func TestActivityChainsAcrossBlocksAndReadsBack(t *testing.T) {
	s, alice := activityStore(t)
	now := time.Now()
	server := strings.Repeat("a", 32)
	for i := range 300 {
		e := activityEntry{Kind: "signed-in", Actor: alice, Source: "10.0.0." + strconv.Itoa(i%250), Detail: map[string]string{"factor": "phone"}}
		if i%3 == 0 {
			e = activityEntry{Kind: "server-renamed", Actor: alice, Server: server, ServerName: "Build " + strconv.Itoa(i), Detail: map[string]string{"to": "New " + strconv.Itoa(i)}}
		}
		if s.record(now, e) != nil {
			t.Fatalf("entry %d was refused", i)
		}
	}
	var blocks int
	_ = s.view(func(tx *bolt.Tx) error { blocks = tx.Bucket(recordMain.bucket).Stats().KeyN; return nil })
	if blocks < 2 {
		t.Fatalf("300 entries made %d block(s)", blocks)
	}
	if c := check(t, s); c.Broken || c.Entries != 300 {
		t.Fatalf("check = %+v", c)
	}
	all := entries(t, s, activityFilter{})
	if len(all) != 300 || all[0].Seq != 300 || all[299].Seq != 1 {
		t.Fatalf("read %d entries, first %d, last %d", len(all), all[0].Seq, all[len(all)-1].Seq)
	}
	if all[0].ActorName != "alice" || all[0].MAC != nil {
		t.Fatalf("an entry reads as %+v", all[0])
	}
	if renamed := entries(t, s, activityFilter{Server: server}); len(renamed) != 100 {
		t.Fatalf("the server filter found %d", len(renamed))
	}
	if signed := entries(t, s, activityFilter{Kinds: map[string]bool{"signed-in": true}}); len(signed) != 200 {
		t.Fatalf("the kind filter found %d", len(signed))
	}
	if none := entries(t, s, activityFilter{Person: strings.Repeat("b", 32)}); len(none) != 0 {
		t.Fatalf("another person's filter found %d", len(none))
	}
}

// What the record does not know is refused, and leaves the record as it was.
func TestActivityRefusesWhatItDoesNotKnow(t *testing.T) {
	s, alice := activityStore(t)
	now := time.Now()
	if s.record(now, activityEntry{Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": "phone"}}) != nil {
		t.Fatal("a valid entry was refused")
	}
	for name, e := range map[string]activityEntry{
		"unknown kind":   {Kind: "anything", Actor: alice},
		"foreign detail": {Kind: "signed-in", Actor: alice, Detail: map[string]string{"password": "x"}},
		"empty detail":   {Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": ""}},
		"long detail":    {Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": strings.Repeat("x", 257)}},
		"long path":      {Kind: "file-deleted", Actor: alice, Detail: map[string]string{"path": "/" + strings.Repeat("x", 4096)}},
		"bad ID":         {Kind: "server-removed", Actor: alice, Server: "../../etc"},
		"not text":       {Kind: "server-removed", Actor: alice, ServerName: "\xff"},
		"long source":    {Kind: "signed-in", Actor: alice, Source: strings.Repeat("1", 65)},
	} {
		if s.record(now, e) == nil {
			t.Errorf("%s was written", name)
		}
	}
	if c := check(t, s); c.Broken || c.Entries != 1 {
		t.Fatalf("after refusals: %+v", c)
	}
}

// A path too long to keep once escaped is shortened on a whole character and
// marked cut, so its operation is still recorded; nothing else is cut.
func TestActivityFitsLongPaths(t *testing.T) {
	s, alice := activityStore(t)
	now := time.Now()
	controls := "/" + strings.Repeat("\x01", 2000) + strings.Repeat("é", 1000) + "/which.txt"
	markup := "/srv/" + strings.Repeat("<&>", 1358) + "/customers.sql"
	if s.record(now,
		activityEntry{Kind: "renamed", Actor: alice, Detail: map[string]string{"path": controls, "to": markup, "outcome": "done"}},
		activityEntry{Kind: "file-downloaded", Actor: alice, Detail: map[string]string{"path": markup, "size": "1", "outcome": "done"}},
		activityEntry{Kind: "file-deleted", Actor: alice, Detail: map[string]string{"path": "/short", "outcome": "done"}},
	) != nil {
		t.Fatal("a long path went unrecorded")
	}
	all := entries(t, s, activityFilter{})
	if len(all) != 3 {
		t.Fatalf("read %d entries", len(all))
	}
	short, download, rename := all[0], all[1], all[2]
	if short.Detail["cut"] != "" || short.Detail["path"] != "/short" {
		t.Fatalf("a short path reads %+v", short.Detail)
	}
	if download.Detail["cut"] != "yes" || rename.Detail["cut"] != "yes" {
		t.Fatal("a shortened path was not marked cut")
	}
	// What goes is the middle: a reader sees where the file is and its name,
	// and as much as there is room for, a rename's two paths alike.
	for _, c := range []struct {
		got, whole, end string
		room            int
	}{{download.Detail["path"], markup, "/customers.sql", 5000}, {rename.Detail["path"], controls, "/which.txt", 1900}, {rename.Detail["to"], markup, "/customers.sql", 1900}} {
		head, tail, cut := strings.Cut(c.got, "…")
		if !cut || !utf8.ValidString(c.got) || !strings.HasPrefix(c.whole, head) || !strings.HasSuffix(c.whole, tail) || !strings.HasSuffix(tail, c.end) || len(head) < 100 {
			t.Fatalf("a shortened path reads %q … %q", c.got[:min(len(c.got), 20)], c.got[max(0, len(c.got)-20):])
		}
		if data, _ := json.Marshal(c.got); len(data) < c.room {
			t.Errorf("%d bytes of a path kept, room for %d", len(data), c.room)
		}
	}
	if c := check(t, s); c.Broken || c.Entries != 3 {
		t.Fatalf("check = %+v", c)
	}
	// Only paths are cut: an entry otherwise too long is still refused.
	if s.record(now, activityEntry{Kind: "server-renamed", Actor: alice, Detail: map[string]string{"to": strings.Repeat("\x01", 4096)}}) == nil {
		t.Fatal("an entry with no path to cut was shortened")
	}
}

// Any change to the file's record outside Keybash shows as a break: a block
// removed from the middle or the end, a block moved, an older copy of a
// block put back.
func TestActivityShowsWhereItWasChanged(t *testing.T) {
	type tamper func(t *testing.T, b *bolt.Bucket, old []byte)
	for name, change := range map[string]tamper{
		"middle block removed": func(t *testing.T, b *bolt.Bucket, _ []byte) { _ = b.Delete(blockKey(2)) },
		"last block removed": func(t *testing.T, b *bolt.Bucket, _ []byte) {
			last, _ := b.Cursor().Last()
			_ = b.Delete(last)
		},
		"block moved": func(t *testing.T, b *bolt.Bucket, _ []byte) {
			data := append([]byte(nil), b.Get(blockKey(1))...)
			_ = b.Put(blockKey(2), data)
		},
		"older copy put back": func(t *testing.T, b *bolt.Bucket, old []byte) {
			last, _ := b.Cursor().Last()
			_ = b.Put(last, old)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, alice := activityStore(t)
			now := time.Now()
			var old []byte
			for i := range 400 {
				if s.record(now, activityEntry{Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": "phone"}}) != nil {
					t.Fatal("entry refused")
				}
				if i == 398 {
					_ = s.view(func(tx *bolt.Tx) error {
						_, v := tx.Bucket(recordMain.bucket).Cursor().Last()
						old = append([]byte(nil), v...)
						return nil
					})
				}
			}
			if c := check(t, s); c.Broken {
				t.Fatal("broken before the change")
			}
			if s.db.Update(func(tx *bolt.Tx) error { change(t, tx.Bucket(recordMain.bucket), old); return nil }) != nil {
				t.Fatal("the change failed")
			}
			if c := check(t, s); !c.Broken {
				t.Fatalf("%s went unnoticed: %+v", name, c)
			}
		})
	}
	// Even resealed with the store's own sealing key, a rewritten entry breaks
	// the chain: its HMAC is keyed apart.
	t.Run("entry rewritten and resealed", func(t *testing.T) {
		s, alice := activityStore(t)
		now := time.Now()
		for range 10 {
			if s.record(now, activityEntry{Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": "phone"}}) != nil {
				t.Fatal("entry refused")
			}
		}
		if s.update(func(tx *bolt.Tx) error {
			b := tx.Bucket(recordMain.bucket)
			block, revision, e := s.readBlock(b, recordMain, 1)
			if e != nil {
				return e
			}
			block.Entries[3].Detail = map[string]string{"factor": "recovery"}
			return s.writeBlock(tx, b, recordMain, 1, revision+1, block)
		}) != nil {
			t.Fatal("the rewrite failed")
		}
		if c := check(t, s); !c.Broken || c.At != 4 {
			t.Fatalf("a rewritten entry went unnoticed: %+v", c)
		}
	})
}

// A part's last block holds its head: it stays, however old it is, and what
// comes next goes into it.
func TestThePartsLastBlockStays(t *testing.T) {
	s, alice := activityStore(t)
	long, now := time.Now().Add(-activityKeep-48*time.Hour), time.Now()
	line := activityEntry{Kind: "command", Actor: alice, Detail: map[string]string{"line": "ls"}}
	for _, at := range []time.Time{long, now} {
		line.Time = at.Unix()
		if s.record(at, line) != nil {
			t.Fatal("entry refused")
		}
	}
	if got := entries(t, s, only("command")); len(got) != 2 || got[1].Time != long.Unix() || len(entries(t, s, only("record-trimmed"))) != 0 || check(t, s).Broken {
		t.Fatalf("%d entries are left: %+v", len(got), got)
	}
}

// Old entries leave by age and by size, whole blocks at a time, with an
// entry that says how many and up to when; the chain still holds.
func TestActivityTrimsByAgeAndSize(t *testing.T) {
	s, alice := activityStore(t)
	program := runBy(s)
	long := time.Now().Add(-400 * 24 * time.Hour)
	for range 200 {
		if s.record(long, activityEntry{Time: long.Unix(), Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": "phone"}}) != nil {
			t.Fatal("entry refused")
		}
	}
	now := time.Now()
	for range 2 { // once the clock has kept its time for a day
		if s.record(now, activityEntry{Kind: "signed-out", Actor: alice, Detail: map[string]string{"why": "signed-out"}}) != nil {
			t.Fatal("entry refused")
		}
		now, program.d = now.Add(ageEvery), program.d+ageEvery
	}
	trimmed := entries(t, s, activityFilter{Kinds: map[string]bool{"record-trimmed": true}})
	if len(trimmed) != 1 || trimmed[0].Detail["count"] == "" || trimmed[0].Detail["until"] != strconv.FormatInt(long.Unix(), 10) {
		t.Fatalf("trimmed = %+v", trimmed)
	}
	if c := check(t, s); c.Broken {
		t.Fatalf("the chain broke when old entries left: %+v", c)
	}

	lowerBlocks(t, recordMain, 2)
	for range 600 {
		if s.record(now, activityEntry{Kind: "signed-out", Actor: alice, Detail: map[string]string{"why": "signed-out"}}) != nil {
			t.Fatal("entry refused")
		}
	}
	var blocks int
	_ = s.view(func(tx *bolt.Tx) error { blocks = tx.Bucket(recordMain.bucket).Stats().KeyN; return nil })
	if blocks > 3 {
		t.Fatalf("the record holds %d blocks over its limit", blocks)
	}
	if c := check(t, s); c.Broken {
		t.Fatalf("the chain broke when the record was full: %+v", c)
	}
	var first uint64
	_ = s.view(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(recordMain.bucket).Cursor().First()
		first = binary.BigEndian.Uint64(k)
		return nil
	})
	if first < 2 {
		t.Fatal("no old block left the full record")
	}
}

// An entry that cannot be written takes its change with it.
func TestActivityAndItsChangeGoTogether(t *testing.T) {
	s, alice := activityStore(t)
	now := time.Now()
	before, _ := s.lookup("alice")
	e := s.update(func(tx *bolt.Tx) error {
		a, err := s.readAccount(tx, alice)
		if err != nil {
			return err
		}
		a.Revision++
		if err = s.saveAccount(tx, a); err != nil {
			return err
		}
		return s.appendActivity(tx, now, activityEntry{Kind: "unknown", Actor: alice})
	})
	after, _ := s.lookup("alice")
	if e == nil || after.Revision != before.Revision {
		t.Fatal("a change kept going without its entry")
	}
	if c := check(t, s); c.Entries != 0 {
		t.Fatalf("a refused entry is in the record: %+v", c)
	}
}

// A backup carries the record sealed; a restore keeps it whole, adds that it
// was restored, and the chain still holds.
func TestActivityTravelsInBackups(t *testing.T) {
	s, key, _ := bootstrapped(t)
	alice := mustLookup(t, s, "alice")
	now := time.Now()
	for i := range 120 {
		if s.record(now, activityEntry{Kind: "file-downloaded", Actor: alice.ID, Detail: map[string]string{"path": "/srv/secret-canary-" + strconv.Itoa(i), "outcome": "done"}}) != nil {
			t.Fatal("entry refused")
		}
	}
	data := backupOf(t, s, now)
	if strings.Contains(string(data), "secret-canary") {
		t.Fatal("the backup carries the record in plaintext")
	}
	restored, _, summary, e := restoreStore(emptyDataDir(t), key, data, now)
	if e != nil {
		t.Fatal("a backup with a record was not restored")
	}
	defer restored.Close()
	if summary.ActivityEntries != 120 || summary.ActivityBroken {
		t.Fatalf("the backup's summary: %+v", summary)
	}
	all := entries(t, restored, activityFilter{})
	if len(all) != 121 || all[0].Kind != "restored" || all[120].Detail["path"] != "/srv/secret-canary-0" {
		t.Fatalf("after the restore the record holds %d entries, newest %q", len(all), all[0].Kind)
	}
	if c := check(t, restored); c.Broken {
		t.Fatalf("the restored chain broke: %+v", c)
	}
}

// The Activity page refuses a whole page that holds an entry it does not
// expect, so it must take every entry the record can hold: as many details
// as the kind with the most, and every key the record allows.
func TestThePageTakesEveryEntryTheRecordHolds(t *testing.T) {
	module, e := web.Assets.ReadFile("custody.mjs")
	if e != nil {
		t.Fatal("custody.mjs is not embedded")
	}
	limits := regexp.MustCompile(`Object\.entries\(e\.detail\)\.length <= (\d+) &&\s+Object\.entries\(e\.detail\)\.every\(\(\[key, value\]\) => typeof key === 'string' && key\.length <= (\d+) &&`).FindStringSubmatch(string(module))
	if limits == nil {
		t.Fatal("the page's detail limits are not where this test looks")
	}
	most, e1 := strconv.Atoi(limits[1])
	keyLimit, e2 := strconv.Atoi(limits[2])
	if e1 != nil || e2 != nil {
		t.Fatal("the page's detail limits are not numbers")
	}
	for kind, keys := range activityKinds {
		if len(keys) > most {
			t.Errorf("%s carries %d details; the page takes %d", kind, len(keys), most)
		}
		for _, key := range keys {
			if len(key) > keyLimit {
				t.Errorf("%s's detail %q is longer than the page takes", kind, key)
			}
		}
	}
}
