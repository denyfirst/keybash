package identity

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
)

// lowerBlocks makes one part of the record small for this test.
func lowerBlocks(t *testing.T, part *activityPart, blocks uint64) {
	t.Helper()
	saved := part.blocks
	part.blocks = blocks
	t.Cleanup(func() { part.blocks = saved })
}

// leaveRoom leaves a person so many bytes of room in part, as of now.
func leaveRoom(t *testing.T, s *Store, actor string, part *activityPart, left float64, now time.Time) {
	t.Helper()
	s.writing.Lock()
	defer s.writing.Unlock()
	if s.rooms == nil {
		s.rooms = map[roomKey]*personRoom{}
	}
	s.rooms[roomKey{actor, part}] = &personRoom{left: left, at: now}
}

func blocksOf(t *testing.T, s *Store, part *activityPart) (n uint64) {
	t.Helper()
	if s.view(func(tx *bolt.Tx) error {
		if b := tx.Bucket(part.bucket); b != nil {
			n = uint64(b.Stats().KeyN) // #nosec G115 -- a count, never negative
		}
		return nil
	}) != nil {
		t.Fatal("the store did not read")
	}
	return n
}

func headOf(t *testing.T, s *Store, part *activityPart) (h activityHead) {
	t.Helper()
	if s.view(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		h = m.head(part)
		return e
	}) != nil {
		t.Fatal("the store did not read")
	}
	return h
}

func only(kinds ...string) activityFilter {
	f := activityFilter{Kinds: map[string]bool{}}
	for _, kind := range kinds {
		f.Kinds[kind] = true
	}
	return f
}

var (
	signedIn = map[string]string{"factor": "phone"}
	build    = strings.Repeat("a", 32)
)

// The three parts together are no larger than a backup may carry, every kind
// belongs to one of them, and the kinds with a rule of their own exist.
func TestThePartsOfTheRecord(t *testing.T) {
	sum := uint64(0)
	for _, part := range activityParts {
		sum += part.blocks
		if !slices.ContainsFunc(backupBuckets, func(b backupBucket) bool { return bytes.Equal(b.name, part.bucket) }) {
			t.Errorf("no backup carries %s", part.bucket)
		}
	}
	if sum != 1024 {
		t.Errorf("the parts hold %d blocks, want 1024", sum)
	}
	for _, rule := range []map[string]bool{workKinds, freeKinds, owedKinds, pairedKinds, reservedKinds} {
		for kind := range rule {
			if _, known := activityKinds[kind]; !known {
				t.Errorf("a rule for %q, which is no kind", kind)
			}
		}
	}
	for step, part := range map[string]*activityPart{"password": recordRefused, "passkey": recordRefused, "passkeys-only": recordRefused, "": recordRefused, "code": recordMain, "code-wait": recordMain, "reset": recordMain} {
		if partOf(activityEntry{Kind: "sign-in-refused", Detail: map[string]string{"step": step}}) != part {
			t.Errorf("a refusal at step %q is in the wrong part", step)
		}
	}
	for _, group := range []string{"files", "commands"} {
		for _, kind := range activityGroups[group] {
			if partOf(activityEntry{Kind: kind}) != recordWork {
				t.Errorf("%s is not with the work on servers", kind)
			}
		}
	}
	if partOf(activityEntry{Kind: "session-started"}) != recordMain || partOf(activityEntry{Kind: "role-changed"}) != recordMain {
		t.Error("a session or a change is not in the main part")
	}
}

// The parts read as one record, in the order things happened, whichever way
// it is read and from wherever, also around a block that does not read; and
// each has its own chain.
func TestThePartsReadAsOneRecord(t *testing.T) {
	s, alice := activityStore(t)
	now := time.Now()
	const n = 420
	var some []activityEntry
	for i := range n {
		e := activityEntry{Kind: "command", Actor: alice, Detail: map[string]string{"line": strings.Repeat("x", 300) + strconv.Itoa(i)}}
		switch i % 7 {
		case 0, 1:
			e = activityEntry{Kind: "signed-out", Actor: alice, Detail: map[string]string{"why": "idle"}}
		case 2:
			e = activityEntry{Kind: "sign-in-refused", Source: "10.0.0.1", Detail: map[string]string{"count": "1", "step": "password"}}
		}
		some = append(some, e)
	}
	for few := range slices.Chunk(some, 30) {
		if s.record(now, few...) != nil {
			t.Fatal("entries refused")
		}
	}
	for _, part := range activityParts {
		if blocksOf(t, s, part) == 0 {
			t.Fatalf("nothing in %s", part.bucket)
		}
	}
	if blocksOf(t, s, recordWork) < 3 {
		t.Fatal("too few blocks to read across")
	}
	if c := check(t, s); c.Broken || c.Entries != n {
		t.Fatalf("check = %+v", c)
	}
	all := entries(t, s, activityFilter{})
	if len(all) != n {
		t.Fatalf("read %d of %d", len(all), n)
	}
	for i, e := range all {
		if e.Seq != uint64(n-i) { // #nosec G115 -- a test's few entries
			t.Fatalf("entry %d from the newest is number %d", i, e.Seq)
		}
	}
	for seq := uint64(1); seq <= n; seq += 13 {
		if page, _, e := s.readActivity(seq+1, 1, activityFilter{}); e != nil || len(page) != 1 || page[0].Seq != seq {
			t.Fatalf("back from %d: %+v", seq, page)
		}
		if page, _, _, e := s.activityAfter(seq-1, 1); e != nil || len(page) != 1 || page[0].Seq != seq {
			t.Fatalf("on from %d: %+v", seq, page)
		}
	}
	// A block of one part that does not read hides itself alone.
	hidden := 0
	if s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(recordWork.bucket)
		block, _, e := s.readBlock(b, recordWork, 2)
		if hidden = len(block.Entries); e != nil {
			return e
		}
		return b.Put(blockKey(2), []byte("not a sealed block"))
	}) != nil {
		t.Fatal("fixture change failed")
	}
	if got := entries(t, s, activityFilter{}); len(got) != n-hidden {
		t.Fatalf("around a broken block: %d entries, want %d", len(got), n-hidden)
	}
	if page, _, _, e := s.activityAfter(0, 1000); e != nil || len(page) != n-hidden {
		t.Fatalf("on around a broken block: %d entries, want %d", len(page), n-hidden)
	}
	if c := check(t, s); !c.Broken {
		t.Fatal("a broken block of a part went unnoticed")
	}
}

// What was changed outside Keybash shows in whichever part it was: a block
// taken away, put into another part, or a whole part gone.
func TestEachPartsChainIsChecked(t *testing.T) {
	for name, change := range map[string]func(tx *bolt.Tx) error{
		"last block gone": func(tx *bolt.Tx) error {
			b := tx.Bucket(recordWork.bucket)
			k, _ := b.Cursor().Last()
			return b.Delete(k)
		},
		"first block gone": func(tx *bolt.Tx) error {
			b := tx.Bucket(recordWork.bucket)
			k, _ := b.Cursor().First()
			return b.Delete(k)
		},
		"part gone": func(tx *bolt.Tx) error { return tx.DeleteBucket(recordRefused.bucket) },
		"block of another part": func(tx *bolt.Tx) error {
			_, v := tx.Bucket(recordMain.bucket).Cursor().First()
			return tx.Bucket(recordRefused.bucket).Put(blockKey(1), bytes.Clone(v))
		},
		"odd key": func(tx *bolt.Tx) error { return tx.Bucket(recordRefused.bucket).Put([]byte("x"), []byte("y")) },
	} {
		t.Run(name, func(t *testing.T) {
			s, alice := activityStore(t)
			now := time.Now()
			line := activityEntry{Kind: "command", Actor: alice, Detail: map[string]string{"line": strings.Repeat("x", 300)}}
			if s.record(now, slices.Repeat([]activityEntry{line}, 200)...) != nil || s.record(now, activityEntry{Kind: "sign-in-refused", Detail: map[string]string{"count": "1", "step": "password"}},
				activityEntry{Kind: "signed-out", Actor: alice, Detail: map[string]string{"why": "idle"}}) != nil {
				t.Fatal("entry refused")
			}
			if c := check(t, s); c.Broken {
				t.Fatalf("broken before the change: %+v", c)
			}
			if s.update(change) != nil {
				t.Fatal("fixture change failed")
			}
			if c := check(t, s); !c.Broken || c.At == 0 {
				t.Fatalf("the change went unnoticed: %+v", c)
			}
		})
	}
	// An entry chained as one part's does not follow in another.
	s, alice := activityStore(t)
	e := activityEntry{Seq: 1, Time: 1, Kind: "signed-out", Actor: alice}
	if bytes.Equal(s.chain(recordMain, nil, e), s.chain(recordWork, nil, e)) || bytes.Equal(s.chain(recordWork, nil, e), s.chain(recordRefused, nil, e)) {
		t.Fatal("two parts chain alike")
	}
}

// One person who does as much as they can, on servers and in Keybash, takes
// their own room and no more: what others did stays, what they did after is
// counted or refused, and the record says that it was so.
func TestOnePersonCannotPushTheRecordOut(t *testing.T) {
	f := filesFixture(t)
	s, bob, alice := f.store, mustLookup(t, f.store, "bob"), mustLookup(t, f.store, "alice")
	now := time.Now()
	f.l.mu.Lock()
	f.l.now = func() time.Time { return now }
	f.l.mu.Unlock()
	if s.record(now, activityEntry{Kind: "command", Actor: alice.ID, Detail: map[string]string{"line": "what alice typed"}},
		activityEntry{Kind: "role-changed", Actor: alice.ID, Person: bob.ID, Detail: map[string]string{"role": "approver"}}) != nil {
		t.Fatal("entry refused")
	}
	started := sessionRecord{entry: activityEntry{Kind: "session-started", Actor: bob.ID, Server: build, Detail: map[string]string{"session": "terminal"}}, at: now}
	commands := &commandLog{l: f.l, started: started}
	const typed = 400
	for range typed {
		if commands.note(terminalweb.CommandNote{Line: strings.Repeat("x", 4096)}) != nil {
			t.Fatal("a line ended the terminal")
		}
	}
	commands.end(terminalweb.CommandNote{})
	listed := len(entries(t, s, only("command"))) - 1
	rest := entries(t, s, only("commands-not-shown"))
	if listed < 200 || listed >= typed || len(rest) != 1 || rest[0].Detail["count"] != strconv.Itoa(typed-listed) || rest[0].Detail["why"] != "too-many" {
		t.Fatalf("%d lines listed, the rest: %+v", listed, rest)
	}
	// 1 MiB of entries in blocks of 32 KiB, with what a block leaves empty.
	if n := blocksOf(t, s, recordWork); n > 1024/32*5/4 {
		t.Fatalf("one person's lines take %d blocks", n)
	}
	// Changes and sessions: refused past the room, and then they do not happen.
	leaveRoom(t, s, bob.ID, recordMain, personReserve+2000, now)
	sessions := 0
	for ; sessions < 50 && s.record(now, started.entry) == nil; sessions++ {
	}
	if sessions == 0 || sessions > 5 {
		t.Fatalf("%d sessions in 2000 bytes", sessions)
	}
	if e := s.record(now, started.entry); !errors.Is(e, errRecordLimit) {
		t.Fatalf("a session past the room: %v", e)
	}
	if got := entries(t, s, only("record-limit")); len(got) != 2 || got[0].Detail["of"] != "changes" || got[1].Detail["of"] != "work" || got[0].ActorName != "bob" {
		t.Fatalf("the full rooms are said as %+v", got)
	}
	for _, kind := range []string{"command", "role-changed"} {
		if got := entries(t, s, only(kind)); got[len(got)-1].ActorName != "alice" {
			t.Fatalf("what alice did (%s) is gone", kind)
		}
	}
	if s.record(now, activityEntry{Kind: "server-renamed", Actor: alice.ID, Server: build, Detail: map[string]string{"to": "x"}}) != nil {
		t.Fatal("another person has no room either")
	}
	// Room comes back with time: a day's worth in a day.
	advance(f.l, &now, 24*time.Hour)
	if s.record(now, started.entry) != nil {
		t.Fatal("no room a day later")
	}
	if r := s.rooms[roomKey{bob.ID, recordMain}]; r.left < personDay || r.left > personReserve+personDay+2000 {
		t.Fatalf("a day gave back %.0f bytes", r.left)
	}
	if c := check(t, s); c.Broken {
		t.Fatalf("the chain broke: %+v", c)
	}
}

// With the room full, what stops something wrong and what ends still goes in,
// and so does the person's own next sign-in; a wrong code is still counted
// against its account. Only when the last of it is gone is a sign-in refused.
func TestAFullRoomKeepsNobodyOutAndHidesNoEnd(t *testing.T) {
	s, alice := activityStore(t)
	now := time.Now()
	bob := strings.Repeat("b", 32)
	leaveRoom(t, s, alice, recordMain, personReserve, now)
	if e := s.record(now, activityEntry{Kind: "server-renamed", Actor: alice, Server: build, Detail: map[string]string{"to": "x"}}); !errors.Is(e, errRecordLimit) {
		t.Fatalf("a change took of the reserve: %v", e)
	}
	needed := []activityEntry{
		{Kind: "signed-in", Actor: alice, Detail: signedIn}, {Kind: "confirmed", Actor: alice, Detail: signedIn},
		{Kind: "person-blocked", Actor: alice, Person: bob}, {Kind: "access-blocked", Actor: alice, Person: bob, Server: build},
		{Kind: "session-stopped", Actor: alice, Person: bob, Detail: map[string]string{"session": "terminal"}},
	}
	ends := []activityEntry{
		{Kind: "session-ended", Actor: alice, Detail: map[string]string{"session": "terminal", "seconds": "1", "why": "closed"}}, {Kind: "signed-out", Actor: alice, Detail: map[string]string{"why": "idle"}},
		{Kind: "sign-in-refused", Actor: alice, Detail: map[string]string{"count": "1", "step": "code"}}, {Kind: "confirm-refused", Actor: alice},
		{Kind: "commands-not-shown", Actor: alice, Detail: map[string]string{"count": "1", "why": "full-screen"}},
	}
	for _, e := range slices.Concat(needed, ends) {
		if s.record(now, e) != nil {
			t.Errorf("%s was refused with the reserve left", e.Kind)
		}
	}
	leaveRoom(t, s, alice, recordMain, 0, now)
	for _, e := range needed {
		if s.record(now, e) == nil {
			t.Errorf("%s was written without any room", e.Kind)
		}
	}
	for _, e := range ends {
		if s.record(now, e) != nil {
			t.Errorf("%s was refused", e.Kind)
		}
	}
	// Wrong codes to confirm with take the room of the sign-ins after them.
	leaveRoom(t, s, alice, recordMain, 1000, now)
	for range 10 {
		if s.record(now, activityEntry{Kind: "confirm-refused", Actor: alice}) != nil {
			t.Fatal("a wrong code to confirm with was not recorded")
		}
	}
	if left := s.rooms[roomKey{alice, recordMain}].left; left != 0 || s.record(now, needed[0]) == nil {
		t.Errorf("after ten wrong codes %.0f bytes are left, or a sign-in took none", left)
	}
	// What has no person behind it has no room to fill, however much of it.
	leaveRoom(t, s, "", recordMain, 0, now)
	if s.record(now, activityEntry{Kind: "server-certificate-changed", Server: build}) != nil {
		t.Error("an entry of the gateway's own was refused")
	}
	// Among what is done on servers nothing needs a reserve.
	leaveRoom(t, s, alice, recordWork, personReserve/2, now)
	if s.record(now, activityEntry{Kind: "command", Actor: alice, Detail: map[string]string{"line": "ls"}}) != nil {
		t.Error("a line was refused with room left")
	}
	// A beginning takes the room of its end.
	leaveRoom(t, s, alice, recordMain, personBurst, now)
	start := activityEntry{Kind: "session-started", Actor: alice, Server: build, Detail: map[string]string{"session": "terminal"}}
	if s.record(now, start) != nil {
		t.Fatal("entry refused")
	}
	data := entries(t, s, only("session-started"))[0]
	if took := personBurst - s.rooms[roomKey{alice, recordMain}].left; took < 2*200 || data.Seq == 0 {
		t.Errorf("a session took %.0f bytes, not those of its end too", took)
	}
	// A clock set back gives nothing and takes nothing.
	left := s.rooms[roomKey{alice, recordMain}].left
	if s.record(now.Add(-time.Hour), activityEntry{Kind: "server-renamed", Actor: alice, Server: build, Detail: map[string]string{"to": "x"}}) != nil {
		t.Fatal("refused after the clock was set back")
	}
	if after := s.rooms[roomKey{alice, recordMain}].left; after >= left || after < left-1000 {
		t.Errorf("after the clock was set back %.0f of %.0f bytes are left", after, left)
	}
	// An hour gives its part of the day, and gives it once.
	leaveRoom(t, s, alice, recordMain, personReserve, now)
	for range 2 {
		if s.record(now.Add(time.Hour), activityEntry{Kind: "server-renamed", Actor: alice, Server: build, Detail: map[string]string{"to": "x"}}) != nil {
			t.Fatal("refused after an hour")
		}
	}
	if gained := s.rooms[roomKey{alice, recordMain}].left - personReserve; gained <= personDay/24-1000 || gained >= personDay/24 {
		t.Errorf("an hour gave %.0f bytes", gained)
	}
	// Days away save up no more than one full room.
	if s.record(now.Add(10*24*time.Hour), activityEntry{Kind: "server-renamed", Actor: alice, Server: build, Detail: map[string]string{"to": "x"}}) != nil {
		t.Fatal("refused after ten days")
	}
	if after := s.rooms[roomKey{alice, recordMain}].left; after >= personBurst || after < personBurst-1000 {
		t.Errorf("ten days later the room is %.0f bytes", after)
	}
}

// A change its person has no room for does not happen; that the room is full
// is said once a day.
func TestAChangeWithoutRoomDoesNotHappen(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	now := time.Now()
	leaveRoom(t, s, entry.Actor, recordMain, 0, now)
	rename := func(at time.Time, to string) error {
		return s.updateRecorded([]activityEntry{{Time: at.Unix(), Kind: "server-renamed", Actor: entry.Actor, Server: entry.Server, Detail: map[string]string{"to": to}}}, func(tx *bolt.Tx) error {
			return tx.Bucket(serverBucket).Put([]byte("canary"), []byte(to))
		})
	}
	said := func() int { return len(entries(t, s, only("record-limit"))) }
	for range 3 {
		if rename(now, "x") == nil {
			t.Fatal("a change without room was made")
		}
	}
	_ = s.view(func(tx *bolt.Tx) error {
		if tx.Bucket(serverBucket).Get([]byte("canary")) != nil {
			t.Error("the change stayed without its entry")
		}
		return nil
	})
	if n := said(); n != 1 {
		t.Fatalf("the full room was said %d times", n)
	}
	leaveRoomKeeping := func(at time.Time) {
		s.writing.Lock()
		r := s.rooms[roomKey{entry.Actor, recordMain}]
		r.left, r.at = 0, at
		s.writing.Unlock()
	}
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{limitTold - time.Second, 1}, {limitTold, 2}} {
		leaveRoomKeeping(now.Add(c.after))
		if rename(now.Add(c.after), "x") == nil {
			t.Fatal("a change without room was made")
		}
		if n := said(); n != c.want {
			t.Fatalf("%v later the full room was said %d times, want %d", c.after, n, c.want)
		}
	}
}

// Whoever fails to sign in, from however many addresses, fills only the part
// that holds nothing else.
func TestStrangersCannotPushTheRecordOut(t *testing.T) {
	f := adminFixture(t)
	lowerBlocks(t, recordRefused, 2)
	before := entries(t, f.store, activityFilter{})
	mainMAC := headOf(t, f.store, recordMain).MAC
	for round := range 3 {
		f.l.mu.Lock()
		for i := range 150 {
			f.l.refusedLocked("", "10."+strconv.Itoa(round)+".0."+strconv.Itoa(i), "password")
		}
		f.l.flushRefusalsLocked(true)
		f.l.mu.Unlock()
	}
	if n := blocksOf(t, f.store, recordRefused); n > 3 {
		t.Fatalf("refusals take %d blocks, 2 are theirs", n)
	}
	gone := entries(t, f.store, only("record-trimmed"))
	if len(gone) == 0 || gone[0].Detail["of"] != "refused" || gone[0].Detail["young"] != "" {
		t.Fatalf("what left is said as %+v", gone)
	}
	after := entries(t, f.store, activityFilter{})
	for _, e := range before {
		if !slices.ContainsFunc(after, func(a activityEntry) bool { return a.Seq == e.Seq }) {
			t.Fatalf("entry %d (%s) was pushed out", e.Seq, e.Kind)
		}
	}
	// Not even by the entries that say what left.
	if !bytes.Equal(headOf(t, f.store, recordMain).MAC, mainMAC) {
		t.Fatal("something was written into the main part")
	}
	if c := check(t, f.store); c.Broken {
		t.Fatalf("the chain broke: %+v", c)
	}
}

// When entries leave a part to make room before they are 30 days old, it is
// said, with an alert, once a week; not when they were old, and not of
// refused sign-ins.
func TestYoungEntriesDoNotLeaveUnsaid(t *testing.T) {
	s, alice := activityStore(t)
	lowerBlocks(t, recordWork, 1)
	line := activityEntry{Kind: "commands-not-shown", Actor: alice, Detail: map[string]string{"count": "1", "why": "full-screen"}}
	fill := func(at time.Time) (young int) {
		t.Helper()
		line.Time = at.Unix()
		many := slices.Repeat([]activityEntry{line}, 300)
		if s.record(at, many...) != nil || s.record(at, line) != nil {
			t.Fatal("entry refused")
		}
		for _, e := range entries(t, s, only("record-trimmed")) {
			if e.Time == at.Unix() && e.Detail["young"] != "" {
				young++
				if word, _ := alertOf(e); word != "record-young" {
					t.Errorf("it makes the alert %q", word)
				}
			} else if word, _ := alertOf(e); e.Detail["young"] == "" && word != "" {
				t.Errorf("an ordinary one makes the alert %q", word)
			}
		}
		return young
	}
	start := time.Now()
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{0, 1}, {time.Hour, 0}, {youngTold - time.Hour, 0}, {youngTold + time.Hour, 1}} {
		if got := fill(start.Add(c.after)); got != c.want {
			t.Errorf("%v later: said %d times, want %d", c.after, got, c.want)
		}
	}
	// Entries that are old enough leave without it.
	if s.record(start.Add(youngTold+time.Hour), slices.Repeat([]activityEntry{line}, 300)...) != nil {
		t.Fatal("entry refused")
	}
	late := start.Add(youngTold + 40*24*time.Hour)
	line.Time = late.Unix()
	if s.record(late, line) != nil {
		t.Fatal("entry refused")
	}
	if got := entries(t, s, only("record-trimmed"))[0]; got.Time != late.Unix() || got.Detail["young"] != "" || got.Detail["of"] != "work" {
		t.Errorf("old entries left as %+v", got)
	}
}

// What is older than a year leaves every part, also one that nothing is
// written to any more, once the clock has kept its time for a day.
func TestEveryPartLosesWhatIsTooOld(t *testing.T) {
	s, alice := activityStore(t)
	program := runBy(s)
	old := time.Now().Add(-activityKeep - 48*time.Hour)
	refused := activityEntry{Kind: "sign-in-refused", Source: "10.0.0.1", Detail: map[string]string{"count": "1", "step": "password"}}
	for range 3 {
		if s.record(old, slices.Repeat([]activityEntry{refused}, 100)...) != nil {
			t.Fatal("entry refused")
		}
	}
	had := blocksOf(t, s, recordRefused)
	if had < 2 {
		t.Fatal("too few blocks")
	}
	for now := time.Now(); program.d < 3*ageEvery; now, program.d = now.Add(ageEvery), program.d+ageEvery {
		if s.record(now, activityEntry{Kind: "signed-in", Actor: alice, Detail: signedIn}) != nil {
			t.Fatal("entry refused")
		}
	}
	if n := blocksOf(t, s, recordRefused); n != 1 {
		t.Fatalf("%d of %d blocks of old refusals are left, want the last one", n, had)
	}
	if c := check(t, s); c.Broken {
		t.Fatalf("the chain broke: %+v", c)
	}
}

// Entries that left before the pass for alerts read them make an alert of
// their own, once for each gap; those that left after it do not.
func TestEntriesThatLeftUnreadAlert(t *testing.T) {
	f := adminFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
	lowerBlocks(t, recordMain, 1)
	fill := func() {
		line := activityEntry{Kind: "signed-out", Actor: mustLookup(t, f.store, "alice").ID, Time: f.now.Unix(), Detail: map[string]string{"why": "idle"}}
		if f.store.record(f.now, slices.Repeat([]activityEntry{line}, 300)...) != nil || f.store.record(f.now, line) != nil {
			t.Fatal("entry refused")
		}
	}
	f.deliver(alertGather)
	told := func() (n int) {
		for _, text := range texts(sender, 0) {
			n += strings.Count(strings.ToLower(text), "entries left activity before they were read")
		}
		return n
	}
	// A part whose first entry is numbered past the last one read lost nothing.
	refused := activityEntry{Kind: "sign-in-refused", Source: "10.0.0.1", Time: f.now.Unix(), Detail: map[string]string{"count": "1", "step": "password"}}
	if headOf(t, f.store, recordRefused).First != 0 {
		t.Fatal("a sign-in was refused before")
	}
	if f.store.record(f.now, activityEntry{Kind: "signed-out", Actor: mustLookup(t, f.store, "alice").ID, Time: f.now.Unix(), Detail: map[string]string{"why": "idle"}}, refused) != nil {
		t.Fatal("entry refused")
	}
	f.deliver(alertGather)
	if n := told(); n != 0 {
		t.Fatalf("a new part was told as a gap: %q", texts(sender, 0))
	}
	// More refused sign-ins than one pass reads at a time come before the gap:
	// it is still one gap.
	if f.store.record(f.now, slices.Repeat([]activityEntry{refused}, alertRead+10)...) != nil {
		t.Fatal("entry refused")
	}
	fill()
	f.deliver(alertGather)
	if n := told(); n != 1 || strings.Contains(strings.Join(texts(sender, 0), "\n"), " since ") {
		t.Fatalf("the gap was told %d times in %q", n, texts(sender, 0))
	}
	// Read first, gone after: no gap.
	f.deliver(alertGather)
	if f.store.record(f.now, activityEntry{Kind: "signed-out", Actor: mustLookup(t, f.store, "alice").ID, Detail: map[string]string{"why": "idle"}}) != nil {
		t.Fatal("entry refused")
	}
	f.deliver(alertGather)
	f.deliver(alertGather)
	if n := told(); n != 1 {
		t.Fatalf("without a gap it was told again, %d times", n)
	}
	var first uint64
	_ = f.store.view(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(recordMain.bucket).Cursor().First()
		first = binary.BigEndian.Uint64(k)
		return nil
	})
	if first < 2 {
		t.Fatal("no block left the main part")
	}
}

// Past a person's room, Files operations are counted in one entry for the
// session, which the store holds before the server is asked and a stop of
// Keybash does not lose; one refused here is counted without asking.
func TestFilesPastTheRoomAreCounted(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	l, e := NewPersistent(origin, s)
	if e != nil {
		t.Fatal("no lab")
	}
	now := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	log, e := l.newFilesLog(sessionRecord{entry: activityEntry{Kind: "session-started", Actor: entry.Actor, Server: entry.Server}, at: now})
	if e != nil {
		t.Fatal(e)
	}
	leaveRoom(t, s, entry.Actor, recordWork, 0, now)
	ask := func(op terminalweb.FileOp, how terminalweb.FileFailure, size uint64) {
		t.Helper()
		r := terminalweb.FileRequest{ID: 1, Op: op, Path: "/srv/a", To: "/srv/b"}
		if log.Asked(r) != nil {
			t.Fatal("an operation past the room was refused")
		}
		if log.Asked(r) == nil {
			t.Fatal("two operations at once")
		}
		if log.Ended(r, how, size) != nil {
			t.Fatal("its end was refused")
		}
	}
	held := func() map[string]string {
		t.Helper()
		left, e := s.filesLeft()
		if e != nil || len(left) != 1 || left[0].entry.Kind != "files-not-listed" {
			t.Fatalf("waiting: %+v, %v", left, e)
		}
		return left[0].entry.Detail
	}
	ask(terminalweb.OpGet, "", 700)
	if got := held(); got["count"] != "1" || got["downloads"] != "1" {
		t.Fatalf("held before the server was asked: %v", got)
	}
	// Within the same second the store is not written again; after it, it is.
	ask(terminalweb.OpPut, "", 300)
	if got := held(); got["count"] != "1" {
		t.Fatalf("written twice in a second: %v", got)
	}
	advance(l, &now, time.Second)
	ask(terminalweb.OpRemove, terminalweb.FailDenied, 0)
	if got := held(); got["count"] != "3" || got["uploads"] != "1" || got["size"] != "1000" || got["failed"] != "" {
		t.Fatalf("held a second later: %v", got)
	}
	// Refused here: a write where only downloads are allowed.
	if log.Ended(terminalweb.FileRequest{ID: 1, Op: terminalweb.OpMkdir, Path: "/srv/c"}, terminalweb.FailNotAllowed, 0) != nil {
		t.Fatal("a refused change past the room ended the session")
	}
	log.close()
	_ = l.Close()
	if n, there := waiting(t, s); n != 0 || there {
		t.Fatalf("%d still waiting", n)
	}
	got := entries(t, s, only("files-not-listed"))
	if len(got) != 1 || got[0].ActorName != "alice" || got[0].ServerName != "Build" {
		t.Fatalf("recorded %+v", got)
	}
	want := map[string]string{"count": "4", "downloads": "1", "uploads": "1", "failed": "2", "size": "1000"}
	for key, value := range want {
		if got[0].Detail[key] != value {
			t.Errorf("%s = %q, want %q", key, got[0].Detail[key], value)
		}
	}
	if n := len(entries(t, s, only("file-downloaded", "file-uploaded", "file-deleted", "folder-made"))); n != 0 {
		t.Errorf("%d operations listed past the room", n)
	}
	// A stop in the middle: the next start writes the count as it was held.
	if s.filesCounted(strings.Repeat("7", 32), activityEntry{Time: now.Unix(), Kind: "files-not-listed", Actor: entry.Actor, Server: entry.Server, Detail: map[string]string{"count": "9"}}) != nil {
		t.Fatal("the count was refused")
	}
	l, e = NewPersistent(origin, s)
	if e != nil {
		t.Fatal("no start")
	}
	defer l.Close()
	if got = entries(t, s, only("files-not-listed")); len(got) != 2 || got[0].Detail["count"] != "9" {
		t.Fatalf("after a stop: %+v", got)
	}
	// With room again, the next session's operations are listed.
	log, _ = l.newFilesLog(sessionRecord{entry: activityEntry{Kind: "session-started", Actor: entry.Actor, Server: entry.Server}, at: now})
	leaveRoom(t, s, entry.Actor, recordWork, personBurst, l.now())
	r := terminalweb.FileRequest{ID: 1, Op: terminalweb.OpRemove, Path: "/srv/a"}
	if log.Asked(r) != nil {
		t.Fatal("refused with room again")
	}
	// It takes its room once, when it is asked for.
	took := s.rooms[roomKey{entry.Actor, recordWork}].left
	if log.Ended(r, "", 0) != nil {
		t.Fatal("its end was refused")
	}
	log.close()
	if n := len(entries(t, s, only("file-deleted"))); n != 1 {
		t.Errorf("%d listed with room again, want 1", n)
	}
	if left := s.rooms[roomKey{entry.Actor, recordWork}].left; took >= personBurst || left != took {
		t.Errorf("room for %.0f bytes once it was asked for, %.0f after its entry", took, left)
	}
}

// Counts are never refused, and take the room of the line they are written
// with. Lines written together take their own each, and no more.
func TestCountsTakeTheRoomOfTheLineTheyComeWith(t *testing.T) {
	written := func(more terminalweb.CommandNote) (lines, bytes int) {
		f := filesFixture(t)
		bob := mustLookup(t, f.store, "bob").ID
		log := &commandLog{l: f.l, started: sessionRecord{entry: activityEntry{Kind: "session-started", Actor: bob, Server: build}, at: f.now}}
		leaveRoom(t, f.store, bob, recordWork, 64*1024, f.now)
		for ; log.many == 0; lines++ {
			for _, n := range []terminalweb.CommandNote{more, {Line: "x"}} {
				if log.note(n) != nil {
					t.Fatal("the session ended")
				}
			}
		}
		for _, e := range entries(t, f.store, only("command", "commands-not-shown")) {
			e.MAC = make([]byte, 32)
			data, _ := json.Marshal(e)
			bytes += len(data)
		}
		// What had no room took none: the line after some hours has it.
		f.advance(2 * time.Hour)
		if log.note(terminalweb.CommandNote{Line: "later"}) != nil || log.many != 0 {
			t.Error("a line without room took what was left")
		}
		return lines - 1, bytes
	}
	alone, _ := written(terminalweb.CommandNote{})
	beside, size := written(terminalweb.CommandNote{FullScreen: 1, Blank: 1, Pasted: 1})
	if size > 64*1024 || size < 60*1024 || beside < 40 || alone < 3*beside {
		t.Errorf("64 KiB of room took %d lines alone, and %d with three counts each, %d bytes", alone, beside, size)
	}

	s, alice := activityStore(t)
	line, now := activityEntry{Kind: "command", Actor: alice, Detail: map[string]string{"line": strings.Repeat("x", 1000)}}, time.Now()
	leaveRoom(t, s, alice, recordWork, 6000, now)
	if e := s.record(now, line, line, line, line); e != nil {
		t.Errorf("four lines of 1,200 bytes had no room in 6,000: %v", e)
	}
	if e := s.record(now, line, line); !errors.Is(e, errRecordLimit) {
		t.Errorf("and two more had: %v", e)
	}
}

// An oldest block that does not read stays while its part has room, so that the
// check goes on showing the break; over its size the part lets it go like any
// other, or it would grow without an end.
func TestAnOldestBlockThatDoesNotRead(t *testing.T) {
	s, alice := activityStore(t)
	line := activityEntry{Kind: "command", Actor: alice, Detail: map[string]string{"line": strings.Repeat("x", 4000)}}
	write := func(n int) {
		t.Helper()
		if s.record(time.Now(), slices.Repeat([]activityEntry{line}, n)...) != nil {
			t.Fatal("entry refused")
		}
	}
	write(40)
	had := blocksOf(t, s, recordWork)
	if had < 3 {
		t.Fatalf("%d blocks", had)
	}
	first := func() (number uint64, reads bool) {
		t.Helper()
		if s.view(func(tx *bolt.Tx) error {
			b := tx.Bucket(recordWork.bucket)
			k, _ := b.Cursor().First()
			number = binary.BigEndian.Uint64(k)
			_, _, e := s.readBlock(b, recordWork, number)
			reads = e == nil
			return nil
		}) != nil {
			t.Fatal("the store did not read")
		}
		return number, reads
	}
	oldest, _ := first()
	if s.update(func(tx *bolt.Tx) error {
		return tx.Bucket(recordWork.bucket).Put(blockKey(oldest), []byte("not a sealed block"))
	}) != nil {
		t.Fatal("the store did not take it")
	}
	write(1)
	if number, reads := first(); number != oldest || reads {
		t.Fatalf("with room it left: the oldest is %d now, and was %d", number, oldest)
	}
	lowerBlocks(t, recordWork, had-1)
	write(1) // which first takes out what is too much
	if number, reads := first(); number <= oldest || !reads {
		t.Fatalf("over its size it stayed: the oldest is %d", number)
	}
	if n := blocksOf(t, s, recordWork); n != had-1 {
		t.Fatalf("%d blocks are left where %d may be", n, had-1)
	}
	// Nobody can count its entries, and the chain is whole again once the one
	// after it has left too: the record says that it was there.
	left := entries(t, s, only("record-trimmed"))
	for _, e := range left {
		n, _ := strconv.Atoi(e.Detail["count"])
		if n == 0 != (e.Detail["until"] == "") {
			t.Errorf("it says until when for %d entries: %+v", n, e)
		}
	}
	if len(left) != 1 || left[0].Detail["unread"] != "1" || left[0].Detail["of"] != "work" {
		t.Fatalf("recorded %+v", left)
	}
	lowerBlocks(t, recordWork, 2)
	write(1)
	if left = entries(t, s, only("record-trimmed")); len(left) != 2 || left[0].Detail["unread"] != "" || left[0].Detail["count"] == "0" {
		t.Fatalf("recorded %+v", left)
	}
}

// There may be no more blocks in a copy than the parts hold together, and one
// that does not read is counted.
func TestABackupBoundsTheParts(t *testing.T) {
	s, alice := activityStore(t)
	line := activityEntry{Kind: "command", Actor: alice, Detail: map[string]string{"line": strings.Repeat("x", 4000)}}
	if s.record(time.Now(), slices.Repeat([]activityEntry{line}, 40)...) != nil {
		t.Fatal("entry refused")
	}
	verify := func() error {
		return s.view(func(tx *bolt.Tx) error { _, e := s.verifyAll(tx); return e })
	}
	n := blocksOf(t, s, recordWork)
	if n < 4 || verify() != nil {
		t.Fatalf("%d blocks do not verify", n)
	}
	for _, part := range activityParts {
		lowerBlocks(t, part, 0)
	}
	// One more for each part, as a trim leaves: three blocks in all.
	if verify() == nil {
		t.Fatalf("%d blocks where 3 may be", n)
	}
	recordWork.blocks = n - 2
	recordMain.blocks = blocksOf(t, s, recordMain)
	if verify() != nil {
		t.Fatal("as many blocks as may be do not verify")
	}
	if s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(recordWork.bucket)
		k, v := b.Cursor().First()
		v = bytes.Clone(v)
		v[len(v)-1] ^= 1
		return b.Put(bytes.Clone(k), v)
	}) != nil {
		t.Fatal("the store did not take it")
	}
	if e := s.view(func(tx *bolt.Tx) error {
		summary, e := s.verifyAll(tx)
		if summary.DamagedBlocks != 1 || !summary.ActivityBroken {
			t.Errorf("a block that does not read: %+v", summary)
		}
		return e
	}); e != nil {
		t.Fatal("a block that does not read stopped the copy")
	}
}

// The entry of an operation refused here keeps a short path: nothing happened
// to the file, and the page may have sent anything.
func TestARefusedOperationTakesLittleRoom(t *testing.T) {
	s, _, _, entry := fileFixture(t)
	l, e := NewPersistent(origin, s)
	if e != nil {
		t.Fatal("no lab")
	}
	defer l.Close()
	log, _ := l.newFilesLog(sessionRecord{entry: activityEntry{Kind: "session-started", Actor: entry.Actor, Server: entry.Server}, at: time.Now()})
	r := terminalweb.FileRequest{ID: 1, Op: terminalweb.OpRename, Path: "/srv/" + strings.Repeat("a", 4000) + "/old", To: "/srv/" + strings.Repeat("b", 4000) + "/new"}
	if log.Ended(r, terminalweb.FailNotAllowed, 0) != nil {
		t.Fatal("refused")
	}
	d := entries(t, s, only("renamed"))[0].Detail
	if len(d["path"]) > refusedPath || len(d["to"]) > refusedPath || d["cut"] != "yes" || !strings.HasPrefix(d["path"], "/srv/a") || !strings.HasSuffix(d["path"], "/old") || !strings.HasSuffix(d["to"], "/new") {
		t.Errorf("the entry keeps %d and %d bytes: %v", len(d["path"]), len(d["to"]), d["cut"])
	}
}

// Enters pressed in full-screen programs take no room of their own, so by
// themselves they write nothing until the next line or the end.
func TestFullScreenCountsAreNoFlood(t *testing.T) {
	f := filesFixture(t)
	bob := mustLookup(t, f.store, "bob").ID
	log := &commandLog{l: f.l, started: sessionRecord{entry: activityEntry{Kind: "session-started", Actor: bob, Server: build}, at: f.now}}
	note := func(n terminalweb.CommandNote) {
		t.Helper()
		if log.note(n) != nil {
			t.Fatal("a note ended the terminal")
		}
	}
	counts := func() (out []string) {
		for _, e := range entries(t, f.store, only("commands-not-shown")) {
			out = append(out, e.Detail["why"]+" "+e.Detail["count"])
		}
		return out
	}
	for range 40 {
		note(terminalweb.CommandNote{FullScreen: 2})
	}
	if got := counts(); len(got) != 0 {
		t.Fatalf("counted before a line: %q", got)
	}
	note(terminalweb.CommandNote{Line: "ls"})
	if got := counts(); !slices.Equal(got, []string{"full-screen 80"}) {
		t.Fatalf("with the next line: %q", got)
	}
	leaveRoom(t, f.store, bob, recordWork, 0, f.now)
	note(terminalweb.CommandNote{FullScreen: 1})
	note(terminalweb.CommandNote{Line: "pwd"})
	note(terminalweb.CommandNote{FullScreen: 1})
	note(terminalweb.CommandNote{Blank: 2})
	log.end(terminalweb.CommandNote{FullScreen: 3, Pasted: 4})
	if got := counts(); !slices.Equal(got, []string{"too-many 1", "no-enter 4", "not-on-screen 2", "full-screen 5", "full-screen 80"}) {
		t.Fatalf("at the end: %q", got)
	}
}

// A line goes into its entry with what is known of it, and what was counted
// before it is written with it, in entries of its own.
func TestALineSaysWhatIsKnownOfIt(t *testing.T) {
	f := filesFixture(t)
	bob := mustLookup(t, f.store, "bob").ID
	log := &commandLog{l: f.l, started: sessionRecord{entry: activityEntry{Kind: "session-started", Actor: bob, Server: build}, at: f.now}}
	for _, n := range []terminalweb.CommandNote{
		{Line: "$ ls"}, {Line: "$ id", Unsure: true}, {Line: "$ w", Late: true, Cut: true, Hidden: 3}, {Hidden: 2}, {Line: "$ pwd", FullScreen: 1, Blank: 2}, {Line: "$ last"},
	} {
		if log.note(n) != nil {
			t.Fatal("a note ended the terminal")
		}
	}
	var got []string
	for _, e := range entries(t, f.store, only("command", "commands-not-shown")) {
		var is []string
		for _, name := range slices.Sorted(maps.Keys(e.Detail)) {
			is = append(is, name+"="+e.Detail[name])
		}
		got = append(got, strings.Join(is, " "))
	}
	if want := []string{"line=$ last", "line=$ pwd", "count=2 why=not-on-screen", "count=1 why=full-screen", "above=2", "above=3 cut=yes late=yes line=$ w", "line=$ id unsure=yes", "line=$ ls"}; !slices.Equal(got, want) {
		t.Fatalf("recorded\n%q\nwant\n%q", got, want)
	}
}
