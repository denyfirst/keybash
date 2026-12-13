package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// addSoftPasskey makes a passkey with a software authenticator, checks it as
// the gateway does, and stores it on account a under handle.
func addSoftPasskey(t *testing.T, s *Store, a durableAccount, handle []byte, name string, now time.Time) (*softPasskey, storedPasskey, error) {
	t.Helper()
	p := newSoftPasskey(t, passkeyES256, false)
	challenge := randomBytes(t, 32)
	stored, e := checkCreation(passkeyOrigin, challenge, p.creation(t, p.ceremony("webauthn.create", challenge)))
	if e != nil {
		t.Fatal("fixture passkey refused by the check")
	}
	stored.Name = name
	return p, stored, s.addPasskey(a.ID, a.Revision, handle, stored, now)
}

func TestPasskeysAreKeptInTheAccountRecord(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	handle := randomBytes(t, 32)
	p, stored, e := addSoftPasskey(t, s, alice, handle, "Work laptop", now)
	if e != nil {
		t.Fatalf("a checked passkey was not stored: %v", e)
	}
	after := mustLookup(t, s, "alice")
	if after.Revision != alice.Revision || !bytes.Equal(after.Handle, handle) || len(after.Passkeys) != 1 {
		t.Fatal("adding a passkey changed the revision, or the record lacks it")
	}
	got := after.Passkeys[0]
	if got.Name != "Work laptop" || got.Added != now.Unix() || got.Used != 0 || !bytes.Equal(got.ID, p.id) || !bytes.Equal(got.Key, stored.Key) {
		t.Fatalf("stored passkey %+v", got)
	}
	// Names: 1 to 40 characters, no edge spaces, no control characters.
	for _, name := range []string{"", " Laptop", "Laptop ", "Lap\ttop", "Lap\u202etop", strings.Repeat("ə", 41)} {
		if _, _, e := addSoftPasskey(t, s, after, handle, name, now); e == nil {
			t.Fatalf("name %q was accepted", name)
		}
	}
	if _, _, e := addSoftPasskey(t, s, after, handle, strings.Repeat("ə", 40), now); e != nil {
		t.Fatal("a name of 40 characters was refused")
	}
	after = mustLookup(t, s, "alice")
	// The same passkey twice, an older revision, another handle.
	if e := s.addPasskey(after.ID, after.Revision, handle, stored, now); !errors.Is(e, errPasskeyTaken) {
		t.Fatalf("the same passkey was added twice: %v", e)
	}
	if _, _, e := addSoftPasskey(t, s, durableAccount{ID: after.ID, Revision: after.Revision + 1}, handle, "Other revision", now); e == nil {
		t.Fatal("another revision added a passkey")
	}
	if _, _, e := addSoftPasskey(t, s, after, randomBytes(t, 32), "Other handle", now); e == nil {
		t.Fatal("a passkey under another handle was added")
	}
	// Someone else: neither the same passkey nor the same handle.
	if _, e := s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("fixture account refused")
	}
	if _, _, e := addSoftPasskey(t, s, mustLookup(t, s, "bob"), randomBytes(t, 32), "No phone yet", now); e == nil {
		t.Fatal("a person without a phone added a passkey")
	}
	bob, _, _ := enrollFixture(t, s, "bob", now)
	if e := s.addPasskey(bob.ID, bob.Revision, randomBytes(t, 32), stored, now); !errors.Is(e, errPasskeyTaken) {
		t.Fatalf("alice's passkey was added for bob: %v", e)
	}
	if _, _, e := addSoftPasskey(t, s, bob, handle, "Alice's handle", now); !errors.Is(e, errPasskeyTaken) {
		t.Fatalf("alice's handle was taken by bob: %v", e)
	}
	// Ten each, and not one more.
	for i := len(after.Passkeys); i < passkeyMax; i++ {
		if _, _, e := addSoftPasskey(t, s, after, handle, "Key", now); e != nil {
			t.Fatalf("passkey %d refused: %v", i+1, e)
		}
	}
	if _, _, e := addSoftPasskey(t, s, after, handle, "Eleventh", now); !errors.Is(e, errPasskeysFull) {
		t.Fatalf("an eleventh passkey: %v", e)
	}
	// The handle finds its person; nothing else does.
	if owner, e := s.passkeyOwner(handle); e != nil || owner.ID != alice.ID {
		t.Fatal("the handle did not find its person")
	}
	for _, h := range [][]byte{randomBytes(t, 32), handle[:31], nil} {
		if _, e := s.passkeyOwner(h); e == nil {
			t.Fatalf("handle %x found someone", h)
		}
	}
}

func TestAPasskeyUseMovesItsCounterOnce(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	handle := randomBytes(t, 32)
	_, stored, e := addSoftPasskey(t, s, alice, handle, "Security key", now)
	if e != nil {
		t.Fatal("fixture passkey refused")
	}
	later := now.Add(time.Hour)
	if s.usePasskey(alice.ID, stored, 3, later, activityEntry{}, activityEntry{}) != nil {
		t.Fatal("a use was refused")
	}
	got := mustLookup(t, s, "alice").Passkeys[0]
	if got.Count != 3 || got.Used != later.Unix() {
		t.Fatalf("a use was not recorded: %+v", got)
	}
	// A use that lost the race to a larger counter is a copy's, and changes
	// nothing.
	for _, count := range []uint32{3, 2, 0} {
		if e := s.usePasskey(alice.ID, stored, count, later.Add(time.Minute), activityEntry{}, activityEntry{}); !errors.Is(e, errPasskeyCounter) {
			t.Fatalf("counter %d after 3: %v", count, e)
		}
	}
	if got := mustLookup(t, s, "alice").Passkeys[0]; got.Count != 3 || got.Used != later.Unix() {
		t.Fatal("a refused use changed the record")
	}
	// Only the key that verified, for a passkey still there.
	moved := stored
	moved.Key = newSoftPasskey(t, passkeyES256, false).spki(t)
	if s.usePasskey(alice.ID, moved, 4, later, activityEntry{}, activityEntry{}) == nil {
		t.Fatal("a use verified with another key was recorded")
	}
	moved = stored
	moved.ID = randomBytes(t, 32)
	if s.usePasskey(alice.ID, moved, 4, later, activityEntry{}, activityEntry{}) == nil {
		t.Fatal("a use of a passkey not stored was recorded")
	}
	// A passkey that keeps 0, as synced ones do, is used every time.
	_, zero, e := addSoftPasskey(t, s, mustLookup(t, s, "alice"), handle, "Phone", now)
	if e != nil {
		t.Fatal("fixture passkey refused")
	}
	for range 3 {
		if s.usePasskey(alice.ID, zero, 0, later, activityEntry{}, activityEntry{}) != nil {
			t.Fatal("a counter kept at 0 was refused")
		}
	}
}

func TestRemovingAPasskeyEndsThePersonsSessions(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	handle := randomBytes(t, 32)
	_, first, _ := addSoftPasskey(t, s, alice, handle, "Laptop", now)
	_, second, e := addSoftPasskey(t, s, alice, handle, "Phone", now)
	if e != nil {
		t.Fatal("fixture passkeys refused")
	}
	if s.removePasskey(alice.ID, alice.Revision+1, first.ID) == nil {
		t.Fatal("another revision removed a passkey")
	}
	if e := s.removePasskey(alice.ID, alice.Revision, randomBytes(t, 32)); !errors.Is(e, errMissing) {
		t.Fatalf("an unknown passkey: %v", e)
	}
	if s.removePasskey(alice.ID, alice.Revision, first.ID) != nil {
		t.Fatal("removing a passkey was refused")
	}
	after := mustLookup(t, s, "alice")
	if after.Revision != alice.Revision+1 || len(after.Passkeys) != 1 || !bytes.Equal(after.Passkeys[0].ID, second.ID) {
		t.Fatal("the removal did not end the sessions, or removed the wrong passkey")
	}
	if s.usePasskey(alice.ID, first, 9, now, activityEntry{}, activityEntry{}) == nil {
		t.Fatal("a removed passkey was used")
	}
	if s.removePasskey(after.ID, after.Revision, second.ID) != nil {
		t.Fatal("removing the last passkey was refused")
	}
	// The handle stays, so an old passkey finds its person and no passkey.
	last := mustLookup(t, s, "alice")
	if len(last.Passkeys) != 0 || !bytes.Equal(last.Handle, handle) {
		t.Fatal("the handle went with the last passkey")
	}
	if owner, e := s.passkeyOwner(handle); e != nil || owner.ID != alice.ID || len(owner.Passkeys) != 0 {
		t.Fatal("the kept handle did not find its person")
	}
}

func TestEverythingThatResetsAPhoneRemovesPasskeys(t *testing.T) {
	s, key, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	people := map[string][]byte{}
	for _, name := range []string{"bob", "carol", "dave", "erin"} {
		if _, e := s.CreateAccount(name, bobPassword); e != nil {
			t.Fatal("fixture account refused")
		}
		a, _, _ := enrollFixture(t, s, name, now)
		people[name] = randomBytes(t, 32)
		if _, _, e := addSoftPasskey(t, s, a, people[name], "Laptop", now); e != nil {
			t.Fatal("fixture passkey refused")
		}
	}
	gone := func(name, how string) {
		t.Helper()
		a := mustLookup(t, s, name)
		if len(a.Passkeys) != 0 || a.Seed != "" || !bytes.Equal(a.Handle, people[name]) {
			t.Fatalf("%s: passkeys %d, phone %v, handle kept %v", how, len(a.Passkeys), a.Seed != "", bytes.Equal(a.Handle, people[name]))
		}
	}
	kept := func(name, how string) {
		t.Helper()
		if len(mustLookup(t, s, name).Passkeys) != 1 {
			t.Fatalf("%s removed the passkeys", how)
		}
	}
	// Reset access → Their phone.
	change, _ := resetAccess(now)
	if s.changeAccount(alice.ID, mustLookup(t, s, "bob").ID, change) != nil {
		t.Fatal("reset access refused")
	}
	gone("bob", "Reset access")
	// Reset access → Their password keeps them.
	change, _ = passwordReset(now)
	if s.changeAccount(alice.ID, mustLookup(t, s, "carol").ID, change) != nil {
		t.Fatal("password reset refused")
	}
	kept("carol", "a password reset")
	// Both: start over.
	if _, e := s.startOverAccount(alice.ID, mustLookup(t, s, "carol").ID, accounts(t)[1].Password, now); e != nil {
		t.Fatal("start over refused")
	}
	gone("carol", "Starting over")
	// The console: a new password keeps them; a lost factor does not.
	if _, e := s.RecoverAccount("dave", bobPassword, false, false); e != nil {
		t.Fatal("console recovery refused")
	}
	kept("dave", "the console's password recovery")
	if _, e := s.RecoverAccount("dave", bobPassword, true, false); e != nil {
		t.Fatal("console recovery refused")
	}
	gone("dave", "the console's lost-factor recovery")
	// Deleting a person: their handle finds nobody.
	if s.deleteAccount(alice.ID, mustLookup(t, s, "dave").ID) != nil {
		t.Fatal("deletion refused")
	}
	if _, e := s.passkeyOwner(people["dave"]); e == nil {
		t.Fatal("a deleted person's handle still found them")
	}
	// A restore removes every passkey, as it resets every phone.
	kept("erin", "the steps before the restore")
	restored, _, _, e := restoreStore(emptyDataDir(t), key, backupOf(t, s, now), now)
	if e != nil {
		t.Fatal("restore refused")
	}
	t.Cleanup(func() { _ = restored.Close() })
	erin, e := restored.lookup("erin")
	if e != nil || len(erin.Passkeys) != 0 || erin.Seed != "" || !bytes.Equal(erin.Handle, people["erin"]) {
		t.Fatal("a restore kept a passkey")
	}
}

// TestPasskeysOnlyGoesWithThePhone: whatever removes a person's passkeys
// turns Passkeys only off, and is the way back for a person who lost them;
// what keeps them keeps it, and nothing confirms with the phone meanwhile.
func TestPasskeysOnlyGoesWithThePhone(t *testing.T) {
	s, key, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	seeds, codes := map[string]string{}, map[string]recoveryCodes{}
	for _, name := range []string{"bob", "carol", "dave", "erin"} {
		if _, e := s.CreateAccount(name, bobPassword); e != nil {
			t.Fatal("fixture account refused")
		}
		_, seeds[name], codes[name] = enrollFixture(t, s, name, now)
		handle := randomBytes(t, 32)
		for _, device := range []string{"Laptop", "Phone"} {
			if _, _, e := addSoftPasskey(t, s, mustLookup(t, s, name), handle, device, now); e != nil {
				t.Fatal("fixture passkey refused")
			}
		}
		a := mustLookup(t, s, name)
		if s.setPasskeysOnly(a.ID, a.Revision, true) != nil || !mustLookup(t, s, name).PasskeysOnly {
			t.Fatal("Passkeys only refused")
		}
	}
	on := func(name string, want bool, how string) {
		t.Helper()
		a := mustLookup(t, s, name)
		if a.PasskeysOnly != want || want && len(a.Passkeys) != 2 || !want && len(a.Passkeys) != 0 {
			t.Fatalf("%s: Passkeys only %v with %d passkeys", how, a.PasskeysOnly, len(a.Passkeys))
		}
	}
	// Neither the phone nor a recovery code confirms anything, and the
	// recovery code stays.
	erin := mustLookup(t, s, "erin")
	later := now.Add(time.Minute)
	if s.consumeFactor(erin.ID, erin.Revision, otpCode(t, seeds["erin"], later.Unix()/30), later) == nil || s.consumeFactor(erin.ID, erin.Revision, codes["erin"][0], later) == nil {
		t.Fatal("a phone or recovery code was taken under Passkeys only")
	}
	if len(mustLookup(t, s, "erin").Recovery) != len(erin.Recovery) {
		t.Fatal("a recovery code was spent under Passkeys only")
	}
	// Reset access → Their phone.
	change, _ := resetAccess(now)
	if s.changeAccount(alice.ID, mustLookup(t, s, "bob").ID, change) != nil {
		t.Fatal("reset access refused")
	}
	on("bob", false, "Reset access")
	// Their password has nothing to do: no code is given.
	change, _ = passwordReset(now)
	if e := s.changeAccount(alice.ID, mustLookup(t, s, "carol").ID, change); e != errUsesPasskeysOnly {
		t.Fatalf("a password reset under Passkeys only: %v", e)
	}
	on("carol", true, "a refused password reset")
	// Both: start over.
	if _, e := s.startOverAccount(alice.ID, mustLookup(t, s, "carol").ID, accounts(t)[1].Password, now); e != nil {
		t.Fatal("start over refused")
	}
	on("carol", false, "starting over")
	// The console: a new password keeps it; a lost factor does not.
	if _, e := s.RecoverAccount("dave", bobPassword, false, false); e != nil {
		t.Fatal("console recovery refused")
	}
	on("dave", true, "the console's password recovery")
	if _, e := s.RecoverAccount("dave", bobPassword, true, false); e != nil {
		t.Fatal("console recovery refused")
	}
	on("dave", false, "the console's lost-factor recovery")
	// A restore, with every phone and passkey.
	restored, _, _, e := restoreStore(emptyDataDir(t), key, backupOf(t, s, now), now)
	if e != nil {
		t.Fatal("restore refused")
	}
	t.Cleanup(func() { _ = restored.Close() })
	if a, e := restored.lookup("erin"); e != nil || a.PasskeysOnly || len(a.Passkeys) != 0 {
		t.Fatal("a restore kept Passkeys only")
	}
}

func TestAccountRecordsHoldPasskeysOnlyAfterThePhone(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	// A record without passkeys keeps its earlier form.
	plain, e := json.Marshal(alice)
	if e != nil || bytes.Contains(plain, []byte(`"Handle"`)) || bytes.Contains(plain, []byte(`"Passkeys"`)) || bytes.Contains(plain, []byte(`"PasskeysOnly"`)) {
		t.Fatal("a record without passkeys gained fields")
	}
	// Ten passkeys at every limit still fit the record.
	full := alice
	full.Handle = randomBytes(t, 32)
	for i := range passkeyMax {
		id := bytes.Repeat([]byte{byte(i + 1)}, passkeyIDMax)
		full.Passkeys = append(full.Passkeys, storedPasskey{ID: id, Key: bigRSA(t, passkeyRSAMax), Alg: passkeyRS256, Name: strings.Repeat("<", passkeyNameMax), Synced: true, Count: 1<<32 - 1, Added: now.Unix(), Used: now.Unix()})
	}
	write := func(a durableAccount) error {
		if e := s.update(func(tx *bolt.Tx) error { return s.saveAccount(tx, a) }); e != nil {
			t.Fatal("fixture record not written")
		}
		_, e := s.lookup("alice")
		return e
	}
	if write(full) != nil {
		t.Fatal("ten passkeys at every limit did not read back")
	}
	full.PasskeysOnly = true
	if write(full) != nil {
		t.Fatal("Passkeys only with ten passkeys did not read back")
	}
	full.PasskeysOnly = false
	one := func(change func(p *storedPasskey)) durableAccount {
		a := alice
		a.Handle = randomBytes(t, 32)
		p := storedPasskey{ID: randomBytes(t, 32), Key: bigRSA(t, 2048), Alg: passkeyRS256, Name: "Laptop", Added: now.Unix()}
		change(&p)
		a.Passkeys = []storedPasskey{p}
		return a
	}
	for name, a := range map[string]durableAccount{
		"passkeys without a phone": func() durableAccount { a := one(func(*storedPasskey) {}); a.Seed = ""; return a }(),
		"passkeys without a handle": func() durableAccount {
			a := one(func(*storedPasskey) {})
			a.Handle = nil
			return a
		}(),
		"a short handle": func() durableAccount { a := one(func(*storedPasskey) {}); a.Handle = a.Handle[:31]; return a }(),
		"a handle alone, too long": func() durableAccount {
			a := alice
			a.Handle = randomBytes(t, 33)
			return a
		}(),
		"eleven passkeys": func() durableAccount {
			a := full
			a.Passkeys = append(append([]storedPasskey{}, full.Passkeys...), one(func(*storedPasskey) {}).Passkeys[0])
			return a
		}(),
		"the same ID twice": func() durableAccount {
			a := one(func(*storedPasskey) {})
			a.Passkeys = append(a.Passkeys, a.Passkeys[0])
			return a
		}(),
		// Passkeys only keeps two passkeys: one lost device still leaves a
		// way in.
		"Passkeys only with one passkey": func() durableAccount { a := one(func(*storedPasskey) {}); a.PasskeysOnly = true; return a }(),
		"Passkeys only with none":        func() durableAccount { a := alice; a.PasskeysOnly = true; return a }(),
		"no ID":                          one(func(p *storedPasskey) { p.ID = nil }),
		"an ID too long":                 one(func(p *storedPasskey) { p.ID = make([]byte, passkeyIDMax+1) }),
		"no key":                         one(func(p *storedPasskey) { p.Key = nil }),
		"a key too long":                 one(func(p *storedPasskey) { p.Key = make([]byte, passkeyKeyMax+1) }),
		"an unknown algorithm":           one(func(p *storedPasskey) { p.Alg = -35 }),
		"no name":                        one(func(p *storedPasskey) { p.Name = "" }),
		"a name too long":                one(func(p *storedPasskey) { p.Name = strings.Repeat("a", passkeyNameMax+1) }),
		"no time added":                  one(func(p *storedPasskey) { p.Added = 0 }),
		"a use before the past":          one(func(p *storedPasskey) { p.Used = -1 }),
	} {
		if write(a) == nil {
			t.Fatalf("%s: the record was read", name)
		}
	}
	if write(alice) != nil {
		t.Fatal("the plain record no longer reads")
	}
}
