package identity

import (
	"encoding/json"
	"regexp"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// modeOf is what the session tells this client about the mode: "" for
// anyone but an administrator.
func modeOf(t *testing.T, c *custodyClient) string {
	t.Helper()
	var data map[string]any
	if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &data) != nil {
		t.Fatal("session unreadable")
	}
	mode, said := data["mode"]
	if !said {
		return ""
	}
	if text, ok := mode.(string); ok && validMode(text) {
		return text
	}
	t.Fatalf("the session says the mode %v", mode)
	return ""
}

// installationOf is the Installation page's mode and count of other people.
func installationOf(t *testing.T, c *custodyClient) (string, int) {
	t.Helper()
	var view installationView
	if json.Unmarshal(c.expect("GET", "/api/installation", "", 200).Body.Bytes(), &view) != nil {
		t.Fatal("installation unreadable")
	}
	return view.Mode, view.Others
}

func chooseMode(c *custodyClient, mode string, status int) {
	c.t.Helper()
	c.expect("POST", "/api/mode/choose", inputJSON(map[string]string{"mode": mode}), status)
}
func moveMode(c *custodyClient, mode string, status int) {
	c.t.Helper()
	c.expect("POST", "/api/mode/change", inputJSON(map[string]string{"mode": mode}), status)
}

// pageStage is the layout a workspace page arrives in.
func pageStage(t *testing.T, c *custodyClient, path string) string {
	t.Helper()
	page := c.expect("GET", path, "", 200).Body.String()
	found := regexp.MustCompile(`data-stage="([^"]*)"`).FindAllStringSubmatch(page, -1)
	if len(found) != 1 {
		t.Fatalf("%s names a stage %d times", path, len(found))
	}
	return found[0][1]
}

// modeEntries is the record's mode entries, oldest first.
func modeEntries(t *testing.T, s *Store) []activityEntry {
	t.Helper()
	found := entries(t, s, activityFilter{Kinds: map[string]bool{"mode-chosen": true, "mode-changed": true}})
	for i, j := 0, len(found)-1; i < j; i, j = i+1, j-1 {
		found[i], found[j] = found[j], found[i]
	}
	return found
}

// A copy set up by this version asks once who it is for; a copy from before
// has no record and stays a team; a record that cannot be read shows as a
// team, and is not overwritten on a guess.
func TestTheModeIsAskedOnceAndReadSafely(t *testing.T) {
	f := adminFixture(t)
	if got := f.store.currentMode(); got != modeAsk {
		t.Fatalf("a new copy's mode is %q", got)
	}
	if got := modeOf(t, f.alice); got != modeAsk {
		t.Fatalf("the administrator was told %q", got)
	}
	// Every page arrives as the question alone, whatever its address; a
	// session still at its code arrives at its code.
	for _, path := range []string{"/", "/servers", "/users", "/installation"} {
		if got := pageStage(t, f.alice, path); got != "choose" {
			t.Fatalf("%s arrived as %q while the question waits", path, got)
		}
	}
	early := &custodyClient{t: t, l: f.l}
	early.login()
	if got := pageStage(t, early, "/servers"); got != "challenge" {
		t.Fatalf("a session at its code arrived as %q while the question waits", got)
	}
	early.session("challenge")
	if modeOf(t, early) != "" {
		t.Fatal("a session at its code was told the mode")
	}
	early.expect("POST", "/api/mode/choose", inputJSON(map[string]string{"mode": modePersonal}), 403)
	if f.store.currentMode() != modeAsk {
		t.Fatal("a session at its code answered the question")
	}
	// A move is not the first answer, and the first answer is not a move.
	moveMode(f.alice, modePersonal, 409)
	chooseMode(f.alice, "ask", 400)
	chooseMode(f.alice, "Personal", 400)
	f.alice.expect("POST", "/api/mode/choose", `{"mode":"personal","x":"y"}`, 400)
	f.alice.expect("POST", "/api/mode/other", inputJSON(map[string]string{"mode": modeTeam}), 404)
	f.alice.expect("GET", "/api/mode/choose", "", 404)
	if len(modeEntries(t, f.store)) != 0 || f.store.currentMode() != modeAsk {
		t.Fatal("a refused answer changed or recorded something")
	}
	// The first answer needs no fresh factor: it changes only the pages.
	f.advance(freshProof + time.Second)
	chooseMode(f.alice, modePersonal, 204)
	chooseMode(f.alice, modeTeam, 409)
	chooseMode(f.alice, modePersonal, 409)
	if got := modeOf(t, f.alice); got != modePersonal {
		t.Fatalf("after the answer the session says %q", got)
	}
	if got := pageStage(t, f.alice, "/servers"); got != "ready" {
		t.Fatalf("after the answer a page arrived as %q", got)
	}
	found := modeEntries(t, f.store)
	alice := mustLookup(t, f.store, "alice").ID
	if len(found) != 1 || found[0].Kind != "mode-chosen" || found[0].Detail["to"] != modePersonal || found[0].Actor != alice {
		t.Fatalf("recorded %+v", found)
	}

	// No record: a team, as before ADR 0021.
	if f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Delete(modeKey) }) != nil {
		t.Fatal("fixture delete failed")
	}
	if f.store.currentMode() != modeTeam || modeOf(t, f.alice) != modeTeam {
		t.Fatal("no record is not a team")
	}

	// A record that cannot be read: a team, and no move overwrites it.
	if f.store.update(func(tx *bolt.Tx) error { return f.store.putMode(tx, modePersonal, 0) }) != nil {
		t.Fatal("fixture write failed")
	}
	var sealed []byte
	_ = f.store.view(func(tx *bolt.Tx) error {
		sealed = append([]byte{}, tx.Bucket(installationBucket).Get(modeKey)...)
		return nil
	})
	tampered := append([]byte{}, sealed...)
	tampered[len(tampered)/2] ^= 1
	if f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Put(modeKey, tampered) }) != nil {
		t.Fatal("fixture write failed")
	}
	if f.store.currentMode() != modeTeam || modeOf(t, f.alice) != modeTeam {
		t.Fatal("a record that cannot be read is not a team")
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	moveMode(f.alice, modePersonal, 503)
	moveMode(f.alice, modeTeam, 503)
	var still []byte
	_ = f.store.view(func(tx *bolt.Tx) error {
		still = append([]byte{}, tx.Bucket(installationBucket).Get(modeKey)...)
		return nil
	})
	if string(still) != string(tampered) || len(modeEntries(t, f.store)) != 1 {
		t.Fatal("a record that cannot be read was overwritten, or a refusal recorded")
	}
}

// The way back to just me waits until nobody else has an account here: not
// a user, an approver, an auditor, another administrator, a blocked person
// or an invite. Nothing is recorded while it waits, and each move needs a
// fresh factor.
func TestJustMeWaitsUntilNobodyElseRemains(t *testing.T) {
	f := adminFixture(t)
	chooseMode(f.alice, modeTeam, 204)
	if mode, others := installationOf(t, f.alice); mode != modeTeam || others != 0 {
		t.Fatalf("installation says %q with %d others", mode, others)
	}
	// Each kind of other person refuses it alone, and deleting them allows it.
	f.advance(time.Minute)
	people := map[string]string{"user": roleUser, "approver": roleApprover, "auditor": roleAuditor, "admin": roleAdmin}
	for name, role := range people {
		_, a := f.person(name, role)
		if _, others := installationOf(t, f.alice); others != 1 {
			t.Fatalf("with %s the page counts %d others", name, others)
		}
		moveMode(f.alice, modePersonal, 409)
		f.alice.expect("DELETE", "/api/users/"+a.ID, "{}", 204)
	}
	_, blocked := f.person("blocked", roleUser)
	f.alice.expect("POST", "/api/users/"+blocked.ID+"/block", "{}", 204)
	moveMode(f.alice, modePersonal, 409)
	f.alice.expect("DELETE", "/api/users/"+blocked.ID, "{}", 204)
	invited, _ := invite(t, f.alice, "invited", "user", 200)
	moveMode(f.alice, modePersonal, 409)
	if _, others := installationOf(t, f.alice); others != 1 {
		t.Fatalf("with an invite waiting the page counts %d others", others)
	}
	if len(modeEntries(t, f.store)) != 1 || f.store.currentMode() != modeTeam {
		t.Fatal("a refused move changed or recorded something")
	}
	f.alice.expect("DELETE", "/api/users/"+invited, "{}", 204)

	// Alone again: a move needs a fresh factor, then goes through once.
	f.advance(freshProof + time.Second)
	moveMode(f.alice, modePersonal, 428)
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	moveMode(f.alice, modePersonal, 204)
	moveMode(f.alice, modePersonal, 409)
	moveMode(f.alice, modeTeam, 204)
	moveMode(f.alice, modePersonal, 204)
	found := modeEntries(t, f.store)
	alice := mustLookup(t, f.store, "alice").ID
	if len(found) != 4 || found[0].Kind != "mode-chosen" {
		t.Fatalf("recorded %+v", found)
	}
	for i, to := range []string{modePersonal, modeTeam, modePersonal} {
		if e := found[i+1]; e.Kind != "mode-changed" || e.Detail["to"] != to || e.Actor != alice {
			t.Fatalf("move %d recorded %+v", i, e)
		}
	}
	if got := modeOf(t, f.alice); got != modePersonal {
		t.Fatalf("after the moves the session says %q", got)
	}
}

// A second person shows the team pages at once, however they were added:
// invited through the API without the page, or at the server's console.
// The move is recorded with who made it, or no one for the console.
func TestASecondPersonShowsTheTeamPages(t *testing.T) {
	f := adminFixture(t)
	chooseMode(f.alice, modePersonal, 204)
	invited, _ := invite(t, f.alice, "invited", "user", 200)
	if f.store.currentMode() != modeTeam || modeOf(t, f.alice) != modeTeam {
		t.Fatal("an invite left the copy in Personal mode")
	}
	alice := mustLookup(t, f.store, "alice").ID
	found := modeEntries(t, f.store)
	if len(found) != 2 || found[1].Kind != "mode-changed" || found[1].Detail["to"] != modeTeam || found[1].Actor != alice {
		t.Fatalf("recorded %+v", found)
	}
	f.alice.expect("DELETE", "/api/users/"+invited, "{}", 204)
	moveMode(f.alice, modePersonal, 204)
	if _, e := f.store.CreateAccount("console", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	if f.store.currentMode() != modeTeam {
		t.Fatal("an account made at the console left the copy in Personal mode")
	}
	found = modeEntries(t, f.store)
	if last := found[len(found)-1]; len(found) != 4 || last.Kind != "mode-changed" || last.Detail["to"] != modeTeam || last.Actor != "" {
		t.Fatalf("recorded %+v", found)
	}
	// A person added before the question is answered answers it: a team.
	g := adminFixture(t)
	if _, e := g.store.CreateAccount("early", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	if g.store.currentMode() != modeTeam {
		t.Fatal("a second person left the question open")
	}
	chooseMode(g.alice, modePersonal, 409)
}

// Only an administrator is told the mode or changes it, and every team API
// answers the same in Personal mode: the mode is a view, not a boundary.
func TestTheModeIsAViewForAdministratorsOnly(t *testing.T) {
	f := adminFixture(t)
	chooseMode(f.alice, modeTeam, 204)
	for _, role := range []string{roleUser, roleApprover, roleAuditor} {
		c, a := f.person("p-"+map[string]string{roleUser: "user", roleApprover: "approver", roleAuditor: "auditor"}[role], role)
		if got := modeOf(t, c); got != "" {
			t.Fatalf("a %q was told the mode %q", role, got)
		}
		chooseMode(c, modePersonal, 403)
		moveMode(c, modePersonal, 403)
		f.alice.expect("DELETE", "/api/users/"+a.ID, "{}", 204)
	}
	(&custodyClient{t: t, l: f.l}).expect("POST", "/api/mode/change", inputJSON(map[string]string{"mode": modePersonal}), 401)
	paths := []string{"/api/users", "/api/requests", "/api/sessions", "/api/servers", "/api/backups", "/api/access", "/api/installation"}
	before := map[string]int{}
	for _, path := range paths {
		before[path] = f.alice.call("GET", path, "").Code
	}
	moveMode(f.alice, modePersonal, 204)
	for _, path := range paths {
		if got := f.alice.call("GET", path, "").Code; got != before[path] || got != 200 {
			t.Fatalf("%s answers %d in Personal mode, %d in a team", path, got, before[path])
		}
	}
	// Inviting is not refused by the mode either; it shows the team pages.
	invite(t, f.alice, "later", "user", 200)
}

// The mode is checked like every record in a backup, and a restore brings
// it back.
func TestTheModeIsBackedUpAndCheckedLikeEveryRecord(t *testing.T) {
	s, key, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	if s.setMode(alice.ID, modePersonal, true, activityEntry{Time: now.Unix(), Kind: "mode-chosen", Actor: alice.ID}) != nil {
		t.Fatal("the first answer was refused")
	}
	verify := func() error {
		return s.view(func(tx *bolt.Tx) error { _, e := s.verifyAll(tx); return e })
	}
	if e := verify(); e != nil {
		t.Fatalf("a store with the mode does not verify: %v", e)
	}
	restored, _, _, e := restoreStore(emptyDataDir(t), key, backupOf(t, s, now), now)
	if e != nil {
		t.Fatal("valid backup was not restored")
	}
	if got := restored.currentMode(); got != modePersonal {
		t.Fatalf("the restored copy's mode is %q", got)
	}
	_ = restored.Close()
	var sealed []byte
	_ = s.view(func(tx *bolt.Tx) error {
		sealed = append([]byte{}, tx.Bucket(installationBucket).Get(modeKey)...)
		return nil
	})
	tampered := append([]byte{}, sealed...)
	tampered[len(tampered)/2] ^= 1
	if s.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Put(modeKey, tampered) }) != nil {
		t.Fatal("fixture write failed")
	}
	if verify() == nil || s.currentMode() != modeTeam {
		t.Fatal("a tampered mode verified, or did not read as a team")
	}
}
