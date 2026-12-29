package identity

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Each saved choice is a write to the disk everybody's work waits for. One
// that is there already writes nothing, and nobody saves without end.
func TestSavingTheLookWritesOnlyChangesAndHasALimit(t *testing.T) {
	f := adminFixture(t)
	_, bob := f.person("bob", roleUser)
	carol, _ := f.person("carol", roleAuditor)
	state := func() (id int) {
		if f.store.view(func(tx *bolt.Tx) error { id = tx.ID(); return nil }) != nil {
			t.Fatal("the store did not read")
		}
		return id
	}
	paths := []struct {
		path string
		body map[string]string
	}{
		{"/api/preferences", map[string]string{"theme": "dark", "menu": "collapsed"}},
		{"/api/preferences/picture", map[string]string{"picture": "sharp"}},
		{"/api/preferences/servers", map[string]string{"view": "list"}},
		{"/api/preferences/text", map[string]string{"text": "125"}},
		{"/api/preferences/zoom", map[string]string{"zoom": "150"}},
	}
	for range 2 {
		for _, c := range paths {
			f.alice.expect("POST", c.path, inputJSON(c.body), 204)
		}
	}
	alice := mustLookup(t, f.store, "alice").ID
	if got := f.store.preferencesOf(alice); got != (preferences{Theme: "dark", Menu: "collapsed", Picture: "sharp", Servers: "list", Text: "125", Zoom: "150"}) {
		t.Fatalf("the look is %+v", got)
	}
	before := state()
	for _, c := range paths {
		f.alice.expect("POST", c.path, inputJSON(c.body), 204)
	}
	if state() != before {
		t.Fatal("the same choices were written again")
	}
	f.alice.expect("POST", "/api/preferences/zoom", inputJSON(map[string]string{"zoom": "175"}), 204)
	if state() != before+1 {
		t.Fatal("a change was not written")
	}

	// All five count together, a refused one too, and each person for themself.
	for i := 0; i < lookAttempts; i++ {
		c := paths[i%len(paths)]
		if i%7 == 0 {
			carol.expect("POST", c.path, inputJSON(map[string]string{"theme": "purple"}), 400)
		} else {
			carol.expect("POST", c.path, inputJSON(c.body), 204)
		}
	}
	before = state()
	for _, c := range paths {
		carol.expect("POST", c.path, inputJSON(c.body), 429)
	}
	carol.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 429)
	if state() != before {
		t.Fatal("a refused choice was written")
	}
	f.alice.expect("POST", "/api/preferences/zoom", inputJSON(map[string]string{"zoom": "200"}), 204)
	carol.expect("GET", "/", "", 200)
	f.advance(time.Minute)
	carol.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 204)

	// A look that does not read is written anew, also with its own choices.
	if f.store.setPreferences(bob.ID, preferences{Theme: "dark"}) != nil {
		t.Fatal("no look")
	}
	flipBit(t, f.store.db, preferenceBucket, preferenceKey(bob.ID))
	if f.store.setPreferences(bob.ID, preferences{}) != nil || len(damagedLooksOf(t, f.store)) != 0 {
		t.Fatal("a damaged look stays")
	}
}

func damagedLooksOf(t *testing.T, s *Store) (keys [][]byte) {
	t.Helper()
	if s.view(func(tx *bolt.Tx) error { keys = s.damagedLooks(tx); return nil }) != nil {
		t.Fatal("the store did not read")
	}
	return keys
}

// An account's chosen look arrives with every page, in its root tag, from a
// few fixed words. It is kept with the account on the server; the browser
// gets only a copy of the scheme for the sign-in page
// (TestChosenLookReachesEveryPage). Only a ready session of that account, with
// its request proof, can change it.
func TestLookIsKeptWithTheAccountAndArrivesWithThePage(t *testing.T) {
	l, store, c, _, _ := remoteFixture(t, "https://127.0.0.1:8443")
	rootTag := regexp.MustCompile(`<html[^>]*>`)
	root := func(client *custodyClient, path string) string {
		t.Helper()
		page := client.expect("GET", path, "", 200).Body.String()
		found := rootTag.FindAllString(page, -1)
		if len(found) != 1 {
			t.Fatalf("%s has %d root tags", path, len(found))
		}
		return found[0]
	}
	if got := root(c, "/"); got != `<html lang="en">` {
		t.Fatalf("a new account's pages arrived with a chosen look: %s", got)
	}
	choose := func(theme, menu string, status int) {
		t.Helper()
		c.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": theme, "menu": menu}), status)
	}
	choose("dark", "collapsed", 204)
	for _, path := range []string{"/", "/account", "/installation", "/users", "/servers", "/servers/" + strings.Repeat("c", 32)} {
		if got := root(c, path); got != `<html lang="en" data-theme="dark" data-menu="collapsed">` {
			t.Fatalf("%s arrived as %s", path, got)
		}
	}
	// Anything but the exact words, both together, changes nothing.
	for _, body := range []string{
		`{"theme":"light"}`, `{"menu":"open"}`, `{"theme":"Light","menu":"open"}`, `{"theme":"","menu":"open"}`, `{"theme":"auto","menu":"open"}`,
		`{"theme":"dark\" onload=\"x","menu":"open"}`, `{"theme":"light","menu":"hidden"}`, `{"theme":"light","menu":""}`,
		`{"theme":"light","menu":"open","owner":"x"}`, `{"theme":1,"menu":"open"}`, `{"theme":null,"menu":"open"}`,
		`{"theme":"light","menu":"open","theme":"dark"}`, `{"theme":"light","menu":"open"} {}`, `[]`, ``,
	} {
		c.expect("POST", "/api/preferences", body, 400)
	}
	if got := root(c, "/account"); got != `<html lang="en" data-theme="dark" data-menu="collapsed">` {
		t.Fatalf("a refused choice changed the look: %s", got)
	}
	// Only a ready session of this account, with its proof, chooses.
	proof := c.csrf
	c.csrf = "wrong"
	choose("light", "open", 403)
	c.csrf = proof
	(&custodyClient{t: t, l: l}).expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 401)
	if _, e := store.CreateAccount("bob", alicePassword); e != nil {
		t.Fatal("second account failed")
	}
	enrollFixture(t, store, "bob", time.Now())
	bob := &custodyClient{t: t, l: l}
	bob.expect("POST", "/api/session", inputJSON(map[string]string{"username": "bob", "password": alicePassword}), 204)
	bob.session("challenge")
	bob.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 403)
	// Another account's pages keep their own look.
	if got := root(bob, "/"); got != `<html lang="en">` {
		t.Fatalf("another account's page arrived as %s", got)
	}
	if got := root(c, "/"); got != `<html lang="en" data-theme="dark" data-menu="collapsed">` {
		t.Fatalf("someone else's choice changed this account's look: %s", got)
	}
	// And back: light, then the system's again.
	choose("light", "open", 204)
	if got := root(c, "/"); got != `<html lang="en" data-theme="light">` {
		t.Fatalf("light arrived as %s", got)
	}
	choose("system", "open", 204)
	if got := root(c, "/"); got != `<html lang="en">` {
		t.Fatalf("following the system arrived as %s", got)
	}
}

// How the Servers page lays out its servers, a card or a line each, is kept
// with the account like the look and arrives in the root tag of every page,
// only as the one fixed word. Choosing it keeps the look, and choosing the
// look keeps it. Only a ready session of that account, with its request
// proof, changes it, and only to one of the two words.
func TestServersViewIsKeptWithTheAccountAndArrivesWithThePage(t *testing.T) {
	l, store, c, _, _ := remoteFixture(t, "https://127.0.0.1:8443")
	rootTag := regexp.MustCompile(`<html[^>]*>`)
	root := func(client *custodyClient, path string) string {
		t.Helper()
		found := rootTag.FindAllString(client.expect("GET", path, "", 200).Body.String(), -1)
		if len(found) != 1 {
			t.Fatalf("%s has %d root tags", path, len(found))
		}
		return found[0]
	}
	alice := mustLookup(t, store, "alice").ID
	view := func(word string, status int) {
		t.Helper()
		c.expect("POST", "/api/preferences/servers", inputJSON(map[string]string{"view": word}), status)
	}
	if got := root(c, "/servers"); strings.Contains(got, "data-servers") {
		t.Fatalf("a new account's Servers page arrived as a list: %s", got)
	}
	c.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "dark", "menu": "collapsed"}), 204)
	view("list", 204)
	for _, path := range []string{"/", "/servers", "/servers/" + strings.Repeat("c", 32), "/accounts", "/account"} {
		if got := root(c, path); got != `<html lang="en" data-theme="dark" data-menu="collapsed" data-servers="list">` {
			t.Fatalf("%s arrived as %s", path, got)
		}
	}
	// The look and the view keep each other.
	c.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 204)
	if got := store.preferencesOf(alice); got != (preferences{Theme: "light", Servers: "list"}) {
		t.Fatalf("choosing the look changed the view: %+v", got)
	}
	view("list", 204)
	if got := store.preferencesOf(alice); got != (preferences{Theme: "light", Servers: "list"}) {
		t.Fatalf("choosing the view changed the look: %+v", got)
	}
	// Anything but one of the two exact words changes nothing.
	for _, body := range []string{
		`{"view":"List"}`, `{"view":"grid"}`, `{"view":"table"}`, `{"view":""}`, `{"view":" list"}`, `{"view":"list\" onload=\"x"}`, `{"view":"list\u0000"}`,
		`{"view":1}`, `{"view":true}`, `{"view":null}`, `{"view":["list"]}`, `{"view":"list","theme":"dark"}`, `{"view":"cards","view":"list"}`,
		`{"servers":"list"}`, `{"view":"cards"} {}`, `{"view":"cards"` + strings.Repeat(" ", 64) + `}`, `{}`, `[]`, ``,
	} {
		c.expect("POST", "/api/preferences/servers", body, 400)
	}
	// Only a POST chooses.
	for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		if got := c.call(method, "/api/preferences/servers", inputJSON(map[string]string{"view": "cards"})).Code; got < 400 {
			t.Fatalf("%s answered %d", method, got)
		}
	}
	if got := root(c, "/servers"); got != `<html lang="en" data-theme="light" data-servers="list">` {
		t.Fatalf("a refused word or method changed the view: %s", got)
	}
	// Only a ready session of this account, with its proof, chooses.
	proof := c.csrf
	c.csrf = "wrong"
	view("cards", 403)
	c.csrf = proof
	(&custodyClient{t: t, l: l}).expect("POST", "/api/preferences/servers", inputJSON(map[string]string{"view": "cards"}), 401)
	if _, e := store.CreateAccount("bob", alicePassword); e != nil {
		t.Fatal("second account failed")
	}
	enrollFixture(t, store, "bob", time.Now())
	bob := &custodyClient{t: t, l: l}
	bob.expect("POST", "/api/session", inputJSON(map[string]string{"username": "bob", "password": alicePassword}), 204)
	bob.session("challenge")
	bob.expect("POST", "/api/preferences/servers", inputJSON(map[string]string{"view": "list"}), 403)
	if got := root(bob, "/"); got != `<html lang="en">` {
		t.Fatalf("another account's page arrived as %s", got)
	}
	if got := root(c, "/servers"); got != `<html lang="en" data-theme="light" data-servers="list">` {
		t.Fatalf("a refused request changed the view: %s", got)
	}
	// The store keeps only the one word.
	for _, bad := range []string{"cards", "List", "table", `list" x="`} {
		if store.setPreferences(alice, preferences{Servers: bad}) == nil {
			t.Fatalf("the store kept the view %q", bad)
		}
	}
	// Cards again is no word at all.
	view("cards", 204)
	if got := root(c, "/servers"); got != `<html lang="en" data-theme="light">` {
		t.Fatalf("cards arrived as %s", got)
	}
	if got := store.preferencesOf(alice); got != (preferences{Theme: "light"}) {
		t.Fatalf("cards left %+v", got)
	}
}

// The sign-in page is drawn before anyone signs in, so it cannot ask the
// account. It takes the scheme from the browser's copy of the choice: one
// cookie holding one of two words, written by this server with the
// workspace's pages and with every change. Session pages and the closed page
// take the account's choice itself.
func TestChosenLookReachesEveryPage(t *testing.T) {
	l, _, c, record, _ := remoteFixture(t, "https://127.0.0.1:8443")
	rootTag := regexp.MustCompile(`<html[^>]*>`)
	root := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		found := rootTag.FindAllString(w.Body.String(), -1)
		if len(found) != 1 {
			t.Fatalf("the page has %d root tags", len(found))
		}
		return found[0]
	}
	copies := func(w *httptest.ResponseRecorder) []*http.Cookie {
		var found []*http.Cookie
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name == lookCookie {
				found = append(found, cookie)
			}
		}
		return found
	}
	// A request as a browser sends it, with the session's cookie when there
	// is one and the raw Cookie header it holds besides.
	get := func(path, held string, session bool, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", l.origin+path, nil)
		r.RemoteAddr, r.TLS = "127.0.0.1:9876", &tls.ConnectionState{Version: tls.VersionTLS13}
		if held != "" {
			r.Header.Add("Cookie", held)
		}
		if session {
			r.AddCookie(c.cookie)
		}
		w := httptest.NewRecorder()
		l.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("GET %s with %q: got %d want %d", path, held, w.Code, status)
		}
		return w
	}
	choose := func(theme string) *http.Cookie {
		t.Helper()
		found := copies(c.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": theme, "menu": "open"}), 204))
		if len(found) != 1 || !found[0].Secure || !found[0].HttpOnly || found[0].SameSite != http.SameSiteStrictMode || found[0].Path != "/" {
			t.Fatalf("choosing %s wrote %+v", theme, found)
		}
		return found[0]
	}
	// Following the system writes nothing, and the sign-in page has no scheme.
	if found := copies(get("/", "", true, 200)); len(found) != 0 {
		t.Fatalf("following the system wrote %+v", found)
	}
	if got := root(get("/login", "", false, 200)); got != `<html lang="en">` {
		t.Fatalf("the sign-in page arrived as %s", got)
	}
	// A choice writes its copy at once, and the sign-in page takes it.
	dark := choose("dark")
	if dark.Value != "dark" || dark.MaxAge <= 0 {
		t.Fatalf("dark wrote %+v", dark)
	}
	if got := root(get("/login", "keybash-look=dark", false, 200)); got != `<html lang="en" data-theme="dark">` {
		t.Fatalf("the sign-in page arrived as %s", got)
	}
	// A workspace page writes the copy when the browser's differs, and only then.
	for held, want := range map[string]int{"": 1, "keybash-look=light": 1, "keybash-look=Dark": 1, "keybash-look=dark": 0} {
		found := copies(get("/servers", held, true, 200))
		if len(found) != want || want == 1 && found[0].Value != "dark" {
			t.Fatalf("a workspace page with %q wrote %+v", held, found)
		}
	}
	// Only one of the two words, from exactly one cookie, reaches the page.
	for _, held := range []string{
		"keybash-look=Dark", "keybash-look=system", "keybash-look=", `keybash-look=dark" onload="x`, "keybash-look=dark%22", "keybash-look=dark; keybash-look=dark",
		"keybash-look=dark; keybash-look=light", "keybash-looks=dark", "Keybash-Look=dark",
	} {
		if got := root(get("/login", held, false, 200)); got != `<html lang="en">` {
			t.Fatalf("the sign-in page with %q arrived as %s", held, got)
		}
	}
	// Each side holds on its own: the reader takes only the two words, and
	// the writer writes nothing else, on exactly one root tag.
	page := []byte("<!doctype html>\n" + workspaceRoot + "<head>")
	for _, word := range []string{"Dark", "system", "auto", "light%20", `dark" onload="x`, "x"} {
		r := httptest.NewRequest("GET", l.origin+"/login", nil)
		r.Header.Set("Cookie", lookCookie+"="+word)
		if got := requestLook(r); got != "" {
			t.Fatalf("the copy %q was read as %q", word, got)
		}
		if got, ok := withLook(page, word); !ok || !bytes.Equal(got, page) {
			t.Fatalf("%q was written on the page: %s", word, got)
		}
	}
	for _, bad := range []string{"<html>", workspaceRoot + workspaceRoot, `<html lang="en" data-theme="dark">`} {
		if _, ok := withLook([]byte(bad), "dark"); ok {
			t.Fatalf("a page with the root tags %q was drawn", bad)
		}
	}
	// Session pages and the closed page follow the account, whatever the
	// browser holds.
	choose("light")
	for path, status := range map[string]int{"/remote/rdp/" + record: 200, "/remote/ssh/" + record: 404, "/remote/rdp/" + strings.Repeat("d", 32): 404} {
		if got := root(get(path, "keybash-look=dark", true, status)); got != `<html lang="en" data-theme="light">` {
			t.Fatalf("%s arrived as %s", path, got)
		}
	}
	// Following the system again takes the copy away.
	if system := choose("system"); system.Value != "" || system.MaxAge >= 0 {
		t.Fatalf("following the system wrote %+v", system)
	}
	if got := root(get("/remote/rdp/"+record, "keybash-look=dark", true, 200)); got != `<html lang="en">` {
		t.Fatalf("a session page arrived as %s", got)
	}
}

// How an account's desktops open on a scaled screen is kept with the account
// too, chosen as one fixed word, and reaches only its desktop pages' body tag.
// Choosing it keeps the look, and choosing the look keeps it.
func TestDesktopPictureIsKeptWithTheAccountAndArrivesWithTheDesktop(t *testing.T) {
	l, store, c, record, _ := remoteFixture(t, "https://127.0.0.1:8443")
	body := regexp.MustCompile(`<body[^>]*>`)
	desktop := func(client *custodyClient) string {
		t.Helper()
		found := body.FindAllString(client.expect("GET", "/remote/rdp/"+record, "", 200).Body.String(), -1)
		if len(found) != 1 {
			t.Fatalf("the desktop page has %d body tags", len(found))
		}
		return found[0]
	}
	picture := func(word string, status int) {
		t.Helper()
		c.expect("POST", "/api/preferences/picture", inputJSON(map[string]string{"picture": word}), status)
	}
	if got := desktop(c); strings.Contains(got, "data-picture") {
		t.Fatalf("a new account's desktop arrived with a picture: %s", got)
	}
	c.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "dark", "menu": "collapsed"}), 204)
	picture("sharp", 204)
	if got := desktop(c); strings.Count(got, `data-picture="sharp"`) != 1 {
		t.Fatalf("sharp arrived as %s", got)
	}
	if got := store.preferencesOf(mustLookup(t, store, "alice").ID); got != (preferences{Theme: "dark", Menu: "collapsed", Picture: "sharp"}) {
		t.Fatalf("choosing the picture changed the look: %+v", got)
	}
	c.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 204)
	if got := desktop(c); strings.Count(got, `data-picture="sharp"`) != 1 {
		t.Fatalf("choosing the look lost the picture: %s", got)
	}
	// Anything but one exact word changes nothing.
	for _, bad := range []string{
		`{"picture":"Sharp"}`, `{"picture":""}`, `{"picture":"none"}`, `{"picture":"sharp\" onload=\"x"}`, `{"picture":1}`, `{"picture":null}`,
		`{"picture":"smooth","theme":"dark"}`, `{"picture":"smooth","picture":"sharp"}`, `{"picture":"smooth"} {}`, `{}`, `[]`, ``,
	} {
		c.expect("POST", "/api/preferences/picture", bad, 400)
	}
	if got := desktop(c); strings.Count(got, `data-picture="sharp"`) != 1 {
		t.Fatalf("a refused word changed the picture: %s", got)
	}
	// Only a ready session of this account, with its proof, chooses.
	proof := c.csrf
	c.csrf = "wrong"
	picture("smooth", 403)
	c.csrf = proof
	(&custodyClient{t: t, l: l}).expect("POST", "/api/preferences/picture", inputJSON(map[string]string{"picture": "smooth"}), 401)
	picture("smooth", 204)
	if got := desktop(c); strings.Count(got, `data-picture="smooth"`) != 1 || strings.Contains(got, "sharp") {
		t.Fatalf("smooth arrived as %s", got)
	}
	// Auto leaves the choice to the page again.
	picture("auto", 204)
	if got := desktop(c); strings.Contains(got, "data-picture") {
		t.Fatalf("auto arrived as %s", got)
	}
	if got := store.preferencesOf(mustLookup(t, store, "alice").ID); got != (preferences{Theme: "light"}) {
		t.Fatalf("auto left %+v", got)
	}
}

// The look is a sealed record under the account's own name: it reads for that
// account only, refuses to be written over when it cannot be read, travels
// in a backup, and goes when the account goes.
func TestLookRecordIsSealedOwnedAndGoesWithTheAccount(t *testing.T) {
	s, key, _ := bootstrapped(t)
	now := time.Now()
	alice, _, _ := enrollFixture(t, s, "alice", now)
	if _, e := s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("fixture second account refused")
	}
	bob, _ := s.lookup("bob")
	for _, bad := range []preferences{{Theme: "Dark"}, {Theme: "system"}, {Menu: "open"}, {Theme: `dark" x="`}, {Picture: "Sharp"}, {Picture: "auto"}, {Picture: `sharp" x="`}, {Servers: "cards"}, {Servers: "List"}} {
		if s.setPreferences(alice.ID, bad) == nil {
			t.Fatalf("%+v was saved", bad)
		}
	}
	if s.setPreferences(stringsRepeat("f", 32), preferences{Theme: "dark"}) == nil || s.setPreferences("alice", preferences{Theme: "dark"}) == nil {
		t.Fatal("a look was saved for no account")
	}
	if s.setPreferences(alice.ID, preferences{Theme: "dark", Menu: "collapsed", Servers: "list"}) != nil || s.setPreferences(bob.ID, preferences{Theme: "light"}) != nil {
		t.Fatal("valid looks refused")
	}
	if got := s.preferencesOf(alice.ID); got != (preferences{Theme: "dark", Menu: "collapsed", Servers: "list"}) {
		t.Fatalf("alice reads %+v", got)
	}
	var raw []byte
	_ = s.view(func(tx *bolt.Tx) error {
		raw = bytes.Clone(tx.Bucket(preferenceBucket).Get(lookKey(alice.ID, alice.ID)))
		return nil
	})
	if len(raw) == 0 || bytes.Contains(raw, []byte("dark")) || bytes.Contains(raw, []byte("collapsed")) || bytes.Contains(raw, []byte("servers")) {
		t.Fatal("the look is not sealed")
	}
	put := func(k []byte, v []byte) {
		t.Helper()
		if s.update(func(tx *bolt.Tx) error {
			if v == nil {
				return tx.Bucket(preferenceBucket).Delete(k)
			}
			return tx.Bucket(preferenceBucket).Put(k, v)
		}) != nil {
			t.Fatal("fixture write failed")
		}
	}
	// Alice's record under Bob's name does not read, and neither does one
	// under her name with his ID. No backup carries either.
	var bobs []byte
	_ = s.view(func(tx *bolt.Tx) error {
		bobs = bytes.Clone(tx.Bucket(preferenceBucket).Get(lookKey(bob.ID, bob.ID)))
		return nil
	})
	put(lookKey(bob.ID, bob.ID), raw)
	if got := s.preferencesOf(bob.ID); got != (preferences{}) {
		t.Fatalf("a moved record read as %+v", got)
	}
	if summary, e := s.Backup(&bytes.Buffer{}, now); e != nil || summary.DamagedLooks != 1 {
		t.Fatalf("a store with a moved look: %+v, %v", summary, e)
	}
	// The next choice takes its place, and keeps nothing of alice's.
	if s.changePreferences(bob.ID, func(p *preferences) { p.Theme = "dark" }) != nil || s.preferencesOf(bob.ID) != (preferences{Theme: "dark"}) {
		t.Fatalf("a new choice over it reads %+v", s.preferencesOf(bob.ID))
	}
	put(lookKey(bob.ID, bob.ID), bobs)
	put(lookKey(alice.ID, alice.ID), nil)
	put(lookKey(alice.ID, bob.ID), raw)
	if summary, e := s.Backup(&bytes.Buffer{}, now); e != nil || summary.DamagedLooks != 1 {
		t.Fatalf("a store with a look under another account's ID: %+v, %v", summary, e)
	}
	put(lookKey(alice.ID, bob.ID), nil)
	put(lookKey(alice.ID, alice.ID), raw)
	// A backup carries both looks; a restore brings them back.
	data := backupOf(t, s, now)
	restored, _, _, e := restoreStore(emptyDataDir(t), key, data, now)
	if e != nil {
		t.Fatal("a backup with looks was not restored")
	}
	if restored.preferencesOf(alice.ID) != (preferences{Theme: "dark", Menu: "collapsed", Servers: "list"}) || restored.preferencesOf(bob.ID) != (preferences{Theme: "light"}) {
		t.Fatal("the looks did not survive restore")
	}
	_ = restored.Close()
	// Deleting Bob takes his look with him.
	if s.deleteAccount(alice.ID, bob.ID) != nil {
		t.Fatal("fixture account deletion refused")
	}
	_ = s.view(func(tx *bolt.Tx) error {
		raw = tx.Bucket(preferenceBucket).Get(lookKey(bob.ID, bob.ID))
		return nil
	})
	if raw != nil {
		t.Fatal("a deleted account's look stayed")
	}
	if _, e := s.Backup(&bytes.Buffer{}, now); e != nil {
		t.Fatal("the store after deletion did not back up")
	}
}

func stringsRepeat(s string, n int) string { return string(bytes.Repeat([]byte(s), n)) }

// lookKey is where a look is kept: under its owner, and an ID that must be
// the owner's own.
func lookKey(owner, id string) []byte { return []byte(owner + "/" + id) }

// A terminal's text size is kept with the account too, chosen as one of the
// terminal page's steps, and reaches only its terminal pages' body tag.
// Choosing it keeps the look and the picture, and choosing those keeps it.
func TestTerminalTextSizeIsKeptWithTheAccountAndArrivesWithTheTerminal(t *testing.T) {
	f, scans := serversFixture(t)
	server, _ := addServerFixture(t, f.alice, scans, "Web", "10.20.0.7:22")
	bob, b := f.person("bob", roleUser)
	account := accountFixture(t, f.l, server, "deploy", "", b.ID)
	body := regexp.MustCompile(`<body[^>]*>`)
	page := func(path string) string {
		t.Helper()
		found := body.FindAllString(bob.expect("GET", path, "", 200).Body.String(), -1)
		if len(found) != 1 {
			t.Fatalf("%s has %d body tags", path, len(found))
		}
		return found[0]
	}
	terminal := func() string { t.Helper(); return page("/remote/ssh/" + account) }
	text := func(word string, status int) {
		t.Helper()
		bob.expect("POST", "/api/preferences/text", inputJSON(map[string]string{"text": word}), status)
	}
	if got := terminal(); strings.Contains(got, "data-text") {
		t.Fatalf("a new account's terminal arrived with a text size: %s", got)
	}
	bob.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "dark", "menu": "collapsed"}), 204)
	bob.expect("POST", "/api/preferences/picture", inputJSON(map[string]string{"picture": "sharp"}), 204)
	for _, word := range []string{"80", "90", "110", "125", "150", "175", "200"} {
		text(word, 204)
		if got := terminal(); strings.Count(got, `data-text="`+word+`"`) != 1 || strings.Count(got, "data-text") != 1 {
			t.Fatalf("%s arrived as %s", word, got)
		}
	}
	if got := f.store.preferencesOf(b.ID); got != (preferences{Theme: "dark", Menu: "collapsed", Picture: "sharp", Text: "200"}) {
		t.Fatalf("choosing the text size changed the rest: %+v", got)
	}
	bob.expect("POST", "/api/preferences", inputJSON(map[string]string{"theme": "light", "menu": "open"}), 204)
	bob.expect("POST", "/api/preferences/picture", inputJSON(map[string]string{"picture": "auto"}), 204)
	if got := terminal(); strings.Count(got, `data-text="200"`) != 1 {
		t.Fatalf("choosing the look and the picture lost the text size: %s", got)
	}
	// It reaches no other page.
	if got := page("/"); strings.Contains(got, "data-text") {
		t.Fatalf("the workspace arrived with a text size: %s", got)
	}
	// A desktop's zoom is kept apart and never reaches a terminal.
	bob.expect("POST", "/api/preferences/zoom", inputJSON(map[string]string{"zoom": "150"}), 204)
	if got := terminal(); strings.Contains(got, "data-zoom") || strings.Count(got, `data-text="200"`) != 1 {
		t.Fatalf("a desktop's zoom reached the terminal: %s", got)
	}
	// Anything but one exact step changes nothing.
	for _, bad := range []string{
		`{"text":"100%"}`, `{"text":"120"}`, `{"text":""}`, `{"text":"080"}`, `{"text":" 90"}`, `{"text":"90\" onload=\"x"}`, `{"text":110}`, `{"text":null}`,
		`{"text":"110","theme":"dark"}`, `{"text":"110","text":"90"}`, `{"text":"110"} {}`, `{}`, `[]`, ``,
	} {
		bob.expect("POST", "/api/preferences/text", bad, 400)
	}
	if got := terminal(); strings.Count(got, `data-text="200"`) != 1 {
		t.Fatalf("a refused word changed the text size: %s", got)
	}
	// Only a ready session of this account, with its proof, chooses.
	proof := bob.csrf
	bob.csrf = "wrong"
	text("90", 403)
	bob.csrf = proof
	(&custodyClient{t: t, l: f.l}).expect("POST", "/api/preferences/text", inputJSON(map[string]string{"text": "90"}), 401)
	if got := terminal(); strings.Count(got, `data-text="200"`) != 1 {
		t.Fatalf("a refused request changed the text size: %s", got)
	}
	// The store keeps only a step.
	if f.store.setPreferences(b.ID, preferences{Text: "120"}) == nil {
		t.Fatal("the store kept a text size that is no step")
	}
	// 100 is the page's own size again.
	text("100", 204)
	if got := terminal(); strings.Contains(got, "data-text") {
		t.Fatalf("100 arrived as %s", got)
	}
	if got := f.store.preferencesOf(b.ID); got != (preferences{Theme: "light", Zoom: "150"}) {
		t.Fatalf("100 left %+v", got)
	}
}

// A desktop's zoom is kept with the account the same way, as one of the
// desktop page's steps, and reaches only its desktop pages' body tag. A
// terminal's text size and a desktop's zoom are kept apart.
func TestDesktopZoomIsKeptWithTheAccountAndArrivesWithTheDesktop(t *testing.T) {
	l, store, c, record, _ := remoteFixture(t, "https://127.0.0.1:8443")
	body := regexp.MustCompile(`<body[^>]*>`)
	desktop := func() string {
		t.Helper()
		found := body.FindAllString(c.expect("GET", "/remote/rdp/"+record, "", 200).Body.String(), -1)
		if len(found) != 1 {
			t.Fatalf("the desktop page has %d body tags", len(found))
		}
		return found[0]
	}
	zoom := func(word string, status int) {
		t.Helper()
		c.expect("POST", "/api/preferences/zoom", inputJSON(map[string]string{"zoom": word}), status)
	}
	if got := desktop(); strings.Contains(got, "data-zoom") {
		t.Fatalf("a new account's desktop arrived with a zoom: %s", got)
	}
	c.expect("POST", "/api/preferences/text", inputJSON(map[string]string{"text": "150"}), 204)
	if got := desktop(); strings.Contains(got, "data-zoom") || strings.Contains(got, "data-text") {
		t.Fatalf("a terminal's text size reached the desktop: %s", got)
	}
	c.expect("POST", "/api/preferences/picture", inputJSON(map[string]string{"picture": "sharp"}), 204)
	for _, word := range []string{"110", "125", "150", "175", "200"} {
		zoom(word, 204)
		if got := desktop(); strings.Count(got, `data-zoom="`+word+`"`) != 1 || strings.Count(got, "data-zoom") != 1 || !strings.Contains(got, `data-picture="sharp"`) {
			t.Fatalf("%s arrived as %s", word, got)
		}
	}
	owner := mustLookup(t, store, "alice").ID
	if got := store.preferencesOf(owner); got != (preferences{Picture: "sharp", Text: "150", Zoom: "200"}) {
		t.Fatalf("choosing the zoom changed the rest: %+v", got)
	}
	// It reaches no other page.
	if got := body.FindString(c.expect("GET", "/", "", 200).Body.String()); strings.Contains(got, "data-zoom") {
		t.Fatalf("the workspace arrived with a zoom: %s", got)
	}
	// Anything but one exact step changes nothing; a terminal's smaller steps
	// are no zoom.
	for _, bad := range []string{
		`{"zoom":"80"}`, `{"zoom":"90"}`, `{"zoom":"100%"}`, `{"zoom":"120"}`, `{"zoom":""}`, `{"zoom":"0110"}`, `{"zoom":"110\" onload=\"x"}`, `{"zoom":150}`, `{"zoom":null}`,
		`{"zoom":"150","text":"150"}`, `{"zoom":"110","zoom":"125"}`, `{"text":"150"}`, `{"zoom":"110"} {}`, `{}`, `[]`, ``,
	} {
		c.expect("POST", "/api/preferences/zoom", bad, 400)
	}
	if got := desktop(); strings.Count(got, `data-zoom="200"`) != 1 {
		t.Fatalf("a refused word changed the zoom: %s", got)
	}
	// Only a ready session of this account, with its proof, chooses.
	proof := c.csrf
	c.csrf = "wrong"
	zoom("110", 403)
	c.csrf = proof
	(&custodyClient{t: t, l: l}).expect("POST", "/api/preferences/zoom", inputJSON(map[string]string{"zoom": "110"}), 401)
	if got := desktop(); strings.Count(got, `data-zoom="200"`) != 1 {
		t.Fatalf("a refused request changed the zoom: %s", got)
	}
	// The store keeps only a step.
	if store.setPreferences(owner, preferences{Zoom: "90"}) == nil {
		t.Fatal("the store kept a zoom that is no step")
	}
	// 100 is the page's own zoom again, and the text size stays.
	zoom("100", 204)
	if got := desktop(); strings.Contains(got, "data-zoom") {
		t.Fatalf("100 arrived as %s", got)
	}
	if got := store.preferencesOf(owner); got != (preferences{Picture: "sharp", Text: "150"}) {
		t.Fatalf("100 left %+v", got)
	}
}
