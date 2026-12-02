package identity

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

const foldersPath = "/api/servers/folders"

func folderPath(id string) string { return foldersPath + "/" + id }

func serversOf(t *testing.T, c *custodyClient) serversView {
	t.Helper()
	var v serversView
	if json.Unmarshal(c.expect("GET", "/api/servers", "", 200).Body.Bytes(), &v) != nil {
		t.Fatal("servers unreadable")
	}
	return v
}

func newFolder(t *testing.T, f *adminLab, name string) string {
	t.Helper()
	var made struct{ ID string }
	if json.Unmarshal(f.alice.expect("POST", foldersPath, inputJSON(map[string]string{"name": name}), 200).Body.Bytes(), &made) != nil || !validID(made.ID) {
		t.Fatal("no folder made")
	}
	return made.ID
}

func serverFolderOf(t *testing.T, f *adminLab, server string) string {
	t.Helper()
	var w webServer
	if f.store.view(func(tx *bolt.Tx) error { var e error; w, e = f.store.server(tx, server); return e }) != nil {
		t.Fatal("server unreadable")
	}
	return w.Folder
}

func recordedOf(t *testing.T, f *adminLab, kind string) []activityEntry {
	t.Helper()
	return entries(t, f.store, activityFilter{Kinds: map[string]bool{kind: true}})
}

// Only an administrator makes, renames and removes folders, with a factor
// proved within ten minutes, and each change is recorded; a name is plain,
// at most 60 characters, and the folders' own, ignoring case.
func TestFoldersAreAnAdministratorsAndRecorded(t *testing.T) {
	f, dave, bob, _, _ := liveFixture(t)
	name := inputJSON(map[string]string{"name": "Production"})
	bob.expect("POST", foldersPath, name, 403)
	dave.expect("POST", foldersPath, name, 403)
	for _, bad := range []string{`{"name":""}`, inputJSON(map[string]string{"name": strings.Repeat("x", 61)}), inputJSON(map[string]string{"name": " Production"}),
		inputJSON(map[string]string{"name": "Pro" + string(rune(0x202e)) + "ductio"}), `{"name":"x","extra":"y"}`, `{}`} {
		f.alice.expect("POST", foldersPath, bad, 400)
	}
	f.alice.expect("GET", foldersPath, "", 404)
	f.advance(freshProof)
	f.alice.expect("POST", foldersPath, name, 428)
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	production := newFolder(t, f, "Production")
	f.alice.expect("POST", foldersPath, inputJSON(map[string]string{"name": "production"}), 409)
	finance := newFolder(t, f, "Finance")
	// Sixty characters, whatever their width, is a name.
	wide := newFolder(t, f, strings.Repeat("ş", 60))
	if v := serversOf(t, f.alice); len(v.Folders) != 3 || v.Folders[0].ID != finance || v.Folders[1].ID != production || v.Folders[2].ID != wide {
		t.Fatalf("the folders in name order: %+v", v.Folders)
	}
	if v := serversOf(t, dave); len(v.Folders) != 3 {
		t.Fatal("an auditor does not see the folders")
	}
	f.alice.expect("POST", folderPath(production), inputJSON(map[string]string{"name": "finance"}), 409)
	f.alice.expect("POST", folderPath(strings.Repeat("a", 32)), name, 404)
	f.alice.expect("POST", folderPath("x"), name, 404)
	bob.expect("POST", folderPath(production), inputJSON(map[string]string{"name": "Live"}), 403)
	f.alice.expect("POST", folderPath(production), inputJSON(map[string]string{"name": "Live"}), 204)
	// The same name again changes and records nothing; a change of case is a rename.
	f.alice.expect("POST", folderPath(production), inputJSON(map[string]string{"name": "Live"}), 204)
	f.alice.expect("POST", folderPath(production), inputJSON(map[string]string{"name": "LIVE"}), 204)
	renamed := recordedOf(t, f, "server-folder-renamed")
	if len(renamed) != 2 || renamed[1].Detail["name"] != "Production" || renamed[1].Detail["to"] != "Live" || renamed[0].Detail["name"] != "Live" || renamed[0].Detail["to"] != "LIVE" {
		t.Fatalf("renames recorded %+v", renamed)
	}
	dave.expect("DELETE", folderPath(finance), "{}", 403)
	f.alice.expect("DELETE", folderPath(finance), `{"x":"y"}`, 400)
	f.alice.expect("DELETE", folderPath(finance), "{}", 204)
	f.alice.expect("DELETE", folderPath(finance), "{}", 404)
	alice := mustLookup(t, f.store, "alice").ID
	added, removed := recordedOf(t, f, "server-folder-made"), recordedOf(t, f, "server-folder-removed")
	if len(added) != 3 || added[2].Detail["name"] != "Production" || added[2].Actor != alice || len(removed) != 1 || removed[0].Detail["name"] != "Finance" {
		t.Fatalf("recorded %+v and %+v", added, removed)
	}
}

// Moving a server into a folder and out of one is recorded and changes
// nothing else: its accounts, who reaches it and its open sessions stay. A
// person sees the folder's name on their card, and a folder removed takes
// its servers out with it.
func TestFoldersArrangeServersAndGrantNothing(t *testing.T) {
	f, _, bob, account, _ := liveFixture(t)
	lease, raw, ctx, started := openLive(t, f.l, bob, account, "terminal")
	defer closeLive(f.l, lease, raw, ctx, started)
	production := newFolder(t, f, "Production")
	move := func(folder string, want int) {
		t.Helper()
		f.alice.expect("POST", "/api/servers/"+f.target.ID+"/folder", inputJSON(map[string]string{"folder": folder}), want)
	}
	before := rowsOf(t, bob)
	bob.expect("POST", "/api/servers/"+f.target.ID+"/folder", inputJSON(map[string]string{"folder": production}), 403)
	move("x", 400)
	move(strings.Repeat("a", 32), 404)
	f.alice.expect("POST", "/api/servers/"+strings.Repeat("b", 32)+"/folder", inputJSON(map[string]string{"folder": production}), 404)
	move(production, 204)
	move(production, 204) // already there: nothing written or recorded
	if got := serverFolderOf(t, f, f.target.ID); got != production {
		t.Fatalf("the server is in %q", got)
	}
	after := rowsOf(t, bob)
	if len(after) != len(before) || after[0].Folder != "Production" || after[0].Account != before[0].Account || after[0].Trust != before[0].Trust {
		t.Fatalf("before %+v, after %+v", before, after)
	}
	if ctx.Err() != nil || !mayUse(f, mustLookup(t, f.store, "bob").ID, account) {
		t.Fatal("a folder changed who reaches the server")
	}
	if v := serversOf(t, f.alice); v.Servers[0].Folder != production {
		t.Fatalf("the server list says %q", v.Servers[0].Folder)
	}
	moved := recordedOf(t, f, "server-moved")
	if len(moved) != 1 || moved[0].Detail["to"] != "Production" || moved[0].Server != f.target.ID {
		t.Fatalf("recorded %+v", moved)
	}
	// Renaming the folder renames every card's heading.
	f.alice.expect("POST", folderPath(production), inputJSON(map[string]string{"name": "Live"}), 204)
	if rows := rowsOf(t, bob); rows[0].Folder != "Live" {
		t.Fatalf("after the rename the card says %q", rows[0].Folder)
	}
	move("", 204)
	if moved := recordedOf(t, f, "server-moved"); len(moved) != 2 || moved[0].Detail != nil {
		t.Fatalf("leaving a folder recorded %+v", moved[0])
	}
	move(production, 204)
	f.alice.expect("DELETE", folderPath(production), "{}", 204)
	if got := serverFolderOf(t, f, f.target.ID); got != "" {
		t.Fatalf("the removed folder kept its server: %q", got)
	}
	if rows := rowsOf(t, bob); rows[0].Folder != "" || ctx.Err() != nil {
		t.Fatalf("after the folder went: %+v", rows[0])
	}
	if a, e := f.store.readServerAccount(f.target.ID, account); e != nil || len(a.People) != 1 {
		t.Fatal("removing a folder changed an account")
	}
}

// At most 64 folders; the largest list the rules allow is written and read
// back whole.
func TestTheFolderListIsBounded(t *testing.T) {
	f := adminFixture(t)
	alice := mustLookup(t, f.store, "alice").ID
	for i := 0; i < maxFolders; i++ {
		// Sixty characters that each escape to six bytes in the record.
		name := fmt.Sprintf("%02d", i) + strings.Repeat("<", maxFolderName-2)
		if _, e := f.store.addFolder(alice, name, f.now); e != nil {
			t.Fatalf("folder %d refused: %v", i, e)
		}
	}
	l, e := f.store.listFolders()
	if e != nil || len(l.Folders) != maxFolders {
		t.Fatalf("the largest list does not read back: %v", e)
	}
	if plain, _ := json.Marshal(l); len(plain) > maxFolderStore {
		t.Fatalf("the largest list is %d bytes, past the limit", len(plain))
	}
	f.alice.expect("POST", foldersPath, inputJSON(map[string]string{"name": "One more"}), 403)
	if l, _ := f.store.listFolders(); len(l.Folders) != maxFolders {
		t.Fatal("a 65th folder was kept")
	}
}

// putRawFolders stores a folder list as it is, past every check a write
// makes.
func putRawFolders(t *testing.T, s *Store, l folderList) {
	t.Helper()
	if s.update(func(tx *bolt.Tx) error {
		var revision uint64
		if b := tx.Bucket(installationBucket); b != nil && b.Get(foldersKey) != nil {
			old, r, e := s.unseal("installation", s.instance, s.instance, b.Get(foldersKey))
			if e != nil {
				return e
			}
			clear(old)
			revision = r
		}
		plain, e := json.Marshal(l)
		if e != nil {
			return e
		}
		b, e := tx.CreateBucketIfNotExists(installationBucket)
		if e != nil {
			return e
		}
		sealed, e := s.seal(tx, "installation", s.instance, s.instance, revision+1, plain)
		if e != nil {
			return e
		}
		return b.Put(foldersKey, sealed)
	}) != nil {
		t.Fatal("raw folder write failed")
	}
}

// A stored folder list or server that breaks the rules does not read, and
// stops a backup's check.
func TestStoredBadFoldersAreRefused(t *testing.T) {
	f := adminFixture(t)
	alice := mustLookup(t, f.store, "alice").ID
	good, e := f.store.addFolder(alice, "Production", f.now)
	if e != nil || f.store.setServerFolder(alice, f.target.ID, good) != nil {
		t.Fatal("fixture folder failed")
	}
	backupCheck := func() error {
		return f.store.view(func(tx *bolt.Tx) error { _, e := f.store.verifyAll(tx); return e })
	}
	if backupCheck() != nil {
		t.Fatal("a good store failed the backup's check")
	}
	one := serverFolder{ID: good, Name: "Production", SetBy: alice, Set: f.now.Unix()}
	for name, l := range map[string]folderList{
		"a name repeated in another case": {Folders: []serverFolder{one, {ID: strings.Repeat("c", 32), Name: "PRODUCTION", SetBy: alice, Set: 1}}},
		"an ID repeated":                  {Folders: []serverFolder{one, {ID: good, Name: "Finance", SetBy: alice, Set: 1}}},
		"an empty name":                   {Folders: []serverFolder{{ID: good, Name: "", SetBy: alice, Set: 1}}},
		"a name too long":                 {Folders: []serverFolder{{ID: good, Name: strings.Repeat("x", 61), SetBy: alice, Set: 1}}},
		"no one who set it":               {Folders: []serverFolder{{ID: good, Name: "Production", Set: 1}}},
		"an ID that is no ID":             {Folders: []serverFolder{{ID: "Production", Name: "Production", SetBy: alice, Set: 1}}},
		"no time set":                     {Folders: []serverFolder{{ID: good, Name: "Production", SetBy: alice}}},
	} {
		putRawFolders(t, f.store, l)
		if _, e := f.store.listFolders(); e == nil {
			t.Errorf("a list with %s reads", name)
		}
		if backupCheck() == nil {
			t.Errorf("a backup's check took a list with %s", name)
		}
	}
	// The server's folder gone from the list: the server does not read, in the
	// list or alone, and is never written with it.
	putRawFolders(t, f.store, folderList{})
	if _, e := f.store.listServers(); e == nil {
		t.Error("a server in a folder that is not listed reads")
	}
	if f.store.view(func(tx *bolt.Tx) error { _, e := f.store.server(tx, f.target.ID); return e }) == nil {
		t.Error("a server in a folder that is not listed reads alone")
	}
	if backupCheck() == nil {
		t.Error("a backup's check took a server in a folder that is not listed")
	}
	putRawFolders(t, f.store, folderList{Folders: []serverFolder{one}})
	if _, e := f.store.listServers(); e != nil || backupCheck() != nil {
		t.Fatal("the store does not read once its list is whole again")
	}
	// A server is never written into a folder that is not listed: the write
	// itself refuses, and nothing is stored.
	if f.store.update(func(tx *bolt.Tx) error {
		w, e := f.store.server(tx, f.target.ID)
		if e != nil {
			return e
		}
		w.Folder = strings.Repeat("e", 32)
		if f.store.saveServer(tx, w) == nil {
			return errDuplicate // written: roll it back and fail below
		}
		return nil
	}) != nil {
		t.Error("a server was written into a folder that is not listed")
	}
	if got := serverFolderOf(t, f, f.target.ID); got != good {
		t.Fatalf("the server's folder is %q", got)
	}
	// A server record names its folder by ID, and a removed marker none.
	var w webServer
	if f.store.view(func(tx *bolt.Tx) error { var e error; w, e = f.store.server(tx, f.target.ID); return e }) != nil || !w.valid() {
		t.Fatal("fixture server")
	}
	for name, change := range map[string]func(*webServer){
		"a folder that is no ID":       func(x *webServer) { x.Folder = "Production" },
		"a removed marker in a folder": func(x *webServer) { x.Removed, x.FromFile, x.AddedBy = true, true, "" },
	} {
		bad := w
		change(&bad)
		if bad.valid() {
			t.Errorf("a server with %s reads", name)
		}
	}
	// Sixty-five folders, each valid alone, are one too many.
	var many folderList
	for i := 0; i <= maxFolders; i++ {
		many.Folders = append(many.Folders, serverFolder{ID: fmt.Sprintf("%032x", i+1), Name: fmt.Sprintf("Folder %d", i), SetBy: alice, Set: 1})
	}
	if !(folderList{Folders: []serverFolder{one}}).valid() || many.valid() || !(folderList{Folders: many.Folders[:maxFolders]}).valid() {
		t.Fatal("the list's own check")
	}
}

// A server from the server file that is in a folder can still be removed:
// its marker keeps nothing of the folder.
func TestARemovedServerLeavesItsFolder(t *testing.T) {
	f := adminFixture(t)
	folder := newFolder(t, f, "Production")
	f.alice.expect("POST", "/api/servers/"+f.target.ID+"/folder", inputJSON(map[string]string{"folder": folder}), 204)
	f.alice.expect("DELETE", "/api/servers/"+f.target.ID, "{}", 204)
	var w webServer
	if f.store.view(func(tx *bolt.Tx) error { var e error; w, e = f.store.server(tx, f.target.ID); return e }) != nil {
		t.Fatal("the removed marker does not read")
	}
	if !w.Removed || w.Folder != "" {
		t.Fatalf("the marker: removed %v, folder %q", w.Removed, w.Folder)
	}
	if v := serversOf(t, f.alice); len(v.Servers) != 0 || len(v.Folders) != 1 {
		t.Fatalf("after removing it: %d servers, %d folders", len(v.Servers), len(v.Folders))
	}
}
