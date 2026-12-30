package identity

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Which characters are hidden grows with Unicode, so a rule for what may be
// typed is no rule for what may be read: a name or reason from before it grew
// leaves its record whole, the pages working and the next start possible. It
// is taken from nobody again.
func TestATextFromBeforeTheRuleGrewStaysReadable(t *testing.T) {
	const old = "Web \u2764\ufe0f" // a heart, and the mark that colours it
	f := adminFixture(t)
	s, admin := f.store, mustLookup(t, f.store, "alice").ID
	folder, _ := randomID()
	reseal := func(tx *bolt.Tx, bucket []byte, kind string, change func(plain []byte) any) error {
		b := tx.Bucket(bucket)
		k, v := b.Cursor().First()
		plain, revision, e := s.unseal(kind, string(k), string(k), v)
		if e != nil {
			return e
		}
		plain, _ = json.Marshal(change(plain))
		sealed, e := s.seal(tx, kind, string(k), string(k), revision+1, plain)
		if e != nil {
			return e
		}
		return b.Put(k, sealed)
	}
	if e := s.update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(installationBucket)
		if e != nil {
			return e
		}
		plain, _ := json.Marshal(folderList{Folders: []serverFolder{{ID: folder, Name: old, SetBy: admin, Set: 1}}})
		sealed, e := s.seal(tx, "installation", s.instance, s.instance, 1, plain)
		if e != nil {
			return e
		}
		if e = b.Put(foldersKey, sealed); e != nil {
			return e
		}
		return reseal(tx, serverBucket, "server", func(plain []byte) any {
			var w webServer
			_ = json.Unmarshal(plain, &w)
			w.Name = old
			return w
		})
	}); e != nil {
		t.Fatal(e)
	}
	if e := s.view(func(tx *bolt.Tx) error { _, e := s.verifyAll(tx); return e }); e != nil {
		t.Errorf("the store counts as damaged: %v", e)
	}
	var list struct {
		Servers []struct{ Name string }
		Folders []struct{ Name string }
	}
	if json.Unmarshal(f.alice.expect("GET", "/api/servers", "", 200).Body.Bytes(), &list) != nil || len(list.Servers) != 1 || list.Servers[0].Name != old || len(list.Folders) != 1 || list.Folders[0].Name != old {
		t.Errorf("the page shows %+v", list)
	}
	next, e := NewPersistent("https://127.0.0.1:8443", s)
	if e != nil {
		t.Fatalf("the next start: %v", e)
	}
	_ = next.Close()

	now := time.Now().Unix()
	request := accessRequest{ID: folder, Account: folder, Person: admin, Seconds: requestTimes[0], Reason: "the disk is full " + old, Asked: now, State: requestWaiting}
	key := storedPasskey{ID: []byte{1}, Key: []byte{1}, Alg: passkeyES256, Name: old, Added: now}
	secret := Credential{Kind: "password", Username: "web\ufe0f", Secret: "Synthetic remote password"}
	for name, reads := range map[string]bool{
		"a reason":        request.valid(),
		"a passkey":       validPasskeys(durableAccount{Seed: "x", Handle: make([]byte, passkeyHandleSize), Passkeys: []storedPasskey{key}}),
		"a server's user": accountSecret("ssh", secret),
	} {
		if !reads {
			t.Errorf("%s from before does not read", name)
		}
	}
	// Nobody types one again, nor anything no version took.
	for name, taken := range map[string]func(string) bool{"server": serverName, "folder": folderName, "passkey": passkeyName, "user": accountName,
		"reason": func(text string) bool { return reasonText("because of " + text) }} {
		if taken(old) || !taken("Web") {
			t.Errorf("a new %s: %t with a hidden mark, %t without", name, taken(old), taken("Web"))
		}
	}
	for name, reads := range map[string]func(string) bool{"folder": keptFolderName, "passkey": keptPasskeyName, "name": func(text string) bool { return keptName(text, maxServerName) },
		"reason": func(text string) bool { return keptReason("because of " + text) }} {
		for _, text := range []string{"two\nlines", "a\x00b", "a\u0085b", "end ", "\xff", strings.Repeat("a", 2000)} {
			if reads(text) {
				t.Errorf("a stored %s reads as %.20q", name, text)
			}
		}
	}
	f.alice.expect("POST", "/api/servers/folders", inputJSON(map[string]string{"name": old}), 400)
}
