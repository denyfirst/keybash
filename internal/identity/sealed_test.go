package identity

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// The mode, the update check, the copies and the folders are sealed under one
// name: each read in another's place is refused, also as it is when nothing was
// chosen yet.
func TestNoSettingReadsInAnothersPlace(t *testing.T) {
	s, _, _ := bootstrapped(t)
	kinds := []struct {
		name   string
		key    []byte
		values []any
		read   func(tx *bolt.Tx) error
	}{
		{"mode", modeKey, []any{modeRecord{}, modeRecord{Mode: modeTeam}, modeRecord{Mode: modePersonal}}, func(tx *bolt.Tx) error { _, _, e := s.mode(tx); return e }},
		{"updates", updatesKey, []any{updateSettings{}, updateSettings{Daily: true}}, func(tx *bolt.Tx) error { _, _, e := s.updateSettings(tx); return e }},
		{"copies", backupsKey, []any{backupSettings{}, defaultBackups}, func(tx *bolt.Tx) error { _, _, e := s.backupSettings(tx); return e }},
		{"folders", foldersKey, []any{folderList{}, folderList{Folders: []serverFolder{{ID: strings.Repeat("a", 32), Name: "Here", SetBy: strings.Repeat("b", 32), Set: 1}}}}, func(tx *bolt.Tx) error { _, _, e := s.folders(tx); return e }},
	}
	for _, from := range kinds {
		own := 0
		for _, value := range from.values {
			plain, e := json.Marshal(value)
			if e != nil {
				t.Fatal(e)
			}
			for _, at := range kinds {
				if s.update(func(tx *bolt.Tx) error {
					b, e := tx.CreateBucketIfNotExists(installationBucket)
					if e != nil {
						return e
					}
					sealed, e := s.seal(tx, "installation", s.instance, s.instance, 1, plain)
					if e != nil {
						return e
					}
					return b.Put(at.key, sealed)
				}) != nil {
					t.Fatal("fixture write failed")
				}
				reads := s.view(at.read) == nil
				if reads && at.name != from.name {
					t.Errorf("%s of %s reads as %s", plain, from.name, at.name)
				}
				if reads && at.name == from.name {
					own++
				}
				if s.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Delete(at.key) }) != nil {
					t.Fatal("fixture write failed")
				}
			}
		}
		if own == 0 {
			t.Errorf("nothing of %s reads in its own place", from.name)
		}
	}
}

// What is sealed opens as what it is and nowhere else: as another kind, under
// another owner or name, in another Keybash with the same key, or with another
// revision, it does not. Whoever can write the file could otherwise put one
// record in another's place.
func TestASealedRecordOpensInItsPlaceOnly(t *testing.T) {
	s, _, _ := bootstrapped(t)
	owner, id, other := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	plain := []byte("what is sealed")
	var sealed []byte
	if s.update(func(tx *bolt.Tx) (e error) { sealed, e = s.seal(tx, "account", owner, id, 7, plain); return e }) != nil {
		t.Fatal("not sealed")
	}
	opens := func(kind, owner, id string, data []byte) bool {
		got, revision, e := s.unseal(kind, owner, id, data)
		if e == nil && (!bytes.Equal(got, plain) || revision != 7) {
			t.Fatalf("it opened as %q, revision %d", got, revision)
		}
		return e == nil
	}
	if !opens("account", owner, id, sealed) {
		t.Fatal("it does not open where it was sealed")
	}
	for name, place := range map[string][3]string{
		"another kind":             {"server", owner, id},
		"no kind":                  {"", owner, id},
		"another owner":            {"account", other, id},
		"another name":             {"account", owner, other},
		"owner and name exchanged": {"account", id, owner},
	} {
		if opens(place[0], place[1], place[2], sealed) {
			t.Errorf("it opens as %s", name)
		}
	}
	var r sealedRecord
	if json.Unmarshal(sealed, &r) != nil || r.Revision != 7 {
		t.Fatalf("the record is not as written: %+v", r)
	}
	r.Revision = 8
	later, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.unseal("account", owner, id, later); e == nil {
		t.Error("it opens as another revision")
	}
	instance := s.instance
	s.instance = other
	if opens("account", owner, id, sealed) {
		t.Error("it opens in another Keybash")
	}
	s.instance = instance
	if !opens("account", owner, id, sealed) {
		t.Error("it no longer opens where it was sealed")
	}
}
