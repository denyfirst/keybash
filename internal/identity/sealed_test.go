package identity

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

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
