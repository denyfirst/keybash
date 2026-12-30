package identity

import "testing"

// The keys Keybash derives from its instance key do not outlive its store.
func TestAClosedStoreHoldsNoKey(t *testing.T) {
	s, _ := activityStore(t)
	keys := map[string]*[32]byte{"index": &s.indexKey, "check": &s.checkKey, "recovery": &s.recoveryKey,
		"backup": &s.backupKey, "browser": &s.browserKey, "activity": &s.activityKey}
	for name, key := range keys {
		if *key == [32]byte{} {
			t.Errorf("an open store has no %s key", name)
		}
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	for name, key := range keys {
		if *key != [32]byte{} {
			t.Errorf("a closed store holds its %s key", name)
		}
	}
	if s.wrap != nil {
		t.Error("a closed store holds what opens its records")
	}
}
