package identity

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// writes is how many writes the store has made.
func writes(t *testing.T, s *Store) (n int) {
	t.Helper()
	if s.view(func(tx *bolt.Tx) error { n = tx.ID(); return nil }) != nil {
		t.Fatal("the store did not read")
	}
	return n
}

// refusedIn is how many refusals the record says, in how many entries.
func refusedIn(t *testing.T, s *Store) (count, in int) {
	t.Helper()
	for _, e := range entries(t, s, only("sign-in-refused")) {
		n, _ := strconv.Atoi(e.Detail["count"])
		count, in = count+n, in+1
	}
	return count, in
}

// Strangers from any number of addresses cost the gateway some writes a
// second, not one each, and every refusal is counted.
func TestStrangersCostFewWrites(t *testing.T) {
	const addresses = 5*refusalsTogether + 7
	f := adminFixture(t)
	// Keybash's own pass goes on every second beside the test's: what a call
	// writes is counted with its lock held, and a round's writes together.
	refuse := func() (made int) {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		before := writes(t, f.store)
		for i := range addresses {
			f.l.refusedLocked("", fmt.Sprintf("10.0.%d.%d", i/250, 1+i%250), "passkey")
		}
		return writes(t, f.store) - before
	}
	pass := func() (made int) {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		before := writes(t, f.store)
		f.l.flushRefusalsLocked(false)
		return writes(t, f.store) - before
	}
	before := writes(t, f.store)
	if made := refuse(); made != refusalsAtOnce {
		t.Fatalf("%d addresses in one second made %d writes", addresses, made)
	}
	if made := refuse(); made != 0 {
		t.Fatalf("the same again made %d writes", made)
	}
	for i, want := range []int{refusalsAtOnce + (addresses-refusalsAtOnce)/refusalsTogether + 1, 1} { // the first of each, then the rest of its ten minutes
		for passes := 0; ; passes++ {
			made := pass()
			if made == 0 {
				break
			}
			if made != 1 || passes > addresses/refusalsTogether+1 {
				t.Fatalf("pass %d made %d writes", passes, made)
			}
		}
		if made := writes(t, f.store) - before; made != want {
			t.Fatalf("round %d: %d writes for %d groups, and %d were enough", i, made, addresses, want)
		}
		before = writes(t, f.store)
		f.advance(refusalWindow)
	}
	// Those written at once say one refusal and then one, the others both.
	if count, in := refusedIn(t, f.store); count != 2*addresses || in != addresses+refusalsAtOnce {
		t.Fatalf("%d refusals in %d entries, of %d", count, in, 2*addresses)
	}
	f.l.mu.Lock()
	left := len(f.l.refusals)
	f.l.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d groups are left", left)
	}
	// The next second has its own.
	f.advance(time.Second)
	f.l.mu.Lock()
	before = writes(t, f.store)
	f.l.refusedLocked("", "10.9.9.9", "passkey")
	made := writes(t, f.store) - before
	f.l.mu.Unlock()
	if made != 1 {
		t.Fatal("a refusal alone was not written at once")
	}
}

// What the store does not take is kept, asked again after a minute, and
// written at the stop.
func TestRefusalsTheStoreDoesNotTakeAreKept(t *testing.T) {
	f := adminFixture(t)
	refuse := func(source string) {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		f.l.refusedLocked("", source, "passkey")
	}
	pass := func() {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		f.l.flushRefusalsLocked(false)
	}
	f.store.stopped.Store(true)
	refuse("10.0.0.1")
	refuse("10.0.0.1")
	pass()
	f.store.stopped.Store(false)
	pass()
	if count, _ := refusedIn(t, f.store); count != 0 {
		t.Fatal("asked again at once")
	}
	f.advance(refusalsRetry)
	pass()
	if count, in := refusedIn(t, f.store); count != 2 || in != 1 {
		t.Fatalf("%d refusals in %d entries, of 2", count, in)
	}
	// A clock set back does not keep them for as long as it went.
	refuse("10.0.0.2")
	refuse("10.0.0.2")
	f.advance(-400 * 24 * time.Hour)
	pass()
	if count, _ := refusedIn(t, f.store); count != 4 {
		t.Fatalf("%d refusals are recorded of 4 after the clock went back", count)
	}
	refuse("10.0.0.3")
	refuse("10.0.0.3")
	refuse("10.0.0.3")
	f.l.mu.Lock()
	f.l.flushRefusalsLocked(true)
	left := len(f.l.refusals)
	f.l.mu.Unlock()
	if count, _ := refusedIn(t, f.store); count != 7 || left != 0 {
		t.Fatalf("%d refusals are recorded of 7 at the stop, %d groups left", count, left)
	}
}
