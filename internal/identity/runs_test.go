package identity

import (
	"bytes"
	"maps"
	"testing"
	"time"
)

// saidOfRuns is what the record says of Keybash itself, oldest first.
func saidOfRuns(t *testing.T, s *Store) (said []string) {
	t.Helper()
	for _, e := range entries(t, s, only("keybash-started", "keybash-stopped")) {
		if e.Actor != "" || e.Person != "" || e.Server != "" {
			t.Errorf("a run is recorded with somebody: %+v", e)
		}
		word := map[string]string{"keybash-started": "started", "keybash-stopped": "stopped"}[e.Kind]
		for key, value := range maps.All(e.Detail) {
			word += " " + key + "=" + value
		}
		said = append([]string{word}, said...)
	}
	return said
}

func sayOfRuns(t *testing.T, s *Store, want ...string) {
	t.Helper()
	got := saidOfRuns(t, s)
	if len(got) != len(want) {
		t.Fatalf("the record says %q, want %q", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("the record says %q, want %q", got, want)
		}
	}
}

// Each start and each stop is recorded, and a start says when the run before
// it was cut off. A lab that never served anybody says nothing.
func TestTheRecordSaysWhenKeybashRan(t *testing.T) {
	s, _, _ := bootstrapped(t)
	run := func() *Lab {
		t.Helper()
		l, e := NewPersistent("https://127.0.0.1:8443", s)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	if run().Close() != nil {
		t.Fatal("not closed")
	}
	sayOfRuns(t, s)

	first := run()
	if e := first.Started(); e != nil {
		t.Fatal(e)
	}
	if first.Started() == nil {
		t.Fatal("it started twice")
	}
	_ = first.Close()
	_ = first.Close()
	sayOfRuns(t, s, "started", "stopped")
	if first.Started() == nil {
		t.Fatal("it started after its stop")
	}

	// The next one is cut off: nobody closes it.
	cut := run()
	if e := cut.Started(); e != nil {
		t.Fatal(e)
	}
	cut.mu.Lock()
	cut.running = false // so that its clean-up below writes nothing
	cut.mu.Unlock()
	last := run()
	if e := last.Started(); e != nil {
		t.Fatal(e)
	}
	_ = last.Close()
	sayOfRuns(t, s, "started", "stopped", "started", "started after=cut-off", "stopped")
}

// A copy is made while Keybash runs. What starts on it was not cut off.
func TestARestoredCopyWasNotCutOff(t *testing.T) {
	s, key, _ := bootstrapped(t)
	if e := s.runs(true, activityEntry{Kind: "keybash-started"}, time.Now()); e != nil {
		t.Fatal(e)
	}
	var file bytes.Buffer
	if _, e := s.Backup(&file, time.Now()); e != nil {
		t.Fatal(e)
	}
	copied, _, _, e := restoreStore(emptyDataDir(t), key, file.Bytes(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	defer copied.Close()
	if e := copied.runs(true, activityEntry{Kind: "keybash-started"}, time.Now()); e != nil {
		t.Fatal(e)
	}
	sayOfRuns(t, copied, "started", "started")
}

// A stop waits for the end of each open session, so that the record has it,
// and says so when one does not come in time. No session starts meanwhile.
func TestAStopWaitsForTheEndsOfSessions(t *testing.T) {
	open := func(t *testing.T) (f *adminLab, closing chan struct{}, end func()) {
		f = adminFixture(t)
		bob, person := f.person("bob", roleUser)
		account := accountFixture(t, f.l, f.target.ID, "deploy", "Synthetic remote password", person.ID)
		if e := f.l.Started(); e != nil {
			t.Fatal(e)
		}
		lease, raw, ctx, started := openLive(t, f.l, bob, account, "desktop")
		// Refusals that wait to be written together are written now.
		f.l.mu.Lock()
		for range 3 {
			f.l.refusedLocked("", "10.0.0.1", "passkey")
		}
		f.l.mu.Unlock()
		closing = make(chan struct{})
		go func() { defer close(closing); _ = f.l.Close() }()
		<-f.l.stop
		if _, ok := f.l.sessionStarted(lease, "desktop"); ok {
			t.Error("a session started while Keybash stops")
		}
		return f, closing, func() { closeLive(f.l, lease, raw, ctx, started) }
	}
	t.Run("in time", func(t *testing.T) {
		f, closing, end := open(t)
		select {
		case <-closing:
			t.Fatal("it stopped with a session open")
		case <-time.After(50 * time.Millisecond):
		}
		end()
		<-closing
		sayOfRuns(t, f.store, "started", "stopped")
		if count, _ := refusedIn(t, f.store); count != 3 {
			t.Errorf("%d refusals of 3 are recorded after the stop", count)
		}
		if all := entries(t, f.store, only("session-started", "session-ended", "keybash-stopped")); len(all) != 3 || all[0].Kind != "keybash-stopped" || all[1].Kind != "session-ended" {
			t.Fatalf("recorded %+v", all)
		}
	})
	t.Run("too late", func(t *testing.T) {
		t.Parallel()
		f, closing, end := open(t)
		<-closing
		sayOfRuns(t, f.store, "started", "stopped sessions=1")
		end()
	})
}
