package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// A page the disk does not give is a fault in the program that reads it, which
// ends a Go program unless it is asked for beforehand. Here the end of the
// file is gone, which gives the same fault, and a block of the record that no
// write needs stands there.
func TestAPageTheDiskDoesNotGiveEndsNothing(t *testing.T) {
	s, alice := activityStore(t)
	journal := &journalled{}
	s.tellTo(func(line string) { _, _ = journal.Write([]byte(line)) })
	now, line := time.Now(), strings.Repeat("w", 900)
	for range 150 {
		if s.record(now, activityEntry{Time: now.Unix(), Kind: "command", Actor: alice, Detail: map[string]string{"line": line}}) != nil {
			t.Fatal("the record was not filled")
		}
	}
	gone := int64(0)
	for range 50 {
		// Each write moves the metadata to free pages, which are lower down.
		if s.record(now, activityEntry{Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": "phone"}}) != nil {
			t.Fatal("entry refused")
		}
		last := int64(0)
		for _, kind := range []string{"leaf", "branch", "freelist"} {
			for _, p := range pagesOf(t, s, kind) {
				last = max(last, p[0])
			}
		}
		var blocks [][]byte
		_ = s.view(func(tx *bolt.Tx) error {
			return tx.Bucket(recordWork.bucket).ForEach(func(_, v []byte) error {
				blocks = append(blocks, bytes.Clone(v[256:512]))
				return nil
			})
		})
		if slices.ContainsFunc(blocks, func(part []byte) bool { return pageWith(t, s, part) == last }) {
			gone = last
			break
		}
	}
	if gone == 0 || os.Truncate(filepath.Join(s.root.Name(), "custody.db"), gone) != nil {
		t.Fatal("no block at the end of the file")
	}
	for range 3 {
		if e := s.view(func(tx *bolt.Tx) error {
			return tx.Bucket(recordWork.bucket).ForEach(func(_, _ []byte) error { return nil })
		}); !errors.Is(e, damagedFile) {
			t.Fatalf("a page that is gone: %v", e)
		}
	}
	if s.dead.Load() || s.stopped.Load() || mustLookup(t, s, "alice").ID != alice || len(entries(t, s, only("signed-in"))) == 0 {
		t.Fatal("what is not gone does not read")
	}
	if s.record(now, activityEntry{Kind: "signed-in", Actor: alice, Detail: map[string]string{"factor": "phone"}}) != nil {
		t.Fatal("nothing more is recorded")
	}
	if said := journal.all(); strings.Count(said, "\n") != 1 || !strings.Contains(said, "(the disk does not give one of its pages)") {
		t.Fatalf("the journal says %q", said)
	}
}
