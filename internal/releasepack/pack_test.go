package releasepack

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const top = "keybash_v0.1.0_linux_amd64"

var stamp = time.Unix(1764410400, 0)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if os.MkdirAll(filepath.Dir(p), 0o750) != nil || os.WriteFile(p, []byte(body), 0o600) != nil {
			t.Fatal("fixture failed")
		}
	}
	return root
}

func pack(t *testing.T, root string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Pack(&out, root, top, stamp); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return out.Bytes()
}

type item struct {
	name    string
	mode    int64
	typ     byte
	body    string
	when    time.Time
	owner   [2]int
	names   [2]string
	gzipped gzip.Header
}

func read(t *testing.T, archive []byte) []item {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal("not gzip")
	}
	tr := tar.NewReader(zr)
	var items []item
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("not tar: %v", err)
		}
		body, _ := io.ReadAll(tr)
		items = append(items, item{name: h.Name, mode: h.Mode, typ: h.Typeflag, body: string(body), when: h.ModTime, owner: [2]int{h.Uid, h.Gid}, names: [2]string{h.Uname, h.Gname}, gzipped: zr.Header})
	}
	return items
}

// The same tree gives the same bytes, whatever order its files were made in,
// and the archive carries no name or time of its own.
func TestAnArchiveIsTheSameBytesEveryTime(t *testing.T) {
	files := map[string]string{top + "/bin/keybash": "program", top + "/scripts/upgrade.sh": "#!/bin/sh\n", top + "/source-revision": "abc\n", top + "/bin/keybash-ssh-worker": "worker"}
	a, b := pack(t, tree(t, files)), pack(t, tree(t, files))
	if !bytes.Equal(a, b) {
		t.Fatal("two packs of the same tree differ")
	}
	zr, _ := gzip.NewReader(bytes.NewReader(a))
	if zr.Name != "" || !zr.ModTime.IsZero() || zr.Comment != "" || zr.Extra != nil {
		t.Fatalf("the gzip header carries %+v", zr.Header)
	}
}

// Every entry is sorted, owned by root, dated by the commit, and has a mode
// from the rules alone.
func TestEveryEntryFollowsTheRules(t *testing.T) {
	root := tree(t, map[string]string{top + "/bin/keybash": "program", top + "/scripts/install.sh": "#!/bin/sh\n", top + "/source-revision": "abc\n", top + "/runtime/lib/libz.so.1": "lib"})
	if runtime.GOOS != "windows" {
		// A file its owner may run keeps that, as the runtime's proxy does.
		if os.Chmod(filepath.Join(root, top, "runtime", "lib", "libz.so.1"), 0o700) != nil {
			t.Fatal("chmod failed")
		}
	}
	got := read(t, pack(t, root))
	want := []struct {
		name string
		mode int64
		typ  byte
	}{
		{top + "/", 0o755, tar.TypeDir},
		{top + "/bin/", 0o755, tar.TypeDir},
		{top + "/bin/keybash", 0o755, tar.TypeReg},
		{top + "/runtime/", 0o755, tar.TypeDir},
		{top + "/runtime/lib/", 0o755, tar.TypeDir},
		{top + "/runtime/lib/libz.so.1", map[bool]int64{true: 0o644, false: 0o755}[runtime.GOOS == "windows"], tar.TypeReg},
		{top + "/scripts/", 0o755, tar.TypeDir},
		{top + "/scripts/install.sh", 0o755, tar.TypeReg},
		{top + "/source-revision", 0o644, tar.TypeReg},
	}
	if len(got) != len(want) {
		t.Fatalf("entries %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.name != w.name || g.mode != w.mode || g.typ != w.typ || !g.when.Equal(stamp) || g.owner != [2]int{} || g.names != [2]string{} {
			t.Errorf("entry %d = %+v, want %+v", i, g, w)
		}
	}
	if got[2].body != "program" || got[8].body != "abc\n" {
		t.Fatal("a file's bytes changed")
	}
}

// A link, a top that is not a release archive's, or a time before 1970 is
// refused, and nothing outside the top directory is read.
func TestWhatCannotBePackedIsRefused(t *testing.T) {
	root := tree(t, map[string]string{top + "/bin/keybash": "program", "outside": "secret"})
	for _, bad := range []string{"", "keybash", "../" + top, top + "/bin", "keybash_v0.1_linux_amd64", "Keybash_v0.1.0_linux_amd64", "keybash_v0.1.0_linux_arm64"} {
		if Pack(io.Discard, root, bad, stamp) == nil {
			t.Errorf("top %q packed", bad)
		}
	}
	if Pack(io.Discard, root, top, time.Unix(0, 0)) == nil {
		t.Error("a time of 1970 packed")
	}
	for _, item := range read(t, pack(t, root)) {
		if item.body == "secret" {
			t.Fatal("a file outside the top directory was packed")
		}
	}
	if runtime.GOOS != "windows" {
		linkRoot := tree(t, map[string]string{top + "/bin/keybash": "program"})
		if os.Symlink("/etc/passwd", filepath.Join(linkRoot, top, "bin", "passwd")) != nil {
			t.Fatal("symlink failed")
		}
		if Pack(io.Discard, linkRoot, top, stamp) == nil {
			t.Error("a symbolic link packed")
		}
		hardRoot := tree(t, map[string]string{top + "/bin/keybash": "program"})
		if os.Link(filepath.Join(hardRoot, top, "bin", "keybash"), filepath.Join(hardRoot, top, "bin", "again")) != nil {
			t.Fatal("link failed")
		}
		if Pack(io.Discard, hardRoot, top, stamp) == nil {
			t.Error("a hard link packed")
		}
	}
	// A dry run's archive is a release archive's shape too.
	dry := tree(t, map[string]string{"keybash-rdp-runtime_v0.1.0-rc1_linux_amd64/runtime/x": "x"})
	if Pack(io.Discard, dry, "keybash-rdp-runtime_v0.1.0-rc1_linux_amd64", stamp) != nil {
		t.Error("a dry run's runtime archive was refused")
	}
}
