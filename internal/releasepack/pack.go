// Package releasepack writes a release archive (ADR 0013) that is the same
// bytes on every machine: the build workflow's runner, the maintainer's
// Windows computer, and the reproduce workflow. Nothing in it depends on the
// file system it was read from: names are sorted, every entry belongs to root
// and carries the commit's time, and modes follow fixed rules. The gzip
// stream carries no name and no time, and Go's compressor is the one go.mod
// pins.
package releasepack

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

// ErrRefused is the one error for anything that cannot go into a release.
var ErrRefused = errors.New("release archive refused")

const (
	maxEntries = 10000
	maxFile    = 256 << 20
)

// topName is the archive's one top directory, such as
// keybash_v0.1.0_linux_amd64.
var topName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}_v\d{1,4}\.\d{1,4}\.\d{1,4}(?:-rc\d{1,4})?_linux_amd64$`)

type entry struct {
	name string // slash path inside the archive, from the top directory
	path string // where it is on disk
	dir  bool
	mode int64
	size int64
}

// Pack writes root/top and everything under it to w as a gzip-compressed tar.
// Every entry gets mtime. A program under bin/, a shell script, and a file
// whose owner may run it are 0755; other files 0644; directories 0755.
// Symbolic links, hard links and anything but files and directories are
// refused.
func Pack(w io.Writer, root, top string, mtime time.Time) error {
	if !topName.MatchString(top) || mtime.Unix() <= 0 {
		return ErrRefused
	}
	entries, err := collect(root, top)
	if err != nil {
		return err
	}
	zw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return ErrRefused
	}
	tw := tar.NewWriter(zw)
	stamp := time.Unix(mtime.Unix(), 0).UTC()
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: e.mode, ModTime: stamp, Typeflag: tar.TypeReg, Size: e.size}
		if e.dir {
			h.Name, h.Typeflag, h.Size = e.name+"/", tar.TypeDir, 0
		}
		if tw.WriteHeader(h) != nil {
			return ErrRefused
		}
		if e.dir {
			continue
		}
		if err := copyFile(tw, e); err != nil {
			return err
		}
	}
	if tw.Close() != nil || zw.Close() != nil {
		return ErrRefused
	}
	return nil
}

func collect(root, top string) ([]entry, error) {
	base := filepath.Join(root, top)
	var entries []entry
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || len(entries) >= maxEntries {
			return ErrRefused
		}
		info, err := os.Lstat(p)
		if err != nil {
			return ErrRefused
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return ErrRefused
		}
		name := filepath.ToSlash(rel)
		if name != path.Clean(name) || strings.HasPrefix(name, "../") || !strings.HasPrefix(name+"/", top+"/") {
			return ErrRefused
		}
		switch {
		case info.Mode().IsDir():
			entries = append(entries, entry{name: name, dir: true, mode: 0o755})
		case info.Mode().IsRegular():
			if info.Size() > maxFile || linked(info) {
				return ErrRefused
			}
			entries = append(entries, entry{name: name, path: p, mode: fileMode(name, info.Mode()), size: info.Size()})
		default:
			return ErrRefused
		}
		return nil
	})
	if err != nil {
		return nil, ErrRefused
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	return entries, nil
}

// fileMode is 0755 for a program under bin/, a shell script, or a file its
// owner may run, and 0644 for anything else. A Windows file system records no
// execute bit; the archives a Windows computer rebuilds hold only programs
// under bin/ and shell scripts, so the rules give the same modes there.
func fileMode(name string, mode fs.FileMode) int64 {
	parts := strings.Split(name, "/")
	if len(parts) == 3 && parts[1] == "bin" || strings.HasSuffix(name, ".sh") || runtime.GOOS != "windows" && mode&0o100 != 0 {
		return 0o755
	}
	return 0o644
}

func copyFile(w io.Writer, e entry) error {
	f, err := os.Open(e.path)
	if err != nil {
		return ErrRefused
	}
	defer f.Close()
	n, err := io.Copy(w, io.LimitReader(f, e.size+1))
	if err != nil || n != e.size {
		return ErrRefused
	}
	return nil
}
