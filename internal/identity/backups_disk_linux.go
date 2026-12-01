//go:build linux

package identity

import (
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// privateFolder: a directory, not a link, mode 0700, owned by this process.
func privateFolder(info fs.FileInfo) bool {
	if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid())
}

// folderFree is the space an unprivileged writer may still use on the
// folder's file system.
func folderFree(r *os.Root) (uint64, bool) {
	d, e := r.Open(".")
	if e != nil {
		return 0, false
	}
	defer d.Close()
	var st unix.Statfs_t
	if unix.Fstatfs(int(d.Fd()), &st) != nil || st.Bsize <= 0 { // #nosec G115 -- a descriptor this process just opened
		return 0, false
	}
	return st.Bavail * uint64(st.Bsize), true // #nosec G115 -- Bsize is positive here
}

// Every Linux file system Keybash runs on syncs a directory.
func syncUnsupported(error) bool { return false }
