//go:build !windows

package releasepack

import (
	"io/fs"
	"syscall"
)

// linked reports a file that has another name: a hard link would carry its
// bytes into the archive twice under two names.
func linked(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return !ok || st.Nlink != 1
}
