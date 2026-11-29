//go:build windows

package releasepack

import "io/fs"

// linked: a Windows checkout of the repository holds no hard links that a
// build would make, and its file information does not count them.
func linked(fs.FileInfo) bool { return false }
