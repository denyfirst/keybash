//go:build !linux

package identity

import (
	"io/fs"
	"os"
)

// Keybash is installed on Linux only. Elsewhere copies exist for development
// and tests: the folder must be a directory, not a link, and its room is not
// measured.
func privateFolder(info fs.FileInfo) bool {
	return info.IsDir() && info.Mode()&fs.ModeSymlink == 0
}

func folderFree(*os.Root) (uint64, bool) { return 1 << 62, true }

// Windows cannot sync a directory handle.
func syncUnsupported(error) bool { return true }
