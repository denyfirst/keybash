// Maintainer tool: writes one release archive (ADR 0013) for
// scripts/build-release.sh, the same bytes on every machine. Not part of the
// product and never installed:
//
//	go run ./cmd/keybash-release-pack -root DIR -top NAME -time SECONDS -out FILE.tar.gz
//
// It packs DIR/NAME. The output must not exist yet.
package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/denyfirst/keybash/internal/releasepack"
)

func main() {
	root := flag.String("root", "", "the directory that holds the top directory")
	top := flag.String("top", "", "the archive's one top directory, such as keybash_v0.1.0_linux_amd64")
	stamp := flag.String("time", "", "every entry's time: the commit's, in seconds since 1970")
	out := flag.String("out", "", "the archive to write; it must not exist")
	flag.Parse()
	seconds, err := strconv.ParseInt(*stamp, 10, 64)
	if flag.NArg() != 0 || *root == "" || *out == "" || err != nil || seconds <= 0 {
		fmt.Fprintln(os.Stderr, "usage: keybash-release-pack -root DIR -top NAME -time SECONDS -out FILE.tar.gz")
		os.Exit(2)
	}
	// The archive's bytes, not this file's mode, are what a release carries;
	// whoever built it uploads it.
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the maintainer's own output path, never an input
	if err != nil {
		fmt.Fprintln(os.Stderr, "the archive exists or cannot be written")
		os.Exit(1)
	}
	if err := releasepack.Pack(f, *root, *top, time.Unix(seconds, 0)); err != nil {
		_ = f.Close()
		_ = os.Remove(*out)
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(*out)
		fmt.Fprintln(os.Stderr, "the archive could not be written")
		os.Exit(1)
	}
}
