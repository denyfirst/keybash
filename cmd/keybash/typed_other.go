//go:build !linux

package main

import (
	"errors"
	"os"
)

// Keybash's own files open on Linux only, so no command gets as far as asking
// here.
func isTerminal(*os.File) bool { return false }

func hideTyping(*os.File) (func(), error) { return nil, errors.New("typing is hidden on Linux alone") }
