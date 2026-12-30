//go:build !linux

package targetguard

import (
	"net"
	"time"
)

// Keybash runs on Linux alone.
func endSilence(net.Conn) {}

func quietFor(net.Conn) time.Duration { return 0 }
