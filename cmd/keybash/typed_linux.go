package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func isTerminal(f *os.File) bool {
	_, e := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return e == nil
}

// hideTyping has the terminal show nothing of what is typed but the end of a
// line, and returns what puts it back as it was.
func hideTyping(f *os.File) (restore func(), e error) {
	fd := int(f.Fd())
	before, e := unix.IoctlGetTermios(fd, unix.TCGETS)
	if e != nil {
		return nil, e
	}
	quiet := *before
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ECHONL | unix.ICANON | unix.ISIG
	quiet.Iflag |= unix.ICRNL
	if e := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); e != nil {
		return nil, e
	}
	return func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, before) }, nil
}
