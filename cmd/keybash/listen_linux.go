package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// freebind lets a socket take an address this machine does not have. It needs
// no privilege, and connections arrive once the address is there.
func freebind(network, _ string, socket syscall.RawConn) error {
	level, option := unix.IPPROTO_IP, unix.IP_FREEBIND
	if network == "tcp6" {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_FREEBIND
	}
	var set error
	if e := socket.Control(func(fd uintptr) { set = unix.SetsockoptInt(int(fd), level, option, 1) }); e != nil {
		return e
	}
	return set
}
