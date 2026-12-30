package targetguard

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// endSilence has the kernel end a connection whose other side answers nothing
// for silentFor. The limit stays with the connection when a worker gets it.
func endSilence(conn net.Conn) {
	onSocket(conn, func(fd int) {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(silentFor/time.Millisecond))
	})
}

// quietFor is how long ago the other side last answered anything.
func quietFor(conn net.Conn) (quiet time.Duration) {
	onSocket(conn, func(fd int) {
		if info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			quiet = time.Duration(info.Last_ack_recv) * time.Millisecond
		}
	})
	return quiet
}

func onSocket(conn net.Conn, use func(fd int)) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) { use(int(fd)) }) // #nosec G115 -- a descriptor the kernel gave.
}
