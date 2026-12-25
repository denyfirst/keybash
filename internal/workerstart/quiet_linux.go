package workerstart

import "golang.org/x/sys/unix"

// Quiet points this program's standard error at /dev/null. Both workers call
// it before anything else: the manager reads what is written there, and
// nothing of a session may reach it, not even the last words of a crash.
func Quiet() error {
	null, err := unix.Open("/dev/null", unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return errStart
	}
	defer unix.Close(null)
	if unix.Dup3(null, 2, 0) != nil {
		return errStart
	}
	return nil
}
