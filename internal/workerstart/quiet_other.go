//go:build !linux

package workerstart

// Quiet refuses: the workers run on Linux only.
func Quiet() error { return errStart }
