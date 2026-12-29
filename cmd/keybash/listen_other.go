//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func freebind(string, string, syscall.RawConn) error {
	return errors.New("only Linux listens on an address it does not have yet")
}
