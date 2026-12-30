//go:build !linux || !amd64

package sshtransport

import (
	"context"
	"net"
	"os"
)

func launchSSHProcess(context.Context, context.Context, ProcessWorker, string, func(context.Context) (net.Conn, error), []byte, string, string, []byte, workerKind) (*processStream, error) {
	return nil, ErrProcess
}
func RunProcessWorker(string, uint32, uint32, *os.File, *os.File) error { return ErrProcess }
