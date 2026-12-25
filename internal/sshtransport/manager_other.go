//go:build !linux || !amd64

package sshtransport

import (
	"context"
	"net"
)

func ServeSSHManager(context.Context, ManagerConfig) error { return ErrProcess }

func startManagedWorker(context.Context, context.Context, string, func(context.Context) (net.Conn, error)) (*processStream, error) {
	return nil, ErrWorker
}
func awaitWorkerHello(*processStream, context.Context) error { return ErrWorker }

func connectSSHManager(context.Context, context.Context, string, string, func(context.Context) (net.Conn, error), []byte, string, string, []byte, workerKind) (*processStream, error) {
	return nil, ErrProcess
}
