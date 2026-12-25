package main

import (
	"github.com/denyfirst/keybash/internal/rdplab"
	"github.com/denyfirst/keybash/internal/workerstart"
	"os"
)

// The manager starts this with the parent network namespace and the worker
// UID and GID, and nothing else; it starts Keybash's RDP proxy. Anything else
// exits.
func main() {
	if len(os.Args) != 4 || workerstart.Quiet() != nil {
		os.Exit(1)
	}
	u, e := rdplab.ParseWorkerID(os.Args[2])
	g, ge := rdplab.ParseWorkerID(os.Args[3])
	if e != nil || ge != nil || rdplab.RunNativeWorker(os.Args[1], u, g) != nil {
		os.Exit(1)
	}
}
