package identity

import (
	"time"

	"github.com/denyfirst/keybash/internal/version"
)

// What the Installation page says about this copy: the build it runs and what
// it serves. It names no path, address, key or account; administrators read
// it. How to add a server and how to upgrade are fixed text in the page, the
// same for every installation.
type installationView struct {
	// Version is a release's name, or a dry run's, and empty for a build from
	// source (ADR 0013).
	Version  string `json:"version"`
	Revision string `json:"revision"`
	Built    string `json:"built"`
	Modified bool   `json:"modified"`
	SSH      bool   `json:"ssh"`
	RDP      bool   `json:"rdp"`
	Servers  int    `json:"servers"`
	// Who this Keybash is for (ADR 0021), and how many people besides the
	// administrator reading it have an account here: the way back to just
	// me waits until there are none.
	Mode   string `json:"mode"`
	Others int    `json:"others"`
}

func (l *Lab) installationLocked() installationView {
	build := version.Running()
	view := installationView{Version: build.Name, Revision: build.Commit, Modified: build.Modified}
	if !build.Time.IsZero() {
		view.Built = build.Time.Format(time.RFC3339)
	}
	if l.remote != nil {
		view.SSH = l.remote.ssh != nil
		view.RDP = l.remote.rdp != nil
		view.Servers = len(l.remote.targets)
	}
	return view
}
