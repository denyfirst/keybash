//go:build linux && amd64

package rdplab

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A desktop runs on the server's own setpriv and libraries, bound read-only
// over the runtime's empty places. Nothing else of the server is bound.
func TestRDPSandboxBindsOnlyTheServersFixedFiles(t *testing.T) {
	c := ManagerConfig{Runtime: "/usr/local/lib/keybash/rdp", WorkerUID: 1002, WorkerGID: 1002}
	args := rdpSandboxArgs("net:[1]", c)
	want := []string{
		"/usr/local/lib/keybash/rdp /",
		"/usr/bin/setpriv /setpriv",
		"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2",
		"/usr/lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libc.so.6",
		"/usr/lib/x86_64-linux-gnu/libm.so.6 /lib/x86_64-linux-gnu/libm.so.6",
		"/usr/lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/libgcc_s.so.1",
		"/usr/lib/x86_64-linux-gnu/libcap-ng.so.0 /lib/x86_64-linux-gnu/libcap-ng.so.0",
		"/proc/self/fd/4 /worker",
	}
	var bound []string
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--ro-bind" {
			bound = append(bound, args[i+1]+" "+args[i+2])
		} else if strings.Contains(arg, "bind") && arg != "--ro-bind-data" {
			t.Errorf("%s binds something the server's owner did not approve", arg)
		}
	}
	if !slices.Equal(bound, want) {
		t.Errorf("the sandbox binds\n%s\nwant\n%s", strings.Join(bound, "\n"), strings.Join(want, "\n"))
	}
}

func TestOnlyRootsOwnSystemFilesCarryADesktop(t *testing.T) {
	for _, file := range systemFiles {
		if !rootSystemFile(file.source) {
			t.Errorf("this system's own %s was refused", file.source)
		}
	}
	// Bubblewrap is an extra package, which a build machine may lack.
	if _, err := os.Stat("/usr/bin/bwrap"); (err == nil) != (SystemFiles() == nil) {
		t.Error("a server is ready for desktops exactly when it also has Bubblewrap")
	}
	dir := t.TempDir()
	write := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("library"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := func(name, to string) string {
		path := filepath.Join(dir, name)
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for what, path := range map[string]string{
		"a file in a temporary directory": write("libc.so.6"),
		"a link to one":                   link("libm.so.6", filepath.Join(dir, "libc.so.6")),
		"a missing file":                  "/usr/lib/x86_64-linux-gnu/keybash-no-such-library.so",
		"a directory":                     "/usr/lib",
		"a program that runs as root":     "/usr/bin/passwd",
		"a device":                        "/dev/null",
	} {
		if rootSystemFile(path) {
			t.Errorf("%s was accepted", what)
		}
	}
}
