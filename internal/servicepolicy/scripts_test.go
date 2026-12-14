package servicepolicy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every unit the plan renders is one install.sh installs, upgrade.sh carries
// over and uninstall.sh removes, and none of them names another. A unit added
// to the plan alone would reach no server; one left out of uninstall.sh would
// stay behind. The install lab proves the scripts on a real systemd, on Linux
// only; this finds a forgotten or stray name on any system.
func TestEveryPlannedUnitIsInstalledUpgradedAndRemoved(t *testing.T) {
	c := fixtureConfig()
	c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
	files, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var planned []string
	for name := range files {
		if strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".socket") || strings.HasSuffix(name, ".slice") {
			planned = append(planned, name)
		}
	}
	slices.Sort(planned)

	script := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	fixedUnits := regexp.MustCompile(`(?m)^units='([^']*)'$`)
	listed := func(name, text string) []string {
		t.Helper()
		m := fixedUnits.FindAllStringSubmatch(text, -1)
		if len(m) != 1 {
			t.Fatalf("%s has %d units lines", name, len(m))
		}
		return strings.Fields(m[0][1])
	}
	same := func(name string, got []string) {
		t.Helper()
		got = slices.Clone(got)
		slices.Sort(got)
		if !slices.Equal(got, planned) {
			t.Errorf("%s names %q; the plan renders %q", name, got, planned)
		}
	}

	same("install.sh", listed("install.sh", script("install.sh")))
	// uninstall.sh stops the services and sockets first, then the slice.
	same("uninstall.sh", append(listed("uninstall.sh", script("uninstall.sh")), "keybash.slice"))

	// upgrade.sh: the units every install has, the RDP manager's when the
	// host runs RDP, and each pair of a socket and its service.
	upgrade := script("upgrade.sh")
	carried := listed("upgrade.sh", upgrade)
	for _, m := range regexp.MustCompile(`(?m)^\s*units="\$\{units\} ([a-z.-]+)"$`).FindAllStringSubmatch(upgrade, -1) {
		carried = append(carried, m[1])
	}
	pairs := regexp.MustCompile(`(?m)^for pair in (.*); do$`).FindAllStringSubmatch(upgrade, -1)
	if len(pairs) != 1 {
		t.Fatalf("upgrade.sh has %d pair loops", len(pairs))
	}
	for _, m := range regexp.MustCompile(`(keybash-[a-z]+):'`).FindAllStringSubmatch(pairs[0][1], -1) {
		carried = append(carried, m[1]+".socket", m[1]+".service")
	}
	same("upgrade.sh", carried)
}
