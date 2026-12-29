package servicepolicy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The install lab puts faults into the installer and the upgrader, each at a
// line it names, and stops where a line is not there exactly once. It runs in
// CI alone and gets there after minutes; this finds such a line at once.
func TestTheInstallLabsFaultsFindTheirLines(t *testing.T) {
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", name)) // #nosec G304 -- one of the repository's scripts.
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(raw), "\r\n", "\n")
	}
	scripts := map[string]string{"mutate": read("install.sh"), "mutate_upgrader": read("upgrade.sh")}
	found := map[string]int{}
	for _, call := range regexp.MustCompile(`(?m)^ *(mutate|mutate_upgrader) (.*)$`).FindAllStringSubmatch(read("install-lab.sh"), -1) {
		found[call[1]]++
		line := firstWord(call[2])
		if n := strings.Count(scripts[call[1]], line); line == "" || n != 1 {
			t.Errorf("%s %s: there %d times", call[1], call[2], n)
		}
	}
	if found["mutate"] < 15 || found["mutate_upgrader"] < 8 {
		t.Fatalf("faults read: %v", found)
	}
}

// firstWord is the first word of a shell line, without its quotes.
func firstWord(line string) string {
	var word strings.Builder
	quote := rune(0)
	escaped := false
	for _, r := range line {
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case quote == 0 && r == '\\':
			escaped = true
		case quote == 0 && (r == '\'' || r == '"'):
			quote = r
		case r == quote:
			quote = 0
		case quote == 0 && r == ' ':
			return word.String()
		default:
			word.WriteRune(r)
		}
	}
	return word.String()
}
