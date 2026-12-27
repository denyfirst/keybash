package publication

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/keybash/internal/updates"
)

// Every place that signs a release, checks one, or shows somebody how to, and
// the one signer line. The release key signs every Denyfirst product, so a
// place that names another use would take another product's list, or refuse
// Keybash's own.
var (
	signedFor  = regexp.MustCompile("ssh-keygen -Y (?:sign|verify)[^&|\n]*?\\s-n\\s+`?([^\\s`,)]+)")
	trustedFor = regexp.MustCompile(`namespaces=\\?"([^"\\]*)\\?"`)
	oneName    = regexp.MustCompile(`'(\S+-release@denyfirst\.dev)'`)
)

// places maps each file that names what a release's list is signed for to how
// often it does: in a command, and in a signer line.
var places = map[string]struct{ commands, signers int }{
	".allowed_signers":                      {0, 1},
	".github/workflows/reproduce.yml":       {1, 0},
	"docs/SECURITY-INVARIANTS.md":           {1, 0},
	"docs/VERIFY.md":                        {2, 2},
	"docs/adr/0013-versions-and-updates.md": {1, 0},
	"scripts/release.ps1":                   {2, 0},
	"web/custody.mjs":                       {1, 1},
}

// These hold signatures made for other uses, to show that they are refused,
// or sign something that is no release.
var otherUses = []string{
	".github/commit-signers", ".github/workflows/ci.yml",
	"internal/publication/signing_test.go", "internal/sshsig/sshsig_test.go", "internal/updates/updates_test.go",
	"scripts/release-lines-test.sh", "scripts/test-release-script.sh", "scripts/test-release-tag.sh",
}

func TestEveryPlaceNamesKeybashsOwnSignature(t *testing.T) {
	const ours = "keybash-release@denyfirst.dev"
	if updates.Namespace != ours {
		t.Fatalf("the updater reads lists signed for %q, want %q", updates.Namespace, ours)
	}
	out, err := exec.Command("git", "-C", filepath.Join("..", ".."), "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if slices.Contains(otherUses, name) || strings.HasPrefix(name, "web/vendor/") {
			continue
		}
		body, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name))) // #nosec G304 -- names git lists in this repository.
		if os.IsNotExist(err) {
			continue // deleted, not yet committed
		}
		if err != nil {
			t.Fatal(err)
		}
		// A shell line may go on after a backslash.
		text := strings.ReplaceAll(string(body), "\\\n", " ")
		commands, signers := signedFor.FindAllStringSubmatch(text, -1), trustedFor.FindAllStringSubmatch(text, -1)
		want, listed := places[name]
		if len(commands) != want.commands || len(signers) != want.signers {
			t.Errorf("%s names what a release is signed for in %d commands and %d signer lines, want %d and %d", name, len(commands), len(signers), want.commands, want.signers)
		}
		if listed {
			seen++
		}
		for _, m := range commands {
			got := strings.Trim(m[1], "`\"")
			// release.ps1 keeps the name in a constant of its own.
			if name == "scripts/release.ps1" && got == "$Namespace" {
				got = ""
				if one := oneName.FindAllStringSubmatch(text, -1); len(one) == 1 && strings.Contains(text, "\n$Namespace = '"+one[0][1]+"'\n") && strings.Count(text, "$Namespace =") == 1 {
					got = one[0][1]
				}
			}
			if got != ours {
				t.Errorf("%s signs or checks for %q, want %q", name, got, ours)
			}
		}
		for _, m := range signers {
			if m[1] != ours {
				t.Errorf("%s trusts the key for %q, want %q", name, m[1], ours)
			}
		}
	}
	if seen != len(places) {
		t.Errorf("found %d of the %d places", seen, len(places))
	}
}

// A page that shows a release's lines writes the key out, the same one, and
// so does the program.
func TestEveryPlaceWritesOutTheSameKey(t *testing.T) {
	signer := ""
	for _, line := range strings.Split(repositoryFile(t, ".allowed_signers"), "\n") {
		if strings.HasPrefix(line, "releases@denyfirst.dev ") {
			if signer != "" {
				t.Fatal(".allowed_signers names two release keys")
			}
			signer = strings.TrimRight(line, "\r")
		}
	}
	if !strings.Contains(signer, " ssh-ed25519 "+updates.ReleaseKey+" ") {
		t.Fatalf("the signer line does not hold the compiled key: %q", signer)
	}
	// And the line a pass prints, which a reader compares with their own.
	key, e := base64.StdEncoding.DecodeString(updates.ReleaseKey)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(key)
	good := "\nGood \"" + updates.Namespace + "\" signature for releases@denyfirst.dev with ED25519 key SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]) + "\n"
	if page := repositoryFile(t, "docs/VERIFY.md"); strings.Count(page, "SHA256:") != 1 || !strings.Contains(page, good) {
		t.Errorf("docs/VERIFY.md does not show the line this key gives: %q", good)
	}
	for name, want := range map[string]int{"docs/VERIFY.md": 2, "web/custody.mjs": 1} {
		if got := strings.Count(repositoryFile(t, name), "'"+signer+"'"); got != want {
			t.Errorf("%s writes the signer line out %d times, want %d", name, got, want)
		}
	}
}
