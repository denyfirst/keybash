package publication

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The licences whose texts may ship, each of which combines into Keybash's
// AGPL-3.0. A text that matches none of these, one added sentence included,
// is for a person to read before its licence goes on this list.
var (
	// The SHA-256 of a licence's words alone: without its title, its copyright
	// lines and where its lines break.
	licenceWords = map[string]string{
		"fe2a9817987f862eaced948f0468c7f51d2fedfc48c5c505b246a49a3870e9a5": "MIT",
		"15824d08efdd156a65aeb2cce9fd7ee914b2adc5231f5f2a26d998c8ccf05214": "ISC",
		"8ab6e442375769f45c2c6c374b82e352b44cf4cdc2dd19f3a65dca7383396f36": "BSD-3-Clause", // as the Go project writes it
	}
	// The SHA-256 of a whole file.
	licenceFiles = map[string]string{
		"cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30": "Apache-2.0",
		"15222412a95d70042e66e79bfb3b985653e0693e4d41703bc131bee9c5aa1aa7": "OFL-1.1",
		"9046848b63a5c92bff14e4accca80bd987e0623b74adf9226ce5198d312b79d5": "CC0-1.0",
	}
)

// licenceOf names the licence a text is, or "" for one that is not exactly
// one of the licences above.
func licenceOf(text []byte) string {
	whole := sha256.Sum256(text)
	if name := licenceFiles[hex.EncodeToString(whole[:])]; name != "" {
		return name
	}
	lines := strings.Split(string(text), "\n")
	for len(lines) > 0 {
		line := strings.TrimSpace(lines[0])
		if line != "" && line != "MIT License" && line != "The MIT License (MIT)" && !strings.HasPrefix(line, "Copyright ") {
			break
		}
		lines = lines[1:]
	}
	words := sha256.Sum256([]byte(strings.Join(strings.Fields(strings.Join(lines, "\n")), " ")))
	return licenceWords[hex.EncodeToString(words[:])]
}

const (
	noticeDir  = "docs/third-party"
	noticeList = noticeDir + "/README.md"
)

// textDirs hold the texts: those beside their code, and all the others.
var textDirs = []string{noticeDir, "web/vendor", "web/vendor/ironrdp"}

// shipped is one row of the list in docs/third-party/README.md.
type shipped struct {
	component string
	licence   string
	texts     []string
}

var (
	listRow  = regexp.MustCompile("(?m)^\\| (.+) \\| (.+) \\| (`.+`) \\|$")
	codeName = regexp.MustCompile("^`([^` ]+)`$")
	fileName = regexp.MustCompile("^`([A-Za-z0-9][A-Za-z0-9.-]*)`$")
)

func licenceList(t *testing.T) []shipped {
	t.Helper()
	var rows []shipped
	for _, m := range listRow.FindAllStringSubmatch(string(published(t, noticeList)), -1) {
		row := shipped{component: m[1], licence: m[2]}
		for _, text := range strings.Split(m[3], ", ") {
			name := fileName.FindStringSubmatch(text)
			if name == nil {
				t.Fatalf("%s: %q is not a file name in the row for %s", noticeList, text, m[1])
			}
			row.texts = append(row.texts, name[1])
		}
		rows = append(rows, row)
	}
	if len(rows) < 10 {
		t.Fatalf("%s: only %d rows read", noticeList, len(rows))
	}
	return rows
}

// rowOf is the one row for a Go module or an npm package.
func rowOf(t *testing.T, rows []shipped, name string) *shipped {
	t.Helper()
	var found *shipped
	for i := range rows {
		if rows[i].component == "`"+name+"`" {
			if found != nil {
				t.Errorf("%s has two rows in %s", name, noticeList)
			}
			found = &rows[i]
		}
	}
	if found == nil {
		t.Errorf("%s ships and has no row in %s", name, noticeList)
	} else if len(found.texts) != 1 {
		t.Errorf("%s has %d texts in %s, not one", name, len(found.texts), noticeList)
		found = nil
	}
	return found
}

func published(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name))) // #nosec G304 -- a file of this repository, read only.
	if err != nil {
		t.Fatalf("%s: unreadable", name)
	}
	return data
}

// goTool runs the pinned go command as a release build does: for Linux, with
// nothing from the environment that would choose other files.
func goTool(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", args...) // #nosec G204 -- fixed arguments and this repository's own package names.
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=-mod=readonly", "GOWORK=off")
	var problem bytes.Buffer
	cmd.Stderr = &problem
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v: %s", args[0], err, problem.String())
	}
	return strings.TrimSpace(string(out))
}

var (
	releasePrograms = regexp.MustCompile(`(?s)\nfor program in (keybash .+?); do\n`)
	licenceFile     = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|copyright|unlicense)`)
)

// legalFiles are the files of one directory that speak of its licence.
func legalFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("a module's directory is unreadable: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && licenceFile.MatchString(entry.Name()) && !strings.HasSuffix(entry.Name(), ".go") {
			names = append(names, entry.Name())
		}
	}
	return names
}

// Every module inside the programs a release carries is on the list with its
// own licence text, and no module is listed that does not ship.
func TestEveryGoModuleInAReleaseShipsItsLicence(t *testing.T) {
	programs := releasePrograms.FindSubmatch(published(t, "scripts/build-release.sh"))
	if programs == nil {
		t.Fatal("scripts/build-release.sh names no programs")
	}
	args := []string{"list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}\t{{$.Dir}}{{end}}{{end}}"}
	for _, program := range strings.Fields(strings.ReplaceAll(string(programs[1]), "\\\n", " ")) {
		args = append(args, "./cmd/"+program)
	}
	modules := map[string]string{}
	for _, line := range strings.Split(goTool(t, args...), "\n") {
		field := strings.Split(strings.TrimSpace(line), "\t")
		if len(field) != 3 {
			t.Fatalf("go list wrote %q", line)
		}
		modules[field[0]] = field[1]
		// Code copied into a module can bring a licence of its own.
		if field[2] != field[1] {
			if nested := legalFiles(t, field[2]); len(nested) > 0 {
				t.Errorf("a package of %s carries its own %v; review it and ship it", field[0], nested)
			}
		}
	}

	rows := licenceList(t)
	for module, dir := range modules {
		own := legalFiles(t, dir)
		if len(own) != 1 {
			t.Errorf("%s carries %v, not one licence text; review them and ship each", module, own)
			continue
		}
		if row := rowOf(t, rows, module); row != nil {
			sameText(t, module, filepath.Join(dir, own[0]), row.texts[0])
		}
	}
	for _, row := range rows {
		name := codeName.FindStringSubmatch(row.component)
		if name != nil && !strings.HasPrefix(name[1], "@") && modules[name[1]] == "" {
			t.Errorf("%s lists %s, which no program in a release contains", noticeList, name[1])
		}
	}

	// Go's runtime and standard library are in every program.
	sameText(t, "Go", filepath.Join(goTool(t, "env", "GOROOT"), "LICENSE"), "go-LICENSE.txt")
}

func sameText(t *testing.T, component, path, text string) {
	t.Helper()
	own, err := os.ReadFile(path) // #nosec G304 -- the licence of a module go.sum pins, or of the toolchain.
	if err != nil {
		t.Errorf("%s: its licence text is unreadable", component)
		return
	}
	if !bytes.Equal(own, published(t, noticeDir+"/"+text)) {
		t.Errorf("%s/%s is not %s's own licence text; read what changed", noticeDir, text, component)
	}
}

// Every package in web/vendor is on the list, its text is there, and nothing
// lies there that no manifest names.
func TestEveryBrowserPackageShipsItsLicence(t *testing.T) {
	var terminal struct {
		Package string
		Addons  map[string]string
		Files   map[string]string
	}
	if json.Unmarshal(published(t, "web/vendor/manifest.json"), &terminal) != nil || terminal.Package == "" || len(terminal.Files) == 0 {
		t.Fatal("web/vendor/manifest.json unreadable")
	}
	rows := licenceList(t)
	packages := []string{terminal.Package}
	for addon := range terminal.Addons {
		packages = append(packages, addon)
	}
	for _, name := range packages {
		if row := rowOf(t, rows, name); row != nil && terminal.Files[row.texts[0]] == "" {
			t.Errorf("web/vendor has no %s for %s", row.texts[0], name)
		}
	}
	for _, row := range rows {
		name := codeName.FindStringSubmatch(row.component)
		if name != nil && strings.HasPrefix(name[1], "@") && !slices.Contains(packages, name[1]) {
			t.Errorf("%s lists %s, which is not in web/vendor", noticeList, name[1])
		}
	}

	var desktop struct{ Files map[string]string }
	if json.Unmarshal(published(t, "web/vendor/ironrdp/manifest.json"), &desktop) != nil || len(desktop.Files) == 0 {
		t.Fatal("web/vendor/ironrdp/manifest.json unreadable")
	}
	for dir, files := range map[string]map[string]string{"web/vendor": terminal.Files, "web/vendor/ironrdp": desktop.Files} {
		entries, err := os.ReadDir(filepath.Join("..", "..", filepath.FromSlash(dir)))
		if err != nil {
			t.Fatalf("%s: unreadable", dir)
		}
		for _, entry := range entries {
			known := entry.Name() == "manifest.json" || dir == "web/vendor" && entry.IsDir() && entry.Name() == "ironrdp"
			if !known && files[entry.Name()] == "" {
				t.Errorf("%s/%s is in no manifest, so nobody says whose it is", dir, entry.Name())
			}
		}
	}
}

// Texts that hold many licences, with what the list says of each. Their own
// tests read them.
var collections = map[string]string{
	"IRONRDP-CRATES-LICENSES.txt": "each its own, beside its text",
	"RUST-LIBRARY-LICENSES.html":  "each part its own, beside its text",
}

// The build collects the licence texts of the crates it compiled into the
// browser module (scripts/rust-licences.py). What is vendored names each crate
// as CRATES.txt does, with its licence and a text under it.
func TestTheBrowserModulesCratesShipTheirLicences(t *testing.T) {
	reviewed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(published(t, "web/vendor/ironrdp/CRATES.txt"))), "\n") {
		name, rest, _ := strings.Cut(line, " ")
		version, licence, _ := strings.Cut(rest, " ")
		reviewed[name+" "+version+", "+licence] = true
	}
	entries := strings.Split(string(published(t, "web/vendor/ironrdp/IRONRDP-CRATES-LICENSES.txt")), "\n"+strings.Repeat("=", 80)+"\n")
	count := regexp.MustCompile(`^(\d+) Rust crates are compiled into this program\.`).FindStringSubmatch(entries[0])
	if count == nil {
		t.Fatal("the crates' licences do not say how many crates they are for")
	}
	// The most words any one text of a crate has.
	crates := map[string]int{}
	for _, entry := range entries[1:] {
		names, text, _ := strings.Cut(entry, "\n"+strings.Repeat("-", 80)+"\n")
		for _, line := range strings.Split(names, "\n") {
			crate, file, ok := strings.Cut(line, ": ")
			if !ok || file == "" || !reviewed[crate] {
				t.Errorf("%q is not a crate of CRATES.txt with its licence and file", line)
			}
			crates[crate] = max(crates[crate], len(strings.Fields(text)))
		}
	}
	for crate, words := range crates {
		if words < 60 { // as scripts/rust-licences.py: less only names a licence
			t.Errorf("%s has no whole licence text", crate)
		}
	}
	if len(crates) < 200 || strconv.Itoa(len(crates)) != count[1] {
		t.Errorf("%d crates have a text, %s are compiled", len(crates), count[1])
	}
	library := string(published(t, "web/vendor/ironrdp/RUST-LIBRARY-LICENSES.html"))
	for _, want := range []string{"<h1>Copyright notices for The Rust Standard Library</h1>", "Permission is hereby granted", "hashbrown", "</html>"} {
		if !strings.Contains(library, want) {
			t.Errorf("the Rust standard library's licences do not hold %q", want)
		}
	}
}

// Every text on the list exists once and is exactly the licence its row names,
// and the list names every text in docs/third-party and web/vendor.
func TestEveryLicenceTextIsTheLicenceItsRowNames(t *testing.T) {
	named := map[string]bool{"README.md": true}
	for _, row := range licenceList(t) {
		var found []string
		for _, text := range row.texts {
			if named[text] {
				t.Errorf("%s is named twice in %s", text, noticeList)
			}
			named[text] = true
			var at []string
			for _, dir := range textDirs {
				if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(dir), text)); err == nil {
					at = append(at, dir)
				}
			}
			if len(at) != 1 {
				t.Errorf("%s is in %v, not in one place", text, at)
				continue
			}
			if says, ok := collections[text]; ok {
				found = append(found, says)
				continue
			}
			licence := licenceOf(published(t, at[0]+"/"+text))
			if licence == "" {
				t.Errorf("%s/%s is not exactly a licence this test knows; read it", at[0], text)
			}
			found = append(found, licence)
		}
		if strings.Join(found, " OR ") != row.licence {
			t.Errorf("%s: the list says %s, its texts are %v", row.component, row.licence, found)
		}
	}
	for _, dir := range textDirs {
		entries, err := os.ReadDir(filepath.Join("..", "..", filepath.FromSlash(dir)))
		if err != nil {
			t.Fatalf("%s: unreadable", dir)
		}
		for _, entry := range entries {
			// Beside their code, the texts are the files named for it.
			text := dir == noticeDir || strings.Contains(entry.Name(), "LICENSE")
			if text && !named[entry.Name()] {
				t.Errorf("%s/%s is not on the list", dir, entry.Name())
			}
		}
	}
}

func TestAChangedLicenceIsNoLicenceThisTestKnows(t *testing.T) {
	for text, licence := range map[string]string{
		"docs/third-party/bbolt-LICENSE.txt":             "MIT",
		"docs/third-party/coder-websocket-LICENSE.txt":   "ISC",
		"docs/third-party/go-LICENSE.txt":                "BSD-3-Clause",
		"docs/third-party/schibsted-grotesk-LICENSE.txt": "OFL-1.1",
		"docs/third-party/simple-icons-LICENSE.md":       "CC0-1.0",
		"web/vendor/ironrdp/IRONRDP-LICENSE-APACHE":      "Apache-2.0",
		"web/vendor/xterm-LICENSE.txt":                   "MIT",
	} {
		whole := string(published(t, text))
		if got := licenceOf([]byte(whole)); got != licence {
			t.Errorf("%s reads as %q, not %s", text, got, licence)
		}
		middle := strings.LastIndex(whole[:len(whole)/2], " ")
		for change, altered := range map[string]string{
			"a condition added at the end":   whole + "\nThe Software may not be sold.\n",
			"a condition added at the start": "The Software may not be sold.\n\n" + whole,
			"a word added inside":            whole[:middle] + " not" + whole[middle:],
			"its last line cut":              whole[:strings.LastIndex(strings.TrimSpace(whole), "\n")],
			"nothing left":                   "",
		} {
			if got := licenceOf([]byte(altered)); got != "" {
				t.Errorf("%s with %s still reads as %s", text, change, got)
			}
		}
	}
}
