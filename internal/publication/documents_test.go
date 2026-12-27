package publication

import (
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

var (
	documentLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	codeSpan     = regexp.MustCompile("`[^`\n]*`")
	linkedName   = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

// prose is a document without its code blocks, where a link is only text.
func prose(document string) string {
	var kept []string
	fence := ""
	for _, line := range strings.Split(document, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case fence != "":
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
		case strings.HasPrefix(trimmed, "```"), strings.HasPrefix(trimmed, "~~~"):
			fence = trimmed[:3]
		default:
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// anchors are the names GitHub gives a document's headings: lower case, only
// letters, digits, hyphens and underscores, a space as a hyphen.
func anchors(document string) map[string]bool {
	found := map[string]bool{}
	for _, line := range strings.Split(prose(document), "\n") {
		text := strings.TrimLeft(line, "#")
		if level := len(line) - len(text); level == 0 || level > 6 || !strings.HasPrefix(text, " ") {
			continue
		}
		text = linkedName.ReplaceAllString(strings.TrimSpace(text), "$1")
		found[strings.Map(func(r rune) rune {
			switch {
			case r == ' ':
				return '-'
			case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
				return unicode.ToLower(r)
			}
			return -1
		}, text)] = true
	}
	return found
}

// deadLinks lists the links of one document that lead to nothing the
// repository holds. files has every tracked path and its folders, so a name
// that differs only in its capitals is found on Windows too.
func deadLinks(name, document string, files map[string]bool, read func(string) string) []string {
	var dead []string
	for _, match := range documentLink.FindAllStringSubmatch(codeSpan.ReplaceAllString(prose(document), "`code`"), -1) {
		link := match[1]
		if strings.Contains(link, "://") || strings.HasPrefix(link, "mailto:") {
			continue
		}
		target, anchor, _ := strings.Cut(link, "#")
		if target == "" {
			target = name
		} else {
			target = path.Join(path.Dir(name), target)
		}
		if !files[target] || anchor != "" && strings.HasSuffix(target, ".md") && !anchors(read(target))[anchor] {
			dead = append(dead, link)
		}
	}
	return dead
}

func TestEveryLinkInADocumentLeadsSomewhere(t *testing.T) {
	list := exec.Command("git", "ls-files", "-z")
	list.Dir = filepath.Join("..", "..")
	out, err := list.Output()
	if err != nil {
		t.Skip("not a Git checkout; CI and scripts/check.ps1 run from one")
	}
	files := map[string]bool{}
	var documents []string
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if strings.HasSuffix(name, ".md") {
			documents = append(documents, name)
		}
		for ; name != "."; name = path.Dir(name) {
			files[name] = true
		}
	}
	read := func(name string) string { return repositoryFile(t, name) }
	links := 0
	for _, name := range documents {
		text := read(name)
		links += len(documentLink.FindAllString(text, -1))
		for _, link := range deadLinks(name, text, files, read) {
			t.Errorf("%s links to %s, which leads nowhere", name, link)
		}
	}
	if len(documents) < 50 || links < 50 {
		t.Fatalf("read %d documents with %d links: not this repository's", len(documents), links)
	}
	// GitHub shows these three by their names, in the root.
	for _, name := range []string{"CONTRIBUTING.md", "LICENSE", "SECURITY.md"} {
		if !files[name] {
			t.Errorf("%s is missing from the root, where GitHub looks for it", name)
		}
	}
}

// The pages link to the documents as GitHub shows them; a heading that was
// renamed would leave somebody at the top of a long page.
func TestEveryLinkFromAPageToADocumentLeadsSomewhere(t *testing.T) {
	document := regexp.MustCompile(`https://github\.com/denyfirst/keybash/blob/main/([A-Za-z0-9_./-]+)(?:#([A-Za-z0-9_-]+))?`)
	pages, err := filepath.Glob(filepath.Join("..", "..", "web", "*.*"))
	if err != nil {
		t.Fatal(err)
	}
	links := 0
	for _, page := range pages {
		if ext := filepath.Ext(page); ext != ".html" && ext != ".mjs" {
			continue
		}
		name := "web/" + filepath.Base(page)
		for _, match := range document.FindAllStringSubmatch(repositoryFile(t, name), -1) {
			links++
			if text := repositoryFile(t, match[1]); match[2] != "" && !anchors(text)[match[2]] {
				t.Errorf("%s links to %s#%s, which has no such heading", name, match[1], match[2])
			}
		}
	}
	if links < 2 {
		t.Fatalf("found %d links from the pages: this test looks in the wrong place", links)
	}
}

func TestADeadLinkIsFound(t *testing.T) {
	documents := map[string]string{
		"README.md":     "# Top\n",
		"docs/GUIDE.md": "# Guide\n\n## An account's page\n\n```sh\n# not a heading\n```\n\n### [Linked](x.md) `code`, and more\n",
	}
	files := map[string]bool{"README.md": true, "docs": true, "docs/GUIDE.md": true}
	read := func(name string) string { return documents[name] }
	for _, link := range []string{
		"../README.md", "../docs", "#guide", "#an-accounts-page", "GUIDE.md#linked-code-and-more", "../README.md#top",
		"https://example.com/nothing", "mailto:someone@example.com",
	} {
		if dead := deadLinks("docs/GUIDE.md", "[a]("+link+")", files, read); len(dead) != 0 {
			t.Errorf("%s was taken for a dead link", link)
		}
	}
	for _, link := range []string{"README.md", "guide.md", "../docs/OTHER.md", "../../README.md", "#not-a-heading", "../README.md#guide", "#An-accounts-page"} {
		if dead := deadLinks("docs/GUIDE.md", "[a]("+link+")", files, read); len(dead) != 1 {
			t.Errorf("%s leads nowhere, and passed", link)
		}
	}
	for _, text := range []string{"`[a](gone.md)`", "```\n[a](gone.md)\n```", "~~~\n[a](gone.md)\n~~~"} {
		if dead := deadLinks("docs/GUIDE.md", text, files, read); len(dead) != 0 {
			t.Errorf("a link that is only code was followed: %q", text)
		}
	}
}
