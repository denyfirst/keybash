package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// fontSHA256 is the typeface Porch chose and pinned: Schibsted Grotesk, the
// variable Latin subset from @fontsource-variable/schibsted-grotesk 5.3.0. A
// font is a program a browser parses, so a different file is a decision
// somebody writes down here, never a side effect.
const fontSHA256 = "4c8b93f431d462c696e12b9d6a033feb3394d36e66e781357c496b95d8a75e05"

var sheets = []string{"keybash.css", "auth.css", "custody.css", "style.css", "desktop.css", "files.css"}

func sheet(t *testing.T, name string) string {
	t.Helper()
	data, err := Assets.ReadFile(name)
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return string(data)
}

func TestTheTypefaceIsTheOneChosenAndCarriesItsLicence(t *testing.T) {
	body, err := Assets.ReadFile(strings.TrimPrefix(FontPath, "/"))
	if err != nil {
		t.Fatalf("reading the typeface: %v", err)
	}
	if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != fontSHA256 {
		t.Errorf("the typeface is not the file that was chosen: sha256 %x", sum)
	}
	licence, err := os.ReadFile("../docs/third-party/schibsted-grotesk-LICENSE.txt")
	if err != nil {
		t.Fatalf("the typeface's licence is missing: %v", err)
	}
	for _, want := range []string{"SIL OPEN FONT LICENSE Version 1.1", "Copyright 2023 The Schibsted-Grotesk Project Authors"} {
		if !strings.Contains(string(licence), want) {
			t.Errorf("the typeface's licence does not say %q", want)
		}
	}
	// One face, from this server; no stylesheet loads anything else.
	shared := sheet(t, "keybash.css")
	if n := strings.Count(shared, "@font-face"); n != 1 {
		t.Errorf("keybash.css declares %d faces, not one", n)
	}
	for _, name := range sheets {
		urls := regexp.MustCompile(`url\(([^)]*)\)`).FindAllStringSubmatch(sheet(t, name), -1)
		for _, u := range urls {
			if name != "keybash.css" || u[1] != `"`+FontPath+`"` {
				t.Errorf("%s loads %s; only keybash.css may load the typeface, from this server", name, u[1])
			}
		}
		if strings.Contains(sheet(t, name), "@import") {
			t.Errorf("%s imports another stylesheet", name)
		}
	}
}

// Every page that is drawn loads the shared sheet and the typeface preload,
// so no page falls back to whatever the system draws.
func TestEveryPageLoadsTheSharedDesign(t *testing.T) {
	for _, page := range []string{"index.html", "remote-desktop.html", "remote-closed.html", "auth-login.html", "auth-workspace.html", "custody-login.html", "custody-workspace.html", "files.html"} {
		html := sheet(t, page)
		if !strings.Contains(html, `href="/keybash.css"`) || !strings.Contains(html, `href="`+FontPath+`" as="font"`) {
			t.Errorf("%s does not load the shared design", page)
		}
		if strings.Contains(html, "style=") || strings.Contains(html, "<style") {
			t.Errorf("%s carries inline styles", page)
		}
	}
}

// A session's own tab opens on the opening screen, in its markup: it is there
// at the first paint, before any script, however slow the network. The three
// pages draw it the same, a screen reader passes over the drawing, its one
// word is the wordmark, and it loads nothing. The terminal page's lab sign-in
// once stood there as a white panel until the script hid it: it now waits,
// hidden, for the lab's own page to ask for it. The terminal and the desktop
// are dark in both schemes, so their pages ask for a dark canvas at the top.
func TestEverySessionOpensBehindTheSameScreen(t *testing.T) {
	line := regexp.MustCompile(`(?m)^ *<div class="opening" data-made="1"><svg class="opening-art" viewBox="[0-9 ]+" aria-hidden="true" focusable="false">(.*)</svg><p class="opening-title">Connecting</p><p class="opening-how">([A-Za-z ]+)</p><p class="opening-long"><span class="opening-net">[^<]+</span><span class="opening-server">[^<]+</span></p></div>$`)
	word := regexp.MustCompile(`<text[^>]*>([^<]*)</text>`)
	parts := regexp.MustCompile(`(?s)<g class="opening-rack opening-far">(.*?)</g>|<ellipse class="opening-knock"[^>]*/>`)
	drawn := ""
	for page, kind := range map[string]string{"index.html": "SSH", "remote-desktop.html": "Remote desktop", "files.html": "Files"} {
		html := sheet(t, page)
		found := line.FindAllStringSubmatch(html, -1)
		if len(found) != 1 || strings.Count(html, `class="opening"`) != 1 {
			t.Fatalf("%s has %d opening screens, want one", page, len(found))
		}
		art := found[0][1]
		if found[0][2] != kind {
			t.Errorf("%s opens as %q, want %q", page, found[0][2], kind)
		}
		if drawn == "" {
			drawn = art
		}
		if art != drawn {
			t.Errorf("%s draws another opening screen than the other pages", page)
		}
		if words := word.FindAllStringSubmatch(art, -1); len(words) != 1 || words[0][1] != "keybash" {
			t.Errorf("%s: the drawing's words are %v, want the wordmark alone", page, words)
		}
		faded := parts.FindAllString(art, -1)
		if len(faded) != 2 || strings.Contains(strings.Join(faded, ""), "<text") {
			t.Errorf("%s: the parts drawn faded are %d, or hold a word", page, len(faded))
		}
		if strings.Count(art, "url(") != 1 || !strings.Contains(art, `fill="url(#opening-glow)"`) || strings.Contains(art, "href") || strings.Contains(art, "<image") {
			t.Errorf("%s: the drawing loads something", page)
		}
		if page != "files.html" && !strings.Contains(html, `<meta name="color-scheme" content="dark">`) {
			t.Errorf("%s does not ask for a dark canvas", page)
		}
	}
	if !strings.Contains(sheet(t, "index.html"), `<section id="login-panel" class="panel login-panel" hidden>`) {
		t.Error("the lab's sign-in shows before a script can hide it")
	}
}

// A one-time code is never a password field. A password manager would fill
// a saved password into it, hidden behind dots in front of a pasted code, or
// save the code as the account's password. Each is a visible one-time-code
// field, long enough to take a paste with spaces around it.
func TestOneTimeCodesAreNeverPasswordFields(t *testing.T) {
	input := regexp.MustCompile(`<input[^>]*>`)
	id := regexp.MustCompile(`\bid="([^"]+)"`)
	found := map[string]bool{}
	for _, page := range []string{"custody-login.html", "custody-workspace.html"} {
		for _, field := range input.FindAllString(sheet(t, page), -1) {
			m := id.FindStringSubmatch(field)
			if m == nil || !strings.HasSuffix(m[1], "-code") && m[1] != "enroll-setup" {
				continue
			}
			found[m[1]] = true
			if strings.Contains(field, `type="password"`) || !strings.Contains(field, `autocomplete="one-time-code"`) || !strings.Contains(field, `spellcheck="false"`) {
				t.Errorf("%s: %s is not a visible one-time-code field", page, m[1])
			}
		}
	}
	for _, want := range []string{"setup-code", "claim-code", "recover-code", "recover-phone-code", "enroll-setup", "enrollment-code", "factor-code", "stepup-code"} {
		if !found[want] {
			t.Errorf("the one-time code field %s was not found", want)
		}
	}
}

// The ratio text needs at the sizes these pages use. Nothing is set at a size
// where the large-text allowance would apply.
const readableContrast = 4.5

var (
	tokenPattern      = regexp.MustCompile(`--([a-z-]+):\s*(#[0-9a-fA-F]{6})\s*;`)
	textColourPattern = regexp.MustCompile(`(?m)(?:^|[;{\s])color:\s*var\(--([a-z-]+)\)`)
)

func relativeLuminance(hex string) float64 {
	channel := func(offset int) float64 {
		v, _ := strconv.ParseInt(hex[offset:offset+2], 16, 32)
		c := float64(v) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	hex = strings.TrimPrefix(hex, "#")
	return 0.2126*channel(0) + 0.7152*channel(2) + 0.0722*channel(4)
}

func contrast(a, b string) float64 {
	la, lb := relativeLuminance(a), relativeLuminance(b)
	return (math.Max(la, lb) + 0.05) / (math.Min(la, lb) + 0.05)
}

// schemes returns each scheme's tokens: the dark one is the light one with the
// dark block's overrides applied, as a browser resolves it.
func schemes(t *testing.T) map[string]map[string]string {
	t.Helper()
	shared := sheet(t, "keybash.css")
	block := func(from string) string {
		start := strings.Index(shared, from)
		if start < 0 {
			t.Fatalf("keybash.css has no %q block", from)
		}
		rest := shared[start:]
		end := strings.Index(rest, "\n}")
		if end < 0 {
			t.Fatalf("the %q block is not closed", from)
		}
		return rest[:end]
	}
	parse := func(text string) map[string]string {
		found := map[string]string{}
		for _, m := range tokenPattern.FindAllStringSubmatch(text, -1) {
			found[m[1]] = strings.ToLower(m[2])
		}
		return found
	}
	light := parse(block(":root {"))
	if len(light) < 12 {
		t.Fatalf("only %d colour tokens were found", len(light))
	}
	dark := map[string]string{}
	for k, v := range light {
		dark[k] = v
	}
	for k, v := range parse(block("@media screen and (prefers-color-scheme: dark)")) {
		dark[k] = v
	}
	return map[string]map[string]string{"light": light, "dark": dark}
}

func TestEveryColourTextIsSetInIsLegible(t *testing.T) {
	tables := schemes(t)
	used := map[string]bool{}
	for _, name := range sheets {
		for _, m := range textColourPattern.FindAllStringSubmatch(sheet(t, name), -1) {
			used[m[1]] = true
		}
	}
	if len(used) < 8 {
		t.Fatalf("only %d text colours were found, which is too few to be right", len(used))
	}
	for _, scheme := range []string{"light", "dark"} {
		tokens := tables[scheme]
		for token := range used {
			value, ok := tokens[token]
			if !ok {
				t.Errorf("%s: text is set in --%s, which is not defined", scheme, token)
				continue
			}
			// The one inversion: a busy button prints the paper on soft ink.
			if token == "paper" {
				if got := contrast(value, tokens["ink-soft"]); got < readableContrast {
					t.Errorf("%s: --paper on --ink-soft is %.2f:1", scheme, got)
				}
				continue
			}
			on := []string{"paper", "paper-sunk", "card"}
			// The session panel is dark in both schemes; its text is checked on it.
			if strings.HasPrefix(token, "term-") {
				on = []string{"term-bg", "term-bar"}
			}
			for _, surface := range on {
				if got := contrast(value, tokens[surface]); got < readableContrast {
					t.Errorf("%s: --%s (%s) on --%s (%s) is %.2f:1, below %.1f:1", scheme, token, value, surface, tokens[surface], got, readableContrast)
				}
			}
		}
		// Button labels are white on the accent, resting and hovered.
		for _, face := range []string{"accent", "accent-hover"} {
			if got := contrast("#ffffff", tokens[face]); got < readableContrast {
				t.Errorf("%s: white on --%s is %.2f:1", scheme, face, got)
			}
		}
	}
}

// The rule colour draws lines and is never text; it is below the threshold on
// purpose, so a word set in it would be unreadable.
func TestTheRuleColourIsNeverUsedForText(t *testing.T) {
	for _, name := range sheets {
		for _, m := range textColourPattern.FindAllStringSubmatch(sheet(t, name), -1) {
			if m[1] == "rule" || m[1] == "edge" || m[1] == "term-rule" {
				t.Errorf("%s sets text in --%s, a line colour", name, m[1])
			}
		}
	}
	for scheme, tokens := range schemes(t) {
		if got := contrast(tokens["rule"], tokens["paper"]); got >= readableContrast {
			t.Errorf("%s: --rule is %.2f:1 against paper; if it is dark enough for text, drop this exception", scheme, got)
		}
	}
}

// Keybash's colour is not a verdict's: verified, unverified and changed are
// said in green, amber and red, and no control may look like one of them.
func TestTheToolColourIsNeverAVerdictColour(t *testing.T) {
	for scheme, tokens := range schemes(t) {
		for _, control := range []string{"tool", "link", "accent", "accent-hover"} {
			for _, verdict := range []string{"strong", "weak", "insecure", "brand"} {
				if tokens[control] == tokens[verdict] {
					t.Errorf("%s: --%s is the same colour as --%s", scheme, control, verdict)
				}
			}
		}
	}
}

// Nothing a person reads rests faded: a state is said in words and colour, not
// opacity. A drawing may be: the servers far behind the opening screen's, and
// the ring that runs out from it, hold no words
// (TestEverySessionOpensBehindTheSameScreen).
func TestNoRestingStateIsFadedOut(t *testing.T) {
	// 0, 0.4, .4 and 40% alike; only 1 or 100% is a resting state.
	faded := regexp.MustCompile(`opacity:\s*(0?\.\d+|0|\d{1,2}(?:\.\d+)?%)\s*[;}!]`)
	// The parts of the drawing behind a page that belong to other pages are not
	// faded but not there, and nobody reads them.
	notDrawn := regexp.MustCompile(`(?m)^\.(?:room|rack)-[^{},]+(?:, \.(?:room|rack)-[^{},]+)* \{ opacity: 0; \}$`)
	drawing := regexp.MustCompile(`(?ms)^\.opening-(?:far|knock) \{[^{}]*\}$|^@keyframes opening-knock \{.*?^\}$`)
	for _, name := range sheets {
		for _, m := range faded.FindAllStringSubmatch(drawing.ReplaceAllString(notDrawn.ReplaceAllString(sheet(t, name), ""), ""), -1) {
			t.Errorf("%s fades a resting state to opacity %s", name, m[1])
		}
	}
}

// Icons are single lines with no shaded body, and nothing a person acts on or
// reads from is drawn with a gradient: tiles, avatars and buttons are flat. The
// only gradients light the page itself, behind everything, and let a line run
// out before the drawing.
func TestIconsTilesAndButtonsAreFlat(t *testing.T) {
	for _, name := range []string{"custody-workspace.html", "custody-login.html", "index.html", "remote-desktop.html", "remote-closed.html", "files.html", "custody.mjs", "app.mjs", "remote-desktop.mjs", "files.mjs", "files-socket.mjs", "session-ends.mjs", "opening.mjs"} {
		if text := sheet(t, name); strings.Contains(text, "g-soft") || strings.Contains(text, "'soft:") {
			t.Errorf("%s draws an icon with a shaded body", name)
		}
	}
	rule := regexp.MustCompile(`(?s)([^{};]+)\{([^{}]*)\}`)
	lit := map[string]bool{".workspace-main": true, ".backdrop-room": true, ".backdrop-print": true, "body.signin-page": true, "body.workspace:not([data-stage=\"ready\"])": true, ".server-card::before": true, ".folder-head:not(:has(.folder-actions))": true, ".activity-tabs-wrap::after": true}
	for _, name := range sheets {
		for _, m := range rule.FindAllStringSubmatch(sheet(t, name), -1) {
			if !strings.Contains(m[2], "gradient(") {
				continue
			}
			// A selector after a comment or inside a media query keeps only its last line.
			lines := strings.Split(strings.TrimSpace(m[1]), "\n")
			selector := strings.TrimSpace(lines[len(lines)-1])
			if i := strings.LastIndex(selector, "*/"); i >= 0 {
				selector = strings.TrimSpace(selector[i+2:])
			}
			for _, prefix := range []string{`:root:not([data-theme="light"]) `, `:root[data-theme="dark"] `} {
				selector = strings.TrimPrefix(selector, prefix)
			}
			if !lit[selector] {
				t.Errorf("%s draws %q with a gradient", name, selector)
			}
		}
	}
}

// The drawings behind the pages are decoration in the page's own markup: a
// screen reader passes over them, every shape one repeats is one it draws, they
// load nothing, and their colours come from the stylesheet. The fingerprint is
// the same around the password and around the code after it.
func TestTheBackdropsAreOnlyDrawings(t *testing.T) {
	line := regexp.MustCompile(`(?m)^<div class="backdrop backdrop-(print|room)" aria-hidden="true"><svg viewBox="[0-9 ]+" focusable="false">(.*)</svg></div>$`)
	drawings := map[string][]string{}
	for name, want := range map[string][]string{"custody-login.html": {"print"}, "custody-workspace.html": {"room", "print"}} {
		found := line.FindAllStringSubmatch(sheet(t, name), -1)
		if len(found) != len(want) || strings.Count(sheet(t, name), `class="backdrop`) != len(want) {
			t.Fatalf("%s has %d drawings, want %v", name, len(found), want)
		}
		for i, m := range found {
			if m[1] != want[i] {
				t.Errorf("%s: drawing %d is %q, want %q", name, i+1, m[1], want[i])
			}
			drawings[m[1]] = append(drawings[m[1]], m[2])
		}
	}
	if drawings["print"][0] != drawings["print"][1] {
		t.Error("the sign-in page and the code after it have different fingerprints")
	}
	attribute := regexp.MustCompile(` ([A-Za-z-]+)="([^"]*)"`)
	known := map[string]bool{"class": true, "d": true, "id": true, "href": true, "x": true, "y": true, "cx": true, "cy": true, "r": true, "transform": true, "stroke-dasharray": true, "stroke-dashoffset": true, "pathLength": true, "data-way": true, "data-off": true}
	for kind, copies := range drawings {
		ids := map[string]bool{}
		for _, m := range attribute.FindAllStringSubmatch(copies[0], -1) {
			if m[1] == "id" {
				ids["#"+m[2]] = true
			}
		}
		for _, m := range attribute.FindAllStringSubmatch(copies[0], -1) {
			if !known[m[1]] {
				t.Errorf("the %s sets %s in the page", kind, m[1])
			}
			if m[1] == "href" && !ids[m[2]] {
				t.Errorf("the %s repeats %q, which it does not draw", kind, m[2])
			}
		}
	}
}

// Every page of the menu has its own way through the room, with one end and one
// lit server, no two the same; and the racks a way asks out of its picture are
// never its own server's.
func TestEveryPageHasItsOwnWay(t *testing.T) {
	text := sheet(t, "custody-workspace.html")
	menu := map[string]bool{}
	for _, m := range regexp.MustCompile(`<a class="rail-item"[^>]* data-page="([a-z]+)"`).FindAllStringSubmatch(text, -1) {
		menu[m[1]] = true
	}
	if len(menu) < 12 {
		t.Fatalf("the menu has %d pages", len(menu))
	}
	place := regexp.MustCompile(` x="(\d+)" y="(\d+)"`)
	goals, ways := map[string]string{}, map[string]string{}
	for _, part := range []string{"room-way", "room-stop", "room-goal"} {
		seen := map[string]bool{}
		for _, m := range regexp.MustCompile(`<[^>]* class="`+part+`" data-way="([a-z]+)"([^>]*)>`).FindAllStringSubmatch(text, -1) {
			if !menu[m[1]] || seen[m[1]] {
				t.Errorf("%s of %q: not a page of the menu, or drawn twice", part, m[1])
			}
			seen[m[1]] = true
			if part == "room-goal" {
				goals[m[1]] = place.FindString(m[2])
			}
			if part == "room-way" {
				if other, same := ways[m[2]]; same {
					t.Errorf("%s and %s have the same way", other, m[1])
				}
				ways[m[2]] = m[1]
			}
		}
		if len(seen) != len(menu) {
			t.Errorf("%d pages have a %s, the menu has %d", len(seen), part, len(menu))
		}
	}
	for _, m := range regexp.MustCompile(`<use [^>]*( x="\d+" y="\d+") data-off="([a-z ]+)"/>`).FindAllStringSubmatch(text, -1) {
		for _, page := range strings.Fields(m[2]) {
			if !menu[page] || goals[page] == m[1] {
				t.Errorf("the rack at%s is out of the picture of %q: not a page of the menu, or its lit server", m[1], page)
			}
		}
	}
}

func TestTheContrastArithmeticIsRight(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want float64
	}{{"#000000", "#ffffff", 21}, {"#ffffff", "#ffffff", 1}, {"#777777", "#ffffff", 4.48}, {"#767676", "#ffffff", 4.54}} {
		if got := contrast(c.a, c.b); math.Abs(got-c.want) > 0.01 {
			t.Errorf("contrast(%s, %s) = %.2f, want %.2f", c.a, c.b, got, c.want)
		}
	}
}

// A person may choose light or dark; the page's root then says so. Every rule
// for the system's dark must leave a chosen light alone, and must have a twin,
// identical but for its first selector, for a chosen dark. A dark rule written
// once would show the wrong scheme to one of the two.
func TestEveryDarkRuleAlsoFollowsTheChoice(t *testing.T) {
	const (
		system = `:root:not([data-theme="light"])`
		chosen = `:root[data-theme="dark"]`
		media  = "@media screen and (prefers-color-scheme: dark)"
	)
	comment := regexp.MustCompile(`(?s)/\*.*?\*/`)
	space := regexp.MustCompile(`\s+`)
	flat := func(s string) string {
		return strings.TrimSpace(space.ReplaceAllString(comment.ReplaceAllString(s, ""), " "))
	}
	// block returns what is between the brace after at and its match.
	block := func(text string, at int) (string, int) {
		open := strings.IndexByte(text[at:], '{')
		if open < 0 {
			t.Fatal("a block has no opening brace")
		}
		depth := 0
		for i := at + open; i < len(text); i++ {
			switch text[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return text[at+open+1 : i], i + 1
				}
			}
		}
		t.Fatal("a block is not closed")
		return "", 0
	}
	rules := func(body string) [][2]string {
		var out [][2]string
		body = comment.ReplaceAllString(body, "")
		for {
			open := strings.IndexByte(body, '{')
			if open < 0 {
				if strings.TrimSpace(body) != "" {
					t.Fatalf("text outside a rule: %q", body)
				}
				return out
			}
			inner, end := block(body, 0)
			out = append(out, [2]string{flat(body[:open]), flat(inner)})
			body = body[end:]
		}
	}
	found := 0
	for _, name := range sheets {
		text := sheet(t, name)
		chosenRules := map[string]bool{}
		for at := 0; ; {
			i := strings.Index(text[at:], "@media screen {")
			if i < 0 {
				break
			}
			inner, end := block(text, at+i)
			for _, r := range rules(inner) {
				chosenRules[r[0]+" { "+r[1]+" }"] = true
			}
			at = end
		}
		if strings.Contains(text, "prefers-color-scheme: light") || strings.Count(text, "prefers-color-scheme") != strings.Count(text, media) {
			t.Errorf("%s asks for a scheme other than as %q", name, media)
		}
		for at := 0; ; {
			i := strings.Index(text[at:], media)
			if i < 0 {
				break
			}
			inner, end := block(text, at+i)
			for _, r := range rules(inner) {
				found++
				for _, selector := range topLevel(r[0]) {
					if !strings.HasPrefix(selector, system) {
						t.Errorf("%s: the dark rule %q does not leave a chosen light alone", name, selector)
					}
				}
				twin := strings.ReplaceAll(r[0], system, chosen) + " { " + r[1] + " }"
				if !chosenRules[twin] {
					t.Errorf("%s: the dark rule %q has no identical twin for a chosen dark", name, r[0])
				}
			}
			at = end
		}
		if strings.Count(text, chosen) != strings.Count(text, system) {
			t.Errorf("%s: %d rules for a chosen dark, %d for the system's", name, strings.Count(text, chosen), strings.Count(text, system))
		}
	}
	if found < 6 {
		t.Fatalf("only %d dark rules were found, which is too few to be right", found)
	}
}

// topLevel splits a selector list at its own commas, not those inside :is().
func topLevel(list string) []string {
	var out []string
	depth, start := 0, 0
	for i, c := range list {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(list[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(list[start:]))
}

// IronRDP's browser client is embedded exactly as its manifest records, and
// the manifest names exactly the vendored files. scripts/vendor-ironrdp-web.py
// checks those against CI's build of the pinned source (BROWSER-RDP-PAGE.md).
func TestTheIronRDPModuleIsEmbeddedAsItsManifestRecords(t *testing.T) {
	var manifest struct {
		Commit string            `json:"commit"`
		Files  map[string]string `json:"files"`
	}
	data, err := Assets.ReadFile("vendor/ironrdp/manifest.json")
	if err != nil || json.Unmarshal(data, &manifest) != nil {
		t.Fatalf("the IronRDP manifest is missing or unreadable: %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(manifest.Commit) || len(manifest.Files) == 0 {
		t.Fatalf("the IronRDP manifest names no full commit or no files: %q", manifest.Commit)
	}
	entries, err := Assets.ReadDir("vendor/ironrdp")
	if err != nil || len(entries) != len(manifest.Files)+1 {
		t.Fatalf("vendor/ironrdp holds %d entries for %d files", len(entries), len(manifest.Files))
	}
	for name, digest := range manifest.Files {
		file, err := Assets.ReadFile("vendor/ironrdp/" + name)
		sum := sha256.Sum256(file)
		if err != nil || hex.EncodeToString(sum[:]) != digest {
			t.Fatalf("%s is not the file the manifest records", name)
		}
	}
	wasm, _ := Assets.ReadFile("vendor/ironrdp/ironrdp_web_bg.wasm")
	if !strings.HasPrefix(string(wasm), "\x00asm\x01\x00\x00\x00") {
		t.Fatal("the vendored module is not WebAssembly version 1")
	}
}

// Each page links to its own section of docs/GUIDE.md, where the reasons the
// page leaves out are written. Every section it names must be one of the
// guide's headings, as GitHub writes their anchors, so no page links to
// nothing.
func TestEveryPageGuideSectionExists(t *testing.T) {
	script, err := Assets.ReadFile("custody.mjs")
	if err != nil {
		t.Fatal(err)
	}
	guide, err := os.ReadFile("../docs/GUIDE.md")
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(guide), "\n") {
		heading, ok := strings.CutPrefix(strings.TrimSpace(line), "## ")
		if !ok {
			continue
		}
		var anchor strings.Builder
		for _, r := range strings.ToLower(heading) {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
				anchor.WriteRune(r)
			case r == ' ':
				anchor.WriteRune('-')
			}
		}
		anchors[anchor.String()] = true
	}
	named := regexp.MustCompile(`guide: '([a-z0-9-]+)'`).FindAllStringSubmatch(string(script), -1)
	if len(named) != 15 {
		t.Fatalf("%d pages name a guide section, want 15", len(named))
	}
	for _, section := range named {
		if !anchors[section[1]] {
			t.Errorf("a page links to #%s, which docs/GUIDE.md does not have", section[1])
		}
	}
	if !strings.Contains(string(script), "const guideHome = 'https://github.com/denyfirst/keybash/blob/main/docs/GUIDE.md';") {
		t.Error("the guide link does not lead to docs/GUIDE.md")
	}
}

// A browser's own short dates differ between browsers and over the year, and
// from the ones session-ends.mjs writes: "Fri, 1 Jan 2027", "3 Sept". So no
// page asks a browser for one.
func TestNoPageAsksTheBrowserForAShortDate(t *testing.T) {
	entries, err := Assets.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".mjs") {
			continue
		}
		read++
		if text := sheet(t, entry.Name()); strings.Contains(text, "month: 'short'") || strings.Contains(text, "month:'short'") {
			t.Errorf("%s asks the browser for a short date", entry.Name())
		}
	}
	if read < 10 {
		t.Fatalf("read %d scripts", read)
	}
}

// The Files page shows names a server chose, so its scripts never parse
// markup or evaluate code, and never open what they download: a file is only
// ever saved (ADR 0011).
func TestTheFilesPageNeverParsesMarkupOrOpensAFile(t *testing.T) {
	for _, name := range []string{"files.mjs", "files-socket.mjs", "session-ends.mjs", "opening.mjs", "page-key.mjs", "unseen.mjs"} {
		text := sheet(t, name)
		for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment", "srcdoc", "eval(", "new Function", "window.open", "location.href =", "location.assign", "setAttribute('href'", ".src ="} {
			if strings.Contains(text, banned) {
				t.Errorf("%s uses %s", name, banned)
			}
		}
	}
	files := sheet(t, "files.mjs")
	if !strings.Contains(files, "type: 'application/octet-stream'") || !strings.Contains(files, "link.download = saveName(") {
		t.Error("a download is not saved as an opaque file under a cleaned name")
	}
}
