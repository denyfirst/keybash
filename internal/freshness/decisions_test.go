package freshness

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const today Date = "2026-12-20"

func TestDecisionsFromTheRepository(t *testing.T) {
	root := os.DirFS("../..")
	pins, err := Pins(root)
	if err != nil {
		t.Fatal(err)
	}
	d, err := ReadDecisions(root, pins, DateOf(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	// What ships, and no scanner covers.
	for _, want := range []string{"Devolutions/IronRDP", "Devolutions/sspi-rs", "rust-lang/rust", "xtermjs/xterm.js"} {
		if !strings.Contains(strings.Join(d.Repositories, " ")+" ", want+" ") {
			t.Errorf("%s's advisories are not read", want)
		}
	}
}

// one is a decision with every field, changed for one case.
func one(change func(map[string]any)) map[string]any {
	d := map[string]any{"what": "A pin", "decided": "2026-12-20", "again": "2027-03-30", "reason": "because",
		"pin": "Rust", "crate": "heapless", "advisories": []string{"RUSTSEC-2026-0574"}, "waits_for": "winscard 0.5.0"}
	change(d)
	return d
}

func decisionsFile(t *testing.T, change func(map[string]any), decisions ...map[string]any) fstest.MapFS {
	t.Helper()
	file := map[string]any{"advisories_read_to": "2026-12-20", "repositories": []string{"example/repo"}, "decisions": decisions}
	change(file)
	b, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{DecisionsFile: {Data: b}}
}

func same(map[string]any) {}

func set(key string, value any) func(map[string]any) {
	return func(m map[string]any) { m[key] = value }
}

var watched = []Pin{{Name: "Rust"}, {Name: "tokio"}}

func TestDecisionsThatSayTooLittleOrTooMuchAreRefused(t *testing.T) {
	if _, err := ReadDecisions(decisionsFile(t, same, one(same)), watched, today); err != nil {
		t.Fatalf("a whole decision: %v", err)
	}
	// 100 days is the limit, and deciding and looking on one day is allowed.
	for _, again := range []string{"2027-03-30", "2026-12-20"} {
		if _, err := ReadDecisions(decisionsFile(t, same, one(set("again", again))), watched, today); err != nil {
			t.Errorf("again on %s: %v", again, err)
		}
	}
	for name, file := range map[string]fstest.MapFS{
		"no file":                    {},
		"not JSON":                   {DecisionsFile: {Data: []byte("{")}},
		"a second value":             {DecisionsFile: {Data: append(decisionsFile(t, same)[DecisionsFile].Data, "{}"...)}},
		"an unknown field":           decisionsFile(t, set("comment", "x")),
		"an unknown decision field":  decisionsFile(t, same, one(set("until", "2030-01-01"))),
		"advisories never read":      decisionsFile(t, set("advisories_read_to", "")),
		"advisories read tomorrow":   decisionsFile(t, set("advisories_read_to", "2026-12-21")),
		"no repository":              decisionsFile(t, set("repositories", []string{})),
		"a repository with a path":   decisionsFile(t, set("repositories", []string{"a/b/../c"})),
		"a repository with a query":  decisionsFile(t, set("repositories", []string{"a/b?x=1"})),
		"no name":                    decisionsFile(t, same, one(set("what", ""))),
		"a name with Markdown":       decisionsFile(t, same, one(set("what", "x | [y](https://example.com)"))),
		"no reason":                  decisionsFile(t, same, one(set("reason", " "))),
		"decided tomorrow":           decisionsFile(t, same, one(set("decided", "2026-12-21"))),
		"decided on no day":          decisionsFile(t, same, one(set("decided", "2026-02-30"))),
		"no day to look again":       decisionsFile(t, same, one(set("again", ""))),
		"again before it is decided": decisionsFile(t, same, one(set("again", "2026-12-19"))),
		"101 days without a look":    decisionsFile(t, same, one(set("again", "2027-03-31"))),
		"a pin nobody watches":       decisionsFile(t, same, one(set("pin", "rust"))),
		"a pin held twice":           decisionsFile(t, same, one(same), one(set("advisories", []string{"RUSTSEC-2026-0575"}))),
		"an advisory decided twice":  decisionsFile(t, same, one(same), one(set("pin", "tokio"))),
		"not a RustSec advisory":     decisionsFile(t, same, one(set("advisories", []string{"RUSTSEC-2026-*"}))),
		"advisories without a crate": decisionsFile(t, same, one(set("crate", ""))),
		"a crate without advisories": decisionsFile(t, same, one(set("advisories", nil))),
		"waiting for no version":     decisionsFile(t, same, one(set("waits_for", "winscard"))),
		"waiting for no crate":       decisionsFile(t, same, one(set("waits_for", "../x 0.5.0"))),
	} {
		if d, err := ReadDecisions(file, watched, today); err == nil {
			t.Errorf("%s: accepted as %+v", name, d)
		}
	}
}

func TestADecisionHoldsItsPinUntilItsDay(t *testing.T) {
	d := Decisions{Decisions: []Decision{{What: "Rust", Pin: "Rust", Again: "2027-03-20"}, {What: "a reminder", Again: "2027-03-20"}}}
	results := func() []Result {
		return []Result{{Pin: Pin{Name: "Rust", Version: "1.94.1"}, Newest: "1.100.1"}, {Pin: Pin{Name: "tokio", Version: "1.54.1"}, Newest: "1.54.2"},
			{Pin: Pin{Version: "1.0"}, Newest: "1.1"}}
	}
	for day, rustBehind := range map[Date]bool{"2026-12-20": false, "2027-03-19": false, "2027-03-20": true, "2027-03-21": true} {
		got := results()
		d.Hold(got, day)
		if got[0].Behind() != rustBehind {
			t.Errorf("%s: Rust behind %v, want %v", day, got[0].Behind(), rustBehind)
		}
		if !got[1].Behind() || !got[2].Behind() {
			t.Errorf("%s: a decision held another pin", day)
		}
	}
}

func TestLooksNameWhatIsDue(t *testing.T) {
	u, _ := fakeUpstream(t, map[string]string{
		"/crates/wi/ns/winscard": `{"vers":"0.5.0"}` + "\n" + `{"vers":"0.6.0"}`,
		"/crates/ch/ro/chrono":   `{"vers":"0.4.46"}`,
	})
	d := Decisions{Decisions: []Decision{
		{What: "stands", Decided: "2026-12-20", Again: "2026-12-21"},
		{What: "due today", Decided: "2026-12-01", Again: "2026-12-20"},
		{What: "its crate moved", Decided: "2026-12-20", Again: "2027-03-20", WaitsFor: "winscard 0.5.0"},
		{What: "its crate did not", Decided: "2026-12-20", Again: "2027-03-20", WaitsFor: "chrono 0.4.46"},
		{What: "no answer", Decided: "2026-12-01", Again: "2026-12-20", WaitsFor: "sspi 0.24.0"},
	}}
	looks := d.Looks(context.Background(), u, today)
	var open []string
	for _, l := range looks {
		if l.Open() {
			open = append(open, l.What)
		}
	}
	if got := strings.Join(open, ", "); got != "due today, its crate moved" {
		t.Errorf("open: %s", got)
	}
	if looks[4].Err == nil {
		t.Error("a failed lookup passed as an answer")
	}
	var out strings.Builder
	if err := ReportLooks(&out, looks); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"| stands | 2026-12-20 | 2026-12-21 | stands |",
		"| due today | 2026-12-01 | 2026-12-20 | **look again** |",
		"| its crate moved | 2026-12-20 | 2027-03-20 | **look again**: winscard 0.6.0 is out |",
		"| its crate did not | 2026-12-20 | 2027-03-20 | stands |",
		"| no answer | 2026-12-01 | 2026-12-20 | lookup failed |",
	} {
		if !strings.Contains(out.String(), line+"\n") {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}
}

func TestNewAdvisoriesSinceTheyWereRead(t *testing.T) {
	const path = "/gh/repos/example/repo/security-advisories"
	advisory := func(id, published string) string {
		return fmt.Sprintf(`{"ghsa_id":%q,"severity":"high","published_at":%q,"summary":"<b>words</b>"}`, id, published)
	}
	list := func(answer string) ([]Advisory, map[string]string, error) {
		u, tokens := fakeUpstream(t, map[string]string{path: answer})
		found, err := Decisions{AdvisoriesReadTo: today, Repositories: []string{"example/repo"}}.NewAdvisories(context.Background(), u)
		return found, tokens, err
	}

	// The day they were read to counts as unread: more can follow that day.
	found, tokens, err := list("[" + advisory("GHSA-aaaa-bbbb-cccc", "2026-12-21T01:00:00Z") + "," +
		advisory("GHSA-aaaa-bbbb-dddd", "2026-12-20T00:00:00Z") + "," +
		advisory("GHSA-aaaa-bbbb-eeee", "2026-12-19T23:59:59Z") + `,{"ghsa_id":"GHSA-aaaa-bbbb-ffff","severity":"[x](y)","published_at":"2026-12-21T00:00:00Z"}]`)
	if err != nil || len(found) != 3 {
		t.Fatalf("found %+v, %v", found, err)
	}
	if tokens[path] != "Bearer t" {
		t.Errorf("Authorization %q", tokens[path])
	}
	var out strings.Builder
	if err := ReportAdvisories(&out, found); err != nil {
		t.Fatal(err)
	}
	want := "| example/repo | [GHSA-aaaa-bbbb-cccc](https://github.com/example/repo/security/advisories/GHSA-aaaa-bbbb-cccc) | high | 2026-12-21 |\n"
	if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "| unknown | 2026-12-21 |") ||
		strings.Contains(out.String(), "words") || strings.Contains(out.String(), "(y)") || strings.Contains(out.String(), "eeee") {
		t.Errorf("report:\n%s", out.String())
	}

	if found, _, err := list("[]"); err != nil || len(found) != 0 {
		t.Errorf("no advisory: %+v, %v", found, err)
	}
	full := strings.Repeat(advisory("GHSA-aaaa-bbbb-cccc", "2026-12-21T01:00:00Z")+",", maxAdvisories-1) + advisory("GHSA-aaaa-bbbb-cccc", "2026-12-21T01:00:00Z")
	for name, answer := range map[string]string{
		"no list":        "null",
		"another object": `{"message":"Not Found"}`,
		"an odd ID":      "[" + advisory("GHSA-aaaa-bbbb-cccc](https://example.com)", "2026-12-21T01:00:00Z") + "]",
		"no date":        "[" + advisory("GHSA-aaaa-bbbb-cccc", "") + "]",
		"a full page":    "[" + full + "]",
	} {
		if found, _, err := list(answer); err == nil {
			t.Errorf("%s: accepted as %+v", name, found)
		}
	}
	u, _ := fakeUpstream(t, nil)
	if _, err := (Decisions{AdvisoriesReadTo: today, Repositories: []string{"example/gone"}}).NewAdvisories(context.Background(), u); err == nil {
		t.Error("a repository that does not answer passed as one without advisories")
	}
}
