package publication

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The checks main requires, by the names GitHub knows them by. The list is
// kept in the repository's settings; a change here needs the same change
// there, or no pull request can merge. main requires CodeQL too, which GitHub
// runs by itself: no job here is it.
var requiredChecks = []string{
	"Build and test", "Commit signatures", "IronRDP browser build", "RDP proxy", "Static and vulnerability analysis",
}

type ciJob struct{ key, name, body string }

var (
	jobLine   = regexp.MustCompile(`(?m)^  ([a-z][a-z-]*):$`)
	jobName   = regexp.MustCompile(`(?m)^    name: (.+)$`)
	jobNeeds  = regexp.MustCompile(`(?m)^    needs: \[(.+)\]$`)
	jobIf     = regexp.MustCompile(`(?m)^    if: (.+)$`)
	gateRun   = regexp.MustCompile(`(?s)\n        run: \|\n(.+)$`)
	buildTags = regexp.MustCompile(`(?m)^//go:build (.*[a-z]lab.*)$`)
	testFunc  = regexp.MustCompile(`(?m)^func (Test\w+)\(`)
	fuzzFunc  = regexp.MustCompile(`(?m)^func (Fuzz\w+)\(`)
	runName   = regexp.MustCompile(`'(\^Test[^']*)'`)
	nodeTests = regexp.MustCompile(`['"]node:test['"]`)
)

func repositoryFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name))) // #nosec G304 -- fixed names in this repository.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func ciJobs(t *testing.T) (string, []ciJob) {
	t.Helper()
	return workflow(t, ".github/workflows/ci.yml")
}

func workflow(t *testing.T, file string) (string, []ciJob) {
	t.Helper()
	text := repositoryFile(t, file)
	_, jobs, found := strings.Cut(text, "\njobs:\n")
	if !found {
		t.Fatalf("%s has no jobs", file)
	}
	var all []ciJob
	starts := jobLine.FindAllStringSubmatchIndex(jobs, -1)
	for i, at := range starts {
		end := len(jobs)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		job := ciJob{key: jobs[at[2]:at[3]], body: jobs[at[1]:end]}
		name := jobName.FindStringSubmatch(job.body)
		if name == nil {
			t.Fatalf("job %s has no name", job.key)
		}
		job.name = name[1]
		all = append(all, job)
	}
	return text, all
}

func gateJob(t *testing.T, jobs []ciJob) (ciJob, []string) {
	t.Helper()
	at := slices.IndexFunc(jobs, func(j ciJob) bool { return j.name == "Build and test" })
	if at < 0 {
		t.Fatal("no job is named Build and test")
	}
	needs := jobNeeds.FindStringSubmatch(jobs[at].body)
	if needs == nil {
		t.Fatal("Build and test waits for no other job")
	}
	return jobs[at], strings.Split(needs[1], ", ")
}

// Every job of ci.yml can stop a merge: main requires it by name, or Build
// and test waits for it. GitHub counts a skipped required check as passed, so
// no job but two has a condition: the gate always runs, and only a pull
// request has commits to verify.
func TestEveryJobOfCICanStopAMerge(t *testing.T) {
	text, jobs := ciJobs(t)
	if strings.Contains(text, "continue-on-error") {
		t.Error("a step of ci.yml may fail without failing its job")
	}
	_, parts := gateJob(t, jobs)
	var names []string
	for _, job := range jobs {
		switch required := slices.Contains(requiredChecks, job.name); {
		case required:
			names = append(names, job.name)
		case !slices.Contains(parts, job.key):
			t.Errorf("job %s (%s) can fail and still be merged: name it in the needs of Build and test", job.key, job.name)
		}
		condition := ""
		if found := jobIf.FindStringSubmatch(job.body); found != nil {
			condition = found[1]
		}
		want := map[string]string{"Build and test": "always()", "Commit signatures": "github.event_name == 'pull_request'"}[job.name]
		if condition != want {
			t.Errorf("job %s has the condition %q, want %q", job.key, condition, want)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, requiredChecks) {
		t.Errorf("ci.yml has the required checks %q, want %q", names, requiredChecks)
	}
	for _, part := range parts {
		if !slices.ContainsFunc(jobs, func(j ciJob) bool { return j.key == part }) {
			t.Errorf("Build and test waits for %s, which is not a job", part)
		}
	}
}

// needTool skips where a developer's machine lacks the tool, and fails in CI,
// where these tests decide.
func needTool(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI has no %s", name)
		}
		t.Skipf("no %s here", name)
	}
	return path
}

// The gate's own lines, as ci.yml has them, pass only when every part did.
func TestBuildAndTestPassesOnlyWhenEveryPartDid(t *testing.T) {
	_, jobs := ciJobs(t)
	gate, parts := gateJob(t, jobs)
	found := gateRun.FindStringSubmatch(gate.body)
	if found == nil {
		t.Fatal("Build and test runs nothing")
	}
	bash := needTool(t, "bash")
	needTool(t, "jq")
	passes := func(results map[string]string) bool {
		needs := map[string]any{}
		for part, result := range results {
			needs[part] = map[string]any{"result": result, "outputs": map[string]string{}}
		}
		parts, err := json.MarshalIndent(needs, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		// GitHub runs a step's lines with `bash -e`.
		run := exec.Command(bash, "-e", "-c", found[1]) // #nosec G204 -- this repository's own workflow.
		run.Env = append(os.Environ(), "PARTS="+string(parts))
		return run.Run() == nil
	}
	all := func() map[string]string {
		m := map[string]string{}
		for _, part := range parts {
			m[part] = "success"
		}
		return m
	}
	if !passes(all()) {
		t.Error("refused although every part passed")
	}
	for _, part := range parts {
		for _, result := range []string{"failure", "cancelled", "skipped", ""} {
			results := all()
			results[part] = result
			if passes(results) {
				t.Errorf("passed although %s ended as %q", part, result)
			}
		}
		results := all()
		delete(results, part)
		if passes(results) {
			t.Errorf("passed without %s", part)
		}
	}
	if passes(nil) {
		t.Error("passed with no part at all")
	}
}

func goTestFiles(t *testing.T, each func(dir, text string)) {
	t.Helper()
	for _, top := range []string{"cmd", "internal", "web"} {
		root := os.DirFS(filepath.Join("..", "..", top))
		err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "node_modules" {
				return fs.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(name, "_test.go") {
				return nil
			}
			b, err := fs.ReadFile(root, name)
			if err != nil {
				return err
			}
			dir := top
			if at := strings.LastIndexByte(name, '/'); at >= 0 {
				dir += "/" + name[:at]
			}
			each(dir, string(b))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// A test behind a lab's build tag runs only where something names it: `go
// test ./...` passes over it in silence.
func TestEveryLabTestIsRunBySomething(t *testing.T) {
	// Two previews for a person at a workstation (scripts/demo.ps1).
	previews := []string{"TestInteractiveDemo", "TestInteractiveDemoServe"}
	sources := []string{repositoryFile(t, ".github/workflows/ci.yml")}
	labs, err := filepath.Glob(filepath.Join("..", "..", "scripts", "*-lab.sh"))
	if err != nil || len(labs) == 0 {
		t.Fatal("no lab script found")
	}
	for _, lab := range labs {
		sources = append(sources, repositoryFile(t, "scripts/"+filepath.Base(lab)))
	}
	var patterns []*regexp.Regexp
	for _, found := range runName.FindAllStringSubmatch(strings.Join(sources, "\n"), -1) {
		pattern, err := regexp.Compile(found[1])
		if err != nil {
			t.Fatalf("%s: %v", found[1], err)
		}
		patterns = append(patterns, pattern)
	}
	tests := 0
	goTestFiles(t, func(dir, text string) {
		if !buildTags.MatchString(text) {
			return
		}
		for _, found := range testFunc.FindAllStringSubmatch(text, -1) {
			name := found[1]
			tests++
			// A child is started by the test that needs it.
			if strings.HasSuffix(name, "Child") || slices.Contains(previews, name) {
				continue
			}
			if !slices.ContainsFunc(patterns, func(p *regexp.Regexp) bool { return p.MatchString(name) }) {
				t.Errorf("%s: %s is behind a build tag, and neither ci.yml nor a lab script runs it", dir, name)
			}
		}
	})
	if tests < 20 {
		t.Fatalf("only %d lab tests found", tests)
	}
}

// Every fuzz target is one that scripts/fuzz.sh finds, in a part CI runs.
func TestEveryFuzzTargetRunsInCI(t *testing.T) {
	text, _ := ciJobs(t)
	for _, line := range []string{"\n        part: [identity, rest]\n", "\n        run: sh scripts/fuzz.sh ${{ matrix.part }}\n"} {
		if !strings.Contains(text, line) {
			t.Errorf("ci.yml lacks %q", strings.TrimSpace(line))
		}
	}
	var want []string
	goTestFiles(t, func(dir, text string) {
		if fuzz := fuzzFunc.FindAllStringSubmatch(text, -1); fuzz != nil && buildTags.MatchString(text) {
			t.Errorf("%s: %s is behind a build tag, which scripts/fuzz.sh does not give", dir, fuzz[0][1])
		}
		for _, found := range fuzzFunc.FindAllStringSubmatch(text, -1) {
			part := "rest"
			if dir == "internal/identity" {
				part = "identity"
			}
			want = append(want, part+" "+dir+" "+found[1])
		}
	})
	if runtime.GOOS == "windows" && os.Getenv("CI") == "" {
		if _, err := exec.LookPath("sh"); err != nil {
			t.Skip("no sh here")
		}
	}
	list := exec.Command(needTool(t, "sh"), "scripts/fuzz.sh", "list")
	list.Dir = filepath.Join("..", "..")
	out, err := list.Output()
	if err != nil {
		t.Fatalf("scripts/fuzz.sh list: %v", err)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	slices.Sort(got)
	slices.Sort(want)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("scripts/fuzz.sh finds\n%s\nand the packages have\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Every test of the pages' own code is one that CI and the local check run.
// Node says "passed" for a pattern that finds no file, so what the pattern
// finds is held here too.
func TestEveryPageTestRunsInCI(t *testing.T) {
	const pattern = "web/*.test.mjs"
	for _, file := range []string{".github/workflows/ci.yml", "scripts/check.ps1"} {
		var runs []string
		for _, line := range strings.Split(commands(repositoryFile(t, file)), "\n") {
			if strings.Contains(line, "node --test") {
				runs = append(runs, strings.TrimSpace(line))
			}
		}
		if want := []string{"node --test '" + pattern + "'"}; !slices.Equal(runs, want) {
			t.Errorf("%s runs the page tests by %q, want %q", file, runs, want)
		}
	}
	out, err := exec.Command("git", "-C", filepath.Join("..", ".."), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.mjs", "*.js", "*.cjs").Output()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		matches, err := path.Match(pattern, name)
		if err != nil {
			t.Fatal(err)
		}
		// A file deleted and not yet staged is still listed.
		b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name))) // #nosec G304 -- names git lists in this repository.
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if tests := nodeTests.Match(b); tests != matches {
			t.Errorf("%s: uses node:test is %t, and %s finds it is %t", name, tests, pattern, matches)
		}
		if matches {
			found++
		}
	}
	if found < 10 {
		t.Fatalf("only %d page test files found", found)
	}
}
