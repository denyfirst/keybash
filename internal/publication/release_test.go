package publication

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// What the release workflows and the build may do (ADR 0030). The scripts they
// call have tests that run them; a workflow runs on GitHub alone, so this
// reads it.

const (
	buildWorkflow     = ".github/workflows/build-release.yml"
	reproduceWorkflow = ".github/workflows/reproduce.yml"
)

// ways lists, in their order, all lines by which each job that checks, builds,
// reproduces or holds a token can bring something in from outside or send
// something out. A new one is written here on purpose, or fails. Version
// numbers are left out: internal/freshness holds the pins equal.
var ways = map[string]map[string][]string{
	buildWorkflow: {"gates": {
		`git init -q`,
		`git remote add origin "https://github.com/${GITHUB_REPOSITORY}.git"`,
		`git fetch -q --depth 1 origin "+refs/tags/${TAG}:refs/tags/${TAG}"`,
		`git checkout -q --detach "refs/tags/${TAG}"`,
		`open="$(gh pr list --repo "${GITHUB_REPOSITORY}" --state open --base main \`,
		`GOBIN="${tools}" go install golang.org/x/vuln/cmd/govulncheck@vN`,
		`run: rustup toolchain install N --profile minimal`,
		`cargo install --locked cargo-audit --version N --root "${tools}"`,
		`PATH="${tools}/bin:${PATH}" cargo audit --json --file rdp-proxy/Cargo.lock > "${RUNNER_TEMP}/audit.json" || true`,
	}, "build": {
		`git init -q`,
		`git remote add origin "https://github.com/${GITHUB_REPOSITORY}.git"`,
		`git fetch -q --depth 1 origin "+refs/tags/${TAG}:refs/tags/${TAG}"`,
		`git checkout -q --detach "refs/tags/${TAG}"`,
		`rustup toolchain install N --profile minimal`,
		`if gh release view "${TAG}" > /dev/null 2>&1; then`,
		`if [ "$(gh release view "${TAG}" --json isDraft --jq .isDraft)" = "true" ]; then`,
		`gh release delete "${TAG}" --yes`,
		`gh release create "${TAG}" dist/* \`,
	}},
	reproduceWorkflow: {"reproduce": {
		`git init -q`,
		`git remote add origin "https://github.com/${GITHUB_REPOSITORY}.git"`,
		`git fetch -q --depth 1 origin "+refs/tags/${TAG}:refs/tags/${TAG}"`,
		`git checkout -q --detach "refs/tags/${TAG}"`,
		`gh release download "${TAG}" --dir published`,
		// main's release keys, compared with the tag's and never run.
		`curl -fsSL "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/main/.allowed_signers" -o "${RUNNER_TEMP}/allowed_signers.main"`,
		`rustup toolchain install N --profile minimal`,
	}},
}

var (
	outside  = regexp.MustCompile(`\b(git|gh|curl|wget|docker|podman|npx?|pnpm|pip3?|cargo|rustup|apt|apt-get)\b|\bgo (run|install|get)\b|https?:|\buses:|\b(origin|FETCH_HEAD|heads)\b`)
	number   = regexp.MustCompile(`[0-9]+(\.[0-9]+)+`)
	elseStop = regexp.MustCompile(`if \[ "\$\(git rev-parse HEAD\)" != "\$\{CHECKED\}" \]; then\n(?:\s+echo [^\n]*\n)*\s+exit 1\n\s+fi\n`)
)

// commands is what a job runs or sets: its lines without the comments.
func commands(body string) string {
	var kept []string
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n") + "\n"
}

// main's copy of the tag check decides, in a job without a token that shares
// nothing with the others but its answer; they use the commit it checked and
// no other, and reach nowhere this test does not list.
func TestOnlyATagMainVouchesForIsBuiltOrReproduced(t *testing.T) {
	for _, file := range []string{buildWorkflow, reproduceWorkflow} {
		text, jobs := workflow(t, file)
		if !strings.Contains(text, "\npermissions: {}\n") {
			t.Errorf("%s: a job that names no permissions gets some", file)
		}
		if len(jobs) != 1+len(ways[file]) || jobs[0].key != "tag" {
			t.Fatalf("%s has %d jobs, want the tag job and %d more", file, len(jobs), len(ways[file]))
		}
		tag := commands(jobs[0].body)
		for _, line := range []string{
			"\n    permissions: {}\n",
			"\n      commit: ${{ steps.check.outputs.commit }}\n",
			`"+refs/tags/${TAG}:refs/tags/${TAG}"`, `"+refs/heads/main:refs/remotes/origin/main"`,
			`git show refs/remotes/origin/main:scripts/check-release-tag.sh > "${RUNNER_TEMP}/check-release-tag.sh"`,
			`sh "${RUNNER_TEMP}/check-release-tag.sh" "${TAG}" refs/remotes/origin/main`,
			`printf 'commit=%s\n' "$(git rev-parse "refs/tags/${TAG}^{commit}")" >> "${GITHUB_OUTPUT}"`,
		} {
			if !strings.Contains(tag, line) {
				t.Errorf("%s: the tag job lacks %q", file, strings.TrimSpace(line))
			}
		}
		if strings.Contains(tag, "github.token") || strings.Contains(tag, "secrets.") {
			t.Errorf("%s: the tag job holds a token", file)
		}
		for i, job := range jobs[1:] {
			work, needs := commands(job.body), "tag"
			if i > 0 {
				needs = "[tag, " + jobs[i].key + "]"
			}
			if !strings.Contains(work, "\n    needs: "+needs+"\n") || !strings.Contains(work, "\n          CHECKED: ${{ needs.tag.outputs.commit }}\n") || !elseStop.MatchString(work) {
				t.Errorf("%s: job %s does not wait for those before it, or does not stop unless it is on the commit the tag job checked", file, job.key)
			}
			var got []string
			for _, line := range strings.Split(work, "\n") {
				line = strings.TrimSpace(line)
				if outside.MatchString(strings.ReplaceAll(line, "git rev-parse HEAD", "")) {
					got = append(got, number.ReplaceAllString(line, "N"))
				}
			}
			if want := ways[file][job.key]; !slices.Equal(got, want) {
				t.Errorf("%s: job %s reaches outside by\n%s\nand this test lists\n%s", file, job.key, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
	}
	text, jobs := workflow(t, buildWorkflow)
	// What the gates compile and run is on no machine that builds or may write.
	gates, build := commands(jobs[1].body), commands(jobs[2].body)
	if !strings.Contains(gates, "\n    permissions:\n      contents: read\n      pull-requests: read\n\n") ||
		!strings.Contains(build, "\n    permissions:\n      contents: write\n\n") || strings.Count(text, ": write\n") != 1 {
		t.Error("the jobs of the release build may do more than read, but for the one that stages the draft")
	}
	// The crates' build scripts run where the token is, but not as its account.
	if strings.Contains(build, `sh scripts/build-release.sh`) || strings.Count(build, `sh scripts/build-apart.sh "${TAG}" `) != 2 {
		t.Error("the release is built by an account that may do more than build")
	}
	for _, gate := range []string{"go vet ./...", "go test ", "govulncheck\" ./...", "rust-advisories.py check"} {
		if !strings.Contains(gates, gate) || strings.Contains(build, gate) {
			t.Errorf("%q is not run apart from the build", gate)
		}
	}
	if strings.Contains(text, "continue-on-error") {
		t.Error("a gate that fails does not stop the build")
	}
	if !strings.Contains(text, "\nconcurrency:\n  group: build-release-${{ inputs.tag || github.ref_name }}\n  cancel-in-progress: false\n") {
		t.Error("two builds of one tag may run at once, or one that has begun is cancelled")
	}
}

// grep reads line by line, so a name with a line break in it would pass on its
// first line alone. Whatever matches a tag refuses other characters first.
func TestATagsCharactersAreReadBeforeItsForm(t *testing.T) {
	const form, guard = `grep -Eqx 'v[0-9]`, `'' | *[!A-Za-z0-9.-]*)`
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	scripts, err := filepath.Glob(filepath.Join("..", "..", "scripts", "*.sh"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, file := range append(files, scripts...) {
		name := filepath.ToSlash(strings.TrimPrefix(file, filepath.Join("..", "..")+string(filepath.Separator)))
		text := commands(repositoryFile(t, name))
		for {
			at := strings.Index(text, form)
			if at < 0 {
				break
			}
			found++
			if !strings.Contains(text[:at], guard) {
				t.Errorf("%s matches a tag line by line without refusing other characters first", name)
			}
			text = text[at+len(form):]
		}
	}
	if found < 8 {
		t.Errorf("found %d places that match a tag, want the 8 of the workflows and scripts", found)
	}
}

// The release build takes nothing from the machine's own Go settings; CI
// builds with others set and compares the bytes, and compares Windows' with
// Linux'.
func TestAReleaseIsBuiltTheSameEverywhere(t *testing.T) {
	build := commands(repositoryFile(t, "scripts/build-release.sh"))
	for _, line := range []string{
		"\nexport GOTOOLCHAIN=\"${toolchain}\" GOFLAGS=-mod=readonly CGO_ENABLED=0\n",
		"\nexport GOENV=off GOWORK=off GOEXPERIMENT='' GOFIPS140=off GOAMD64=v1\n",
		"\nunset GOOS GOARCH GOROOT GODEBUG GOCACHEPROG\n",
		"\nunset GOSUMDB GONOSUMDB GONOPROXY GOPRIVATE GOINSECURE\n",
	} {
		if !strings.Contains(build, line) {
			t.Errorf("scripts/build-release.sh lacks %q", strings.TrimSpace(line))
		}
	}
	_, jobs := ciJobs(t)
	for key, lines := range map[string][]string{
		"release": {
			"      programs: ${{ steps.release.outputs.programs }}\n",
			"        id: release\n",
			"GOAMD64=v3 GOFIPS140=latest GOEXPERIMENT=cgocheck2 GOTOOLCHAIN=go1.21.0",
			`cmp "${RUNNER_TEMP}/release-a/${name}.tar.gz" "${RUNNER_TEMP}/release-b/${name}.tar.gz"`,
			"sh scripts/test-release-tag.sh\n", "sh scripts/test-release-list.sh\n", "sh scripts/test-release-script.sh\n",
		},
		"release-windows": {
			"    needs: release\n", "    runs-on: windows-2025\n",
			"          LINUX: ${{ needs.release.outputs.programs }}\n",
			"          test -n \"${LINUX}\"\n          test \"${here}\" = \"${LINUX}\"\n",
			"sh scripts/test-release-script.sh\n", "sh scripts/test-publish-block.sh\n", "sh scripts/test-tag-push.sh\n",
		},
	} {
		at := slices.IndexFunc(jobs, func(j ciJob) bool { return j.key == key })
		if at < 0 {
			t.Errorf("ci.yml has no job %s", key)
			continue
		}
		for _, line := range lines {
			if !strings.Contains(commands(jobs[at].body), line) {
				t.Errorf("ci.yml: job %s lacks %q", key, strings.TrimSpace(line))
			}
		}
	}
}

// A release keeps what it was built with. main moving on fixes nothing on a
// server that runs it, so the newest one is scanned every night too.
func TestTheNewestReleaseIsScannedEveryNight(t *testing.T) {
	const night = "23 3 * * *"
	text, jobs := workflow(t, ".github/workflows/freshness.yml")
	if !strings.Contains(text, "\n    - cron: '"+night+"'\n") {
		t.Fatal("freshness.yml no longer runs every night")
	}
	at := slices.IndexFunc(jobs, func(j ciJob) bool { return j.key == "release" })
	if at < 0 {
		t.Fatal("freshness.yml does not look at the newest release")
	}
	body := commands(jobs[at].body)
	for _, line := range []string{
		"\n    if: github.event_name == 'workflow_dispatch' || github.event.schedule == '" + night + "'\n",
		"gh release list --exclude-drafts --exclude-pre-releases", "/govulncheck\" ./...", "cargo audit --json",
	} {
		if !strings.Contains(body, line) {
			t.Errorf("the look at the newest release lacks %q", strings.TrimSpace(line))
		}
	}
}
