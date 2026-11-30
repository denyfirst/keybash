package version

import (
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

const commit40 = "77dbfb72013153340b6f4d1751593d3a4f93c0c7"

// Only vX.Y.Z, each number at most four digits, is a release's name.
func TestOnlyAReleaseNameIsARelease(t *testing.T) {
	for _, good := range []string{"v0.1.0", "v1.2.3", "v0.27.10", "v9999.9999.9999"} {
		if !IsRelease(good) {
			t.Errorf("%q is a release name", good)
		}
	}
	for _, bad := range []string{"", "0.1.0", "v0.1", "v0.1.0.0", "v0.1.0-rc1", "v12345.0.0", "v0.1.0 ", " v0.1.0", "v0.1.0\n", "V0.1.0", "v01.2.3x", "v0.1.-1"} {
		if IsRelease(bad) {
			t.Errorf("%q is not a release name", bad)
		}
	}
}

// A release build is believed only from a whole stamp; a dry run keeps its
// name but is not a release; anything else reads what Go recorded.
func TestTheStampIsBelievedOnlyWhole(t *testing.T) {
	recorded := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: strings.Repeat("a", 40)},
		{Key: "vcs.time", Value: "2026-11-29T10:00:00Z"},
		{Key: "vcs.modified", Value: "true"},
	}}
	release := describe("v0.1.0", commit40, "1764410400", recorded, true)
	if release.Name != "v0.1.0" || release.Commit != commit40 || !release.Time.Equal(time.Unix(1764410400, 0)) || release.Modified || !release.Release() {
		t.Fatalf("release build = %+v", release)
	}
	dry := describe("v0.1.0-rc1", commit40, "1764410400", recorded, true)
	if dry.Name != "v0.1.0-rc1" || dry.Release() {
		t.Fatalf("dry run = %+v", dry)
	}
	source := Build{Commit: strings.Repeat("a", 40), Time: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC), Modified: true}
	for _, stamp := range [][3]string{
		{"", "", ""},
		{"v0.1.0", "", "1764410400"},
		{"v0.1.0", commit40, ""},
		{"v0.1.0", commit40, "-5"},
		{"v0.1.0", commit40, "01764410400"},
		{"v0.1.0", strings.ToUpper(commit40), "1764410400"},
		{"v0.1", commit40, "1764410400"},
		{"main", commit40, "1764410400"},
		{"v0.1.0<script>", commit40, "1764410400"},
	} {
		if got := describe(stamp[0], stamp[1], stamp[2], recorded, true); got != source {
			t.Errorf("stamp %q = %+v, want the recorded build", stamp, got)
		}
	}
	for _, info := range []*debug.BuildInfo{nil, {}, {Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc123"}}}} {
		if got := describe("", "", "", info, info != nil); got != (Build{}) {
			t.Errorf("no commit recorded = %+v", got)
		}
	}
}

// A build from source is reported only as Go recorded it: a full lowercase
// commit, its time in UTC, and whether the tree had local changes. Anything
// else is none.
func TestASourceBuildReportsOnlyAFullCommit(t *testing.T) {
	commit := strings.Repeat("0123456789", 4)
	info := func(settings ...debug.BuildSetting) *debug.BuildInfo { return &debug.BuildInfo{Settings: settings} }
	for _, c := range []struct {
		name string
		info *debug.BuildInfo
		ok   bool
		want Build
	}{
		{"no build info", nil, false, Build{}},
		{"no commit", info(debug.BuildSetting{Key: "vcs.time", Value: "2026-10-30T12:46:54Z"}), true, Build{}},
		{"full", info(debug.BuildSetting{Key: "vcs.revision", Value: commit}, debug.BuildSetting{Key: "vcs.time", Value: "2026-10-30T14:46:54+02:00"}, debug.BuildSetting{Key: "vcs.modified", Value: "true"}), true,
			Build{Commit: commit, Time: time.Date(2026, 10, 30, 12, 46, 54, 0, time.UTC), Modified: true}},
		{"short commit", info(debug.BuildSetting{Key: "vcs.revision", Value: commit[:12]}, debug.BuildSetting{Key: "vcs.modified", Value: "true"}), true, Build{}},
		{"uppercase", info(debug.BuildSetting{Key: "vcs.revision", Value: strings.ToUpper(strings.Repeat("ab", 20))}), true, Build{}},
		{"markup", info(debug.BuildSetting{Key: "vcs.revision", Value: commit[:39] + "<"}), true, Build{}},
		{"bad time", info(debug.BuildSetting{Key: "vcs.revision", Value: commit}, debug.BuildSetting{Key: "vcs.time", Value: "yesterday"}), true, Build{Commit: commit}},
	} {
		got := describe("", "", "", c.info, c.ok)
		if got.Name != c.want.Name || got.Commit != c.want.Commit || !got.Time.Equal(c.want.Time) || got.Modified != c.want.Modified || got.Time.Location() != time.UTC {
			t.Errorf("%s: got %+v", c.name, got)
		}
	}
}
