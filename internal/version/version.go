// Package version names the build a copy of Keybash runs (ADR 0013).
//
// A release build sets name, commit and time with -ldflags -X
// (scripts/build-release.sh), and builds with -buildvcs=false so the bytes do
// not depend on the checkout. A build from source sets none of them; its
// commit is the one Go recorded from the checkout (scripts/build-stage.sh).
package version

import (
	"regexp"
	"runtime/debug"
	"strconv"
	"time"
)

// Set at link time by a release build, and only there.
var (
	name   string // vX.Y.Z, or vX.Y.Z-rcN for a dry run
	commit string // the full commit the release was built from
	stamp  string // the commit's time, in seconds since 1970
)

var (
	releaseName = regexp.MustCompile(`^v\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	dryRunName  = regexp.MustCompile(`^v\d{1,4}\.\d{1,4}\.\d{1,4}-rc\d{1,4}$`)
	fullCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// IsRelease reports whether s is a release's name. A dry run's name, such as
// v0.1.0-rc1, is not one: nothing ever offers it as a release.
func IsRelease(s string) bool { return releaseName.MatchString(s) }

// Build is what a copy says about itself. Name is a release's name, or a dry
// run's; it is empty for a build from source. Commit is empty when nothing
// recorded one.
type Build struct {
	Name     string
	Commit   string
	Time     time.Time
	Modified bool
}

// Release reports whether this is a release build, not a dry run.
func (b Build) Release() bool { return IsRelease(b.Name) }

// Running is the build of this program.
func Running() Build {
	info, ok := debug.ReadBuildInfo()
	return describe(name, commit, stamp, info, ok)
}

// describe believes a stamp only whole: a name that is a release's or a dry
// run's, a full commit and a time. Anything else is a build from source, read
// from what Go recorded, and a value that is not a full commit reports nothing
// rather than a guess.
func describe(stampedName, stampedCommit, stampedTime string, info *debug.BuildInfo, ok bool) Build {
	if (releaseName.MatchString(stampedName) || dryRunName.MatchString(stampedName)) && fullCommit.MatchString(stampedCommit) {
		if seconds, e := strconv.ParseInt(stampedTime, 10, 64); e == nil && seconds > 0 && strconv.FormatInt(seconds, 10) == stampedTime {
			return Build{Name: stampedName, Commit: stampedCommit, Time: time.Unix(seconds, 0).UTC()}
		}
	}
	var b Build
	if !ok || info == nil {
		return b
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if fullCommit.MatchString(setting.Value) {
				b.Commit = setting.Value
			}
		case "vcs.time":
			if t, e := time.Parse(time.RFC3339, setting.Value); e == nil {
				b.Time = t.UTC()
			}
		case "vcs.modified":
			b.Modified = setting.Value == "true"
		}
	}
	if b.Commit == "" {
		return Build{}
	}
	return b
}
