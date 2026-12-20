// Maintainer check: compares every version Keybash pins with the newest
// upstream release, checks whether a written decision is due for another look
// (scripts/pin-decisions.json), and prints both as Markdown tables. With
// -advisories it lists instead the security advisories that the projects
// Keybash ships, and no scanner covers, have published since they were last
// read.
//
// It exits 0 when nothing needs a person, 3 when something does and 1 when a
// pin, a decision or a lookup failed (go run shows any of these as 1). Run it
// from the repository root: go run ./cmd/keybash-freshness. Not part of the
// product; the freshness workflow runs it.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/denyfirst/keybash/internal/freshness"
)

func main() { os.Exit(run()) }

func run() int {
	root := flag.String("root", ".", "repository root")
	advisories := flag.Bool("advisories", false, "list the watched projects' new security advisories instead")
	flag.Parse()
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	today := freshness.DateOf(time.Now())
	pins, err := freshness.Pins(os.DirFS(*root))
	if err != nil {
		return fail(err)
	}
	decisions, err := freshness.ReadDecisions(os.DirFS(*root), pins, today)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	upstream := freshness.DefaultUpstream(os.Getenv("GH_TOKEN"))

	if *advisories {
		found, err := decisions.NewAdvisories(ctx, upstream)
		if err != nil {
			return fail(err)
		}
		if len(found) == 0 {
			return 0
		}
		if err := freshness.ReportAdvisories(os.Stdout, found); err != nil {
			return fail(err)
		}
		return 3
	}

	results := freshness.Check(ctx, upstream, pins)
	decisions.Hold(results, today)
	looks := decisions.Looks(ctx, upstream, today)
	if err := freshness.Report(os.Stdout, results); err != nil {
		return fail(err)
	}
	fmt.Println()
	if err := freshness.ReportLooks(os.Stdout, looks); err != nil {
		return fail(err)
	}
	failed, act := false, false
	for _, r := range results {
		if r.Err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", r.Name, r.Err)
			failed = true
		}
		act = act || r.Behind()
	}
	for _, l := range looks {
		if l.Err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", l.What, l.Err)
			failed = true
		}
		act = act || l.Open()
	}
	switch {
	case failed:
		return 1
	case act:
		return 3
	}
	return 0
}
