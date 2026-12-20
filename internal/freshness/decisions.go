package freshness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"time"
)

// DecisionsFile holds every exception to "keep it at the newest release": the
// advisories that do not apply, the pins that stay, and what to read again.
// scripts/rust-advisories.py reads the advisories from it.
const DecisionsFile = "scripts/pin-decisions.json"

// maxDecision is how long a decision may stand before somebody looks again.
const maxDecision = 100 * 24 * time.Hour

// Date is a day in UTC, as 2026-12-20. Two of them compare as text.
type Date string

func (d Date) time() (time.Time, error) {
	t, err := time.Parse(time.DateOnly, string(d))
	if err != nil {
		return time.Time{}, fmt.Errorf("not a date: %.20q", string(d))
	}
	return t, nil
}

// DateOf is the day of t in UTC.
func DateOf(t time.Time) Date { return Date(t.UTC().Format(time.DateOnly)) }

// Decision is one exception, with the day somebody has to look at it again.
type Decision struct {
	What       string   `json:"what"`
	Decided    Date     `json:"decided"`
	Again      Date     `json:"again"`
	Reason     string   `json:"reason"`
	Pin        string   `json:"pin"`        // the watched pin it holds
	Crate      string   `json:"crate"`      // the crate its advisories were reviewed for
	Advisories []string `json:"advisories"` // RustSec IDs that do not apply
	WaitsFor   string   `json:"waits_for"`  // "crate version": a newer one may end it
}

// Decisions is the file.
type Decisions struct {
	// Every advisory the repositories published before this day was read.
	AdvisoriesReadTo Date       `json:"advisories_read_to"`
	Repositories     []string   `json:"repositories"`
	Decisions        []Decision `json:"decisions"`
}

var (
	// Shown in the report, so nothing that Markdown reads as more than text.
	whatPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ,.'()-]{0,79}$`)
	repository       = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$`)
	crateName        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	rustsecID        = regexp.MustCompile(`^RUSTSEC-[0-9]{4}-[0-9]{4}$`)
	githubAdvisory   = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)
	advisorySeverity = regexp.MustCompile(`^(low|medium|high|critical)$`)
)

// ReadDecisions reads the file and refuses anything in it that would make an
// exception last longer, or cover more, than it says: an unknown field, a
// missing reason, a date in the future, more than 100 days without a look, a
// pin that is not watched or an advisory decided twice.
func ReadDecisions(root fs.FS, pins []Pin, today Date) (Decisions, error) {
	var d Decisions
	refuse := func(format string, args ...any) (Decisions, error) {
		return Decisions{}, fmt.Errorf(DecisionsFile+": "+format, args...)
	}
	raw, err := fs.ReadFile(root, DecisionsFile)
	if err != nil {
		return Decisions{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&d); err != nil {
		return refuse("%w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return refuse("more than one value")
	}
	if _, err := d.AdvisoriesReadTo.time(); err != nil || d.AdvisoriesReadTo > today {
		return refuse("advisories_read_to must be a past day or today")
	}
	if len(d.Repositories) == 0 {
		return refuse("no repository's advisories are read")
	}
	for _, r := range d.Repositories {
		if !repository.MatchString(r) {
			return refuse("not a repository: %.60q", r)
		}
	}
	watched, held, reviewed := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range pins {
		watched[p.Name] = true
	}
	for _, one := range d.Decisions {
		if !whatPattern.MatchString(one.What) {
			return refuse("a decision needs a plain name: %.80q", one.What)
		}
		if strings.TrimSpace(one.Reason) == "" {
			return refuse("%s: no reason", one.What)
		}
		decided, err := one.Decided.time()
		if err != nil || one.Decided > today {
			return refuse("%s: decided must be a past day or today", one.What)
		}
		again, err := one.Again.time()
		if err != nil || again.Before(decided) || again.Sub(decided) > maxDecision {
			return refuse("%s: look again within 100 days of deciding", one.What)
		}
		if one.Pin != "" {
			if !watched[one.Pin] || held[one.Pin] {
				return refuse("%s: %.60q is not one watched pin", one.What, one.Pin)
			}
			held[one.Pin] = true
		}
		if (one.Crate == "") != (len(one.Advisories) == 0) || one.Crate != "" && !crateName.MatchString(one.Crate) {
			return refuse("%s: advisories are reviewed for one crate", one.What)
		}
		for _, id := range one.Advisories {
			if !rustsecID.MatchString(id) || reviewed[id] {
				return refuse("%s: %.30q is not one RustSec advisory", one.What, id)
			}
			reviewed[id] = true
		}
		if one.WaitsFor != "" {
			if _, err := one.waits(); err != nil {
				return refuse("%s: %w", one.What, err)
			}
		}
	}
	return d, nil
}

// waits is the crate release the decision waits for, as a pin.
func (d Decision) waits() (Pin, error) {
	name, version, _ := strings.Cut(d.WaitsFor, " ")
	v, err := plainVersion(version)
	if err != nil || !crateName.MatchString(name) {
		return Pin{}, errors.New(`waits_for must be a crate and its version, as "winscard 0.5.0"`)
	}
	return Pin{Name: name, File: DecisionsFile, Version: v, Source: CratesIO, Key: name}, nil
}

// Hold marks each result whose pin a decision keeps. A decision stops holding
// on the day it names, so the pin is behind again from then on.
func (d Decisions) Hold(results []Result, today Date) {
	for _, one := range d.Decisions {
		for i := range results {
			if one.Pin != "" && results[i].Name == one.Pin && today < one.Again {
				results[i].Held = one.Again
			}
		}
	}
}

// Look is a decision with the reason to look at it again, if there is one.
type Look struct {
	Decision
	Due   bool   // its day has come
	Newer string // the crate it waits for has this newer release
	Err   error
}

// Open reports whether somebody has to look now.
func (l Look) Open() bool { return l.Err == nil && (l.Due || l.Newer != "") }

// Looks checks every decision's day and the release it waits for.
func (d Decisions) Looks(ctx context.Context, u Upstream, today Date) []Look {
	looks := make([]Look, 0, len(d.Decisions))
	for _, one := range d.Decisions {
		look := Look{Decision: one, Due: today >= one.Again}
		if one.WaitsFor != "" {
			pin, err := one.waits()
			var newest string
			if err == nil {
				newest, err = u.Newest(ctx, pin)
			}
			if look.Err = err; err == nil && Older(pin.Version, newest) {
				look.Newer = pin.Name + " " + newest
			}
		}
		looks = append(looks, look)
	}
	return looks
}

// ReportLooks writes the decisions as a Markdown table. Like Report, it holds
// only checked names, dates and versions.
func ReportLooks(w io.Writer, looks []Look) error {
	var b strings.Builder
	b.WriteString("| Decision | Decided | Look again | State |\n|---|---|---|---|\n")
	for _, l := range looks {
		state := "stands"
		switch {
		case l.Err != nil:
			state = "lookup failed"
		case l.Newer != "":
			state = "**look again**: " + l.Newer + " is out"
		case l.Due:
			state = "**look again**"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", l.What, l.Decided, l.Again, state)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Advisory is one a watched repository published.
type Advisory struct {
	Repository string
	ID         string
	Severity   string
	Published  Date
}

// maxAdvisories is GitHub's page size. A full page of new ones is an error,
// so nothing past it goes unseen.
const maxAdvisories = 100

// NewAdvisories lists what the repositories published on or after the day
// their advisories were last read to. No scanner covers these projects' own
// lists: cargo audit knows crates, not IronRDP's commit or Rust itself, and
// govulncheck knows Go.
func (d Decisions) NewAdvisories(ctx context.Context, u Upstream) ([]Advisory, error) {
	var found []Advisory
	for _, r := range d.Repositories {
		var page []struct {
			ID        string `json:"ghsa_id"`
			Severity  string `json:"severity"`
			Published string `json:"published_at"`
		}
		address := fmt.Sprintf("%s/repos/%s/security-advisories?state=published&sort=published&direction=desc&per_page=%d", u.GitHub, r, maxAdvisories)
		if err := u.getJSON(ctx, address, true, &page); err != nil {
			return nil, fmt.Errorf("%s: %w", r, err)
		}
		if page == nil {
			return nil, fmt.Errorf("%s: no list of advisories", r)
		}
		fresh := 0
		for _, a := range page {
			published, err := time.Parse(time.RFC3339, a.Published)
			if err != nil || !githubAdvisory.MatchString(a.ID) {
				return nil, fmt.Errorf("%s: an advisory without a plain ID and date", r)
			}
			if DateOf(published) < d.AdvisoriesReadTo {
				continue
			}
			severity := a.Severity
			if !advisorySeverity.MatchString(severity) {
				severity = "unknown"
			}
			found = append(found, Advisory{Repository: r, ID: a.ID, Severity: severity, Published: DateOf(published)})
			fresh++
		}
		if fresh == maxAdvisories {
			return nil, fmt.Errorf("%s: more new advisories than one page holds", r)
		}
	}
	return found, nil
}

// ReportAdvisories writes them as a Markdown table, with links built from
// checked parts only. The advisories' own words stay out.
func ReportAdvisories(w io.Writer, found []Advisory) error {
	var b strings.Builder
	b.WriteString("| Project | Advisory | Severity | Published |\n|---|---|---|---|\n")
	for _, a := range found {
		fmt.Fprintf(&b, "| %s | [%s](https://github.com/%s/security/advisories/%s) | %s | %s |\n",
			a.Repository, a.ID, a.Repository, a.ID, a.Severity, a.Published)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
