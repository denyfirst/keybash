# Staying current

Keybash pins every version it builds or tests with: Go and its modules,
IronRDP and the Rust crates locked with it, Rust itself, the C compiler that
helps build the RDP proxy, Node.js, pnpm, the browser test packages and the
analysis tools. A pin keeps builds exact, so it
also has to be moved on purpose. ADR 0027 decides how. This page is how it
works.

## The scheduled checks

They run on `main` (`.github/workflows/freshness.yml`). Each owns one issue.

| When (UTC) | What | Its issue | Limit |
|---|---|---|---|
| Nightly, 03:23 | govulncheck scans the Go module | Nightly vulnerability scan found something | 3 days |
| Nightly, 03:23 | RustSec, for the crates the RDP proxy and the browser module really compile | Nightly scan of the Rust programs found something | 3 days |
| Nightly, 03:23 | New security advisories of the projects named in `scripts/pin-decisions.json` | A project Keybash ships published an advisory | 3 days |
| Nightly, 03:23 | The first two again, in the newest release: it keeps what it was built with, whatever `main` moves to | Nightly scan of the newest release found something | 3 days |
| Nightly, 03:23 | How CI ended on `main` the last time: a pull request is merged on its own checks, and `main` runs them again after it | CI on main did not pass | 3 days |
| Weekly, Monday 04:41 | Every pin against its newest release, and every written decision against its day | Pinned versions behind upstream | 14 days |

- A run that finds something opens its issue, or adds its report while it is
  open. A run that finds nothing closes it.
- The report says how long the issue has been open. Past the limit the run
  fails as well, so it turns red.
- A failed lookup or a broken report fails the run. It is never read as
  "nothing found".
- Any check can be started by hand from the Actions page. The version check
  also runs locally, from the repository root:

```sh
go run ./cmd/keybash-freshness
go run ./cmd/keybash-freshness -advisories
```

The program exits 0 when nothing needs a person, 3 when something does and 1
when a pin, a decision or a lookup failed. `go run` reports any non-zero exit
as 1, so the workflow builds it first and runs the binary.

## When a check finds something

**A pin is behind.** Move it (below), or write down why it stays.

**An advisory in what ships.** Find out whether Keybash reaches the flaw.

- If it does, or if it is not clear: move to the fixed version, merge, and
  release.
- If it is in the newest release alone, `main` has moved on already: release.
- If it does not: write a decision that names the functions affected and why
  nothing calls them.

**A project published an advisory.** Read it, act as above, then set
`advisories_read_to` to that day's date. An advisory published on that same day
is shown again; the date moves on the day after.

**A decision says "look again".** Check whether its reason still holds. If it
does, set new dates. If not, drop it and do what it put off.

When the round is merged, start the check by hand so it closes the issue. If
something new came out meanwhile, close the issue yourself: the next run opens
a new one, with a new clock.

## Written decisions

`scripts/pin-decisions.json` is the only place for an exception. Each entry has:

- `what`: a short name for the report;
- `decided` and `again`: the day of the decision and the day to look again, at
  most 100 days later;
- `reason`: why, and what ends it;
- for a pin that stays, `pin`: its name in the report;
- for advisories that do not apply, `advisories` and the `crate` they were
  reviewed for. `scripts/rust-advisories.py` reads them from here;
- optionally `waits_for`, a crate and its version: a newer release reopens the
  decision before its day.

An entry with none of the last three is a reminder to read something again. An
unknown field, a missing reason, a longer time, a date in the future or a pin
nobody watches fails the check.

## Where each newest version comes from

| Pin | Pinned in | Newest from |
|---|---|---|
| Go | `go.mod` | the highest stable release at go.dev |
| Direct Go modules and analysis tools | `go.mod`, the workflows | the Go module proxy's latest release |
| IronRDP | `scripts/build-ironrdp-web.sh` | the highest plain `ironrdp-v` tag on GitHub |
| Rust | `scripts/build-ironrdp-web.sh` | the highest non-pre-release on GitHub |
| The RDP proxy's direct crates | `rdp-proxy/Cargo.toml`, `Cargo.lock` | the highest release in crates.io's index that was not withdrawn |
| Node.js | `ci.yml` | the highest LTS release in Node's index |
| pnpm, Playwright, xterm | `ci.yml`, `web/package.json` | the npm registry's `latest` |
| cargo-audit | `ci.yml` | the highest non-pre-release `cargo-audit/v` release on GitHub |

The Rust toolchain and wasm-bindgen are the versions IronRDP pins at its commit
(its `rust-toolchain.toml` and `Cargo.lock`), and the build script refuses any
other. Rust is watched all the same, and a decision says why it stays.
wasm-bindgen is not. A version named in several workflows must be the same in
all of them (`TestEveryPlaceNamesTheSamePin`).

The C compiler's 19 packages (`scripts/pinned-cc.sh`) are not looked up. A
written decision brings them back on its day (below).

The bundled typeface and the system marks are drawings, not code. They are
copied once, with their digests (`DEPENDENCIES.md`), and nothing watches them.

## What the checks trust

The version check reads the repository's own files and asks only fixed
endpoints.

- Every version, pinned or fetched, must be two to four dotted numbers. A
  pre-release, a range, a build tag or anything carrying text is refused and
  fails the check.
- Answers are capped at 8 MiB and must be HTTP 200. Error text never enters a
  report.
- Of an advisory only its checked ID, date and severity are shown, with a link
  built from them. Its own words are not.
- The GitHub token goes to the GitHub API only.
- The version check runs and stores nothing it fetched. The nightly Rust scan
  builds the pinned sources, exactly as CI does.
- The jobs can read the code and write issues, and the one that looks at `main`
  can read how its runs ended. Nothing else.

A pin that disappears from its file, or appears twice with different versions,
fails the check too, so a changed file cannot silently stop being watched
(`TestPinsRefuseAFileWhoseFormatChanged`, `TestPinsFromTheRepository`).

## Why not Dependabot

Every commit on `main` must be signed by a key in `.github/commit-signers`, and
CI verifies it. Dependabot's commits are not, so its pull requests could never
pass. CI also uses no third-party actions for Dependabot to update. GitHub's
Dependabot alerts stay on, as a second opinion on the committed lock files.

## Moving a pin

1. Read the release notes and advisories between the two versions.
2. Verify the new source the way the current one was verified: its published
   checksum or registry integrity, and a release signature where upstream
   signs.
3. Change the pin, its recorded hash and the docs that name it in one
   signed pull request. `DEPENDENCIES.md` and `NATIVE-RDP-LAB.md` hold the
   review. Small pins can move together.
4. Run the local gates; CI's native, browser and service labs decide.

The C compiler moves as a set. On an Ubuntu 24.04 machine that is up to date,
run `sudo apt-get update`, then for each package named in
`scripts/pinned-cc.sh` read its newest version, its file name and its SHA-512
from Ubuntu's signed index with `apt-get download --print-uris`. Download each
from Launchpad, as the script does, check it against that SHA-512, and write
its SHA-256 into the script. The RDP proxy's bytes change with it; its tests in
CI decide.

xterm.js sends what a key means to the shell. Keybash's record of command lines
reads Enter as one byte, and gives a held paste up at Ctrl+C, Ctrl+Z and Ctrl+\,
one byte each. 6.0.0 always sends them so. Before moving it, look whether a
program can switch the new version to another way of writing keys (the kitty
keyboard protocol, xterm's `modifyOtherKeys`): such lines would run unrecorded.
Either that stays off, or `internal/terminalweb/commands.go` learns it first.

IronRDP moves alone. Measure the picture's quality and the speed of the old and
the new module on the same recorded session, and put the numbers in the pull
request. Neither may get worse. A fix IronRDP merged after the pinned release
goes in `ironrdp/upstream-fixes.diff`, listed before Keybash's patch in the
build script, measured the same way. Drop from it what a new release holds, and
the file and its place in the list once nothing is left in it.
