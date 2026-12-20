# 0027 — Keeping components current and secure

Date: 2026-12-20. Status: accepted and built.

## Context

Keybash pins everything it builds with, so a build is exact and a pin moves
only on purpose. Since November a weekly check has compared the pins with
their newest releases, and a nightly one has scanned the Go module
(`STAYING-CURRENT.md`). Five weeks of use showed what they miss:

- **Knowing was not acting.** The issue "Pinned versions behind upstream" has
  been open since 16 November. It gained a table every week, and nothing said
  when it was too late.
- **Nothing scanned the Rust programs between changes.** The RDP proxy and the
  browser module were checked only when a pull request ran. The fixed `rsa`
  was released on 8 November, and the project heard of it on 6 December.
- **Exceptions had no end.** Ten advisories were excused in a script, with "drop
  this when …" in a comment nobody would read again. One of those comments
  waited for the wrong crate.
- **Some projects nobody watched:** Rust itself, the proxy's own crates, and
  what IronRDP, sspi, Rust and xterm publish about themselves. No scanner
  covers those lists for code that is pinned by commit, built in, or vendored.

## Decision

### Three sides, each with one way to stay current

| What | Who keeps it current |
|---|---|
| Keybash's programs, with Go, the Go modules, IronRDP, the Rust crates and xterm inside them | Keybash, by a new release. The Installation page says when there is one (ADR 0013). |
| The server's own files that Keybash runs on: the kernel, systemd, Bubblewrap, `setpriv` and the C library (ADR 0026) | Ubuntu, by the server's automatic security updates. `INSTALL.md` says how to check them. |
| What only builds and tests use: Node.js, pnpm, Playwright, the analysers | Keybash, by a pull request. None of it reaches a server. |

### What is checked, and when

- **Every night:** govulncheck on the Go module; RustSec on the crates that
  both Rust programs really compile; and the security advisories that IronRDP,
  sspi, Rust and xterm publish themselves.
- **Every week:** every pin against its newest release, now with Rust and the
  proxy's own crates, and every written decision against its day.
- **Every pull request** runs the Go scan and both Rust scans. **Every release**
  runs the Go scan and the proxy's, and is not built if one finds something. The
  browser module is vendored, not built for a release, so `RELEASING.md` starts
  the nightly scan by hand first.

The nightly scan builds both programs rather than trusting a list. It took
seven minutes of a free runner on its first run, and it also shows each night that the
pinned sources still exist and still give the vendored bytes.

### How fast

| Finding | Limit |
|---|---|
| An advisory in what Keybash ships | 3 days to fix it or to write down why it does not apply. A fix is released as soon as it is merged. |
| A pin behind its newest release | 14 days to move it or to write down why it stays. |

The age of the issue is the clock. Past the limit the scheduled run fails, so
it turns red. One more comment on an issue that is already open was easy to
pass over. A round of updates ends by starting the check by hand: it
closes the issue when nothing is left. If something new appeared meanwhile,
the issue is closed by hand, and the next run opens a new one with a new clock.

### Exceptions end

`scripts/pin-decisions.json` holds every exception: an advisory that does not
apply, a pin that stays, or something to read again. Each has a reason and a
day to look again, at most 100 days after it was decided. A decision can also
name the crate it waits for, and a newer release of that crate reopens it at
once. From its day on a decision no longer holds its pin, and the weekly issue
says "look again".

A decision that has run out does not fail a pull request. Work on something
else must not stop because a date passed.

### Moving IronRDP

IronRDP draws the desktop, so its pin moves alone, in its own pull request. The
picture's quality and the speed are measured with the old and the new module on
the same recorded session, and the numbers go in the pull request. Neither may
get worse. Its master is read for useful fixes at least every 100 days; that is
a decision in the file, so it cannot be forgotten.

## Alternatives

- **Dependabot or Renovate pull requests.** Their commits are not signed by a
  key in `.github/commit-signers`, so they cannot merge, and neither sees
  IronRDP's commit, the patches or the vendored bytes. GitHub's own Dependabot
  alerts stay on as a second opinion.
- **Updating without a person.** An update that nobody read is how a supply
  chain is attacked. The checks say what to do; a person does it.
- **Failing every pull request while a pin is behind.** It would stop an urgent
  fix because a test tool is old.

## Limits

- The checks trust what the registries, GitHub and RustSec answer. A flaw that
  nobody published is not found this way.
- GitHub switches scheduled runs off after 60 days without activity in a public
  repository. Acting within 14 days keeps it active; a project left alone stops
  being watched.
- Ubuntu's automatic updates are the server owner's. Keybash does not check
  them or restart the server.
