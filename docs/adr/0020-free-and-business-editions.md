# 0020 — The free edition, and a Business edition beside it

Date: 2026-12-08. Status: accepted. This writes down the maintainer's
decision of 6 December 2026 on an open core, with the details settled from
7 to 9 December. What concerns this repository is built: the leak guard, one
install for Personal and Team (ADR 0021), the check of every shipped licence, and
`TRADEMARKS.md`. Of the Business edition nothing is. On 9 December 2026, before any release, the maintainer removed Two administrators
(ADR 0019) and put a superadmin in the Business edition instead (below). On
18 December 2026, also before any release, they moved signing in through an
organisation's provider (ADR 0025, withdrawn) from the free edition to
Business. "Nothing leaves" below holds from the first release; both changes
came before it.

## Context

Keybash is a Denyfirst product: AGPL-3.0, self-hosted, and not yet released.
Denyfirst wants a paid edition for organisations that need directory sign-in,
provisioning and reports, without weakening what people get for free. The
usual failure of an open core is a free edition that slowly loses features,
or a paid one that holds the security people need. This decision is written
to rule out both.

## Decision

### What stays free, for good

- Everything in this repository today, and everything added to it later.
- Among others: access on request and approvers (ADR 0019), blocked and
  time-limited access (ADR 0016), backups, updates, Activity, restricted
  accounts (`restrict,pty` keys), passkeys (ADR 0022) and alerts
  (ADR 0024).
- **Signing in** is Keybash's own: a password with an authenticator app's
  code, or passkeys. Signing in through an organisation's provider (OpenID
  Connect) is Business (below).
- **A security floor is never Business.** The second factor, Activity,
  Needs approval, ending access and sessions, backups and updates stay in
  this repository, and so do passkeys and alerts.
- **Nothing leaves.** From the first release on, no feature moves from this
  repository to the Business edition, and public code is never moved into the
  private repository to be taken out of this one.

### What Business is

- **New code only,** in a private repository that holds this one and adds
  Go files named `*_business.go`, built with the `business` build constraint.
- **Candidates:** signing in through an organisation's provider (OpenID
  Connect; ADR 0025 is its design, withdrawn from the free edition), SAML,
  AD/LDAP, group mapping and automatic provisioning, SCIM, SIEM export
  (outbound only), compliance reports, white-label, and high availability.
  Screen recording, if ever built, comes last (see Limits).
- **The superadmin** (the maintainer's decision of 9 December 2026; ADR
  0023 will say how): one person above the administrators, for an
  organisation with several. They sign in with a password and a phone code,
  like everyone, and need no hardware key. They manage administrators when
  one misbehaves, and see what administrators do; auditors keep reading the
  same record. Personal and Team need no superadmin: there, every
  administrator's change is made at once and recorded in Activity.
- **Shipping:** its own signed release, with the same installer shape. A
  licence file is added on the Installation page.
- **The licence file:**
  - It is an Ed25519 signature, verified offline. Keybash never calls home to
    check it.
  - Expiry and the number of seats only warn. They never lock anyone out or
    stop a session.
  - Every page's footer says "Licensed to" and the organisation's name.
  - The private signing key is never generated, received or stored in either
    repository or in CI.
- **When:** the private repository and the licence file wait until
  Denyfirst creates that repository. The first Business module waits for a
  pilot customer who needs AD.

### Personal and Team are one edition

- One install command and one signed release for both.
- The first page after installing asks "Just me" or "A team" (ADR 0021).
  Personal is a view: the team pages appear once a second person is added. No
  reinstall, no migration, and no lighter build.
- The website shows three cards: Personal, Team and Business. Personal and
  Team give the same install command; Business is "contact us".
- Personal and Team need no separate repository.

### Keeping the two apart: the leak guard

- **What fails CI here** (`scripts/edition-guard.py`):
  - a tracked path with a directory named `business`;
  - a tracked file named `*_business.go`;
  - a Go file whose build constraint names `business`, `!business` included,
    so that nothing here expects the other edition.
- **The guard's own test** (`scripts/edition-guard-test.py`) runs first,
  against made-up paths.
- **A pre-push hook** may do the same locally, but CI is the rule.

### Dependencies' licences

- Every Rust crate the browser module and the RDP proxy build with is already
  checked against an allowlist that combines into AGPL-3.0
  (`scripts/rust-licences.py`). Since 20 December 2026 their licence texts
  ship too.
- **Before the first release,** the same check covers every shipped Go module
  and browser dependency, in both repositories. It is its own change. In this
  repository it is `internal/publication/licences_test.go` since
  19 December 2026, and a release carries the texts.

### Contributions

- **Keybash's code is written by Denyfirst.** Pull requests with code from
  outside Denyfirst are closed unmerged; the bug or idea can be described in
  an issue instead.
- **Why, first: security.** Keybash holds the keys and passwords to other
  people's servers. Every line it ships is written and reviewed by the people
  who answer for it; a change from outside can hide a weakness that review
  misses.
- **Why, second: rights.** The Business edition is built on top of this code.
  Denyfirst can ship Keybash's own code in both editions only because
  Denyfirst wrote all of it. Third-party libraries stay dependencies under
  their own licences (see Dependencies' licences above).
- **So no contributor agreement is needed.** Taking outside code would be a
  new decision, with its own ADR and a contributor agreement read by a lawyer
  in place first.
- **Welcome:** bug reports, ideas, and security reports (private, as
  `CONTRIBUTING.md` says).

### Names

- The AGPL gives everyone the code, not the names "Keybash" and "Denyfirst",
  which belong to Denyfirst.
- `TRADEMARKS.md` says what is fine:
  - saying a fork is based on Keybash;
  - writing "works with Keybash";
  - calling the signed releases by their name.
- It also says what is not: a changed build named Keybash, or anything that
  suggests Denyfirst made or endorses it.

## Consequences

- This repository stays complete on its own: it builds, installs and runs
  everything it contains. The Business edition adds; it never patches.
- People who self-host for themselves or a team never meet a paywall on
  security, and never see a licence check.
- Denyfirst keeps the right to ship this code inside the Business edition,
  because no outside code is in it.

## Limits

- A build constraint can be renamed. The guard catches the agreed names, not
  intent; review still matters.
- The licence file is honour-based by design. Anyone can remove the check from
  a Business build they have the source of; the warning-only rule means
  nobody is harmed when it fails.
- Screen recording, if ever built: off by default, encrypted to a public key
  only an auditor holds, never recording input, failing closed, its hash
  chained into Activity, and every viewing recorded.
- `TRADEMARKS.md` and `CONTRIBUTING.md` are plain-language policies, not
  legal advice. They should be read by a lawyer before the first release.
