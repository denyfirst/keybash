# Contributing to Keybash

Thank you for looking. Keybash is a Denyfirst product: a self-hosted gateway
that holds the keys and passwords to other people's servers, so security
comes before convenience in everything here. How the project is built and
checked is in [`docs/ENGINEERING.md`](docs/ENGINEERING.md), and what must
always hold is in [`docs/SECURITY-INVARIANTS.md`](docs/SECURITY-INVARIANTS.md).

## Security problems

Please do not open a public issue. [`SECURITY.md`](SECURITY.md) says how to
report one in private.

## What is welcome

- **Bug reports:** what you did, what you expected, what happened, and the
  version. Leave out secrets, host names and addresses.
- **Ideas and questions:** an issue is fine. Say what you are trying to do;
  the answer may already be on a page.
- **Documentation fixes** you point out: Denyfirst writes them in.

## Keybash's code is written by Denyfirst

Pull requests with code from outside Denyfirst are closed unmerged, with
thanks. Describe the bug or the idea in an issue instead; if it fits, it is
written here. There are two reasons:

- **Security.** Keybash holds the keys and passwords to other people's
  servers. Every line it ships is written and reviewed by the people who
  answer for it. A change from outside can hide a weakness that review
  misses.
- **Rights.** Keybash has a free edition, this repository, and a Business
  edition built on top of it in a private repository
  ([ADR 0020](docs/adr/0020-free-and-business-editions.md)). Denyfirst can
  ship Keybash's own code in both only because Denyfirst wrote all of it.

Third-party libraries come in as dependencies under their own licences,
listed in [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md).

Everything in this repository stays free. No feature ever moves from it to
the Business edition (ADR 0020).

## Rules for every change

For everybody who works on Keybash. Read
[`docs/ENGINEERING.md`](docs/ENGINEERING.md),
[`docs/PRODUCT-PLAN.md`](docs/PRODUCT-PLAN.md) and
[`docs/SECURITY-INVARIANTS.md`](docs/SECURITY-INVARIANTS.md) before you change
code.

### What every change keeps

- **Keybash is exclusively self-hosted.**
- **Security comes before convenience,** in every milestone: the pages, the
  clipboard, transport, identity, dependencies, packaging and releases too.
- **A lab never relaxes a check of production,** neither which addresses may be
  reached nor a server's SSH identity. An unsafe seam for a fixture belongs in
  test files only.
- **Trust boundaries and limits are written down.**
- **Private signing keys and production credentials are never copied into this
  repository,** its logs, its tests or CI. The same goes for facts about real
  servers: addresses, accounts, paths.
- **Everything in the repository is in English:** code, pages, documents, commit
  messages and pull requests.

### Prove it

- A security change has tests of what succeeds, what is refused, what is
  malformed and how it could be abused, each by what can be seen from outside.
- Sabotage it in both directions and show that the intended tests fail. Then
  restore it and run the gates again. A break that nothing catches gets a test,
  or a comment that says why the code is right.
- A sentence that promises something in a document has a test behind it.

### Before other work

Look at the open issues of the scheduled checks first, and act within their
limits ([`docs/STAYING-CURRENT.md`](docs/STAYING-CURRENT.md)). An exception to an
advisory or a pin goes in `scripts/pin-decisions.json`, never in a comment.

### Branches, commits and pull requests

- Use a branch for one purpose, from an up-to-date `main`:
  `topic/keybash-<purpose>-<YYYY-MM-DD>`. Check that you are on it before you
  commit.
- Inspect the index, and stage explicit paths. Never use `git add -A`.
- Sign every commit with the configured Denyfirst commit identity.
- A commit message holds the reason for the change and nothing else: no
  attribution trailer, no session or account identifier, no link a reader
  cannot follow. No branch, commit, pull request, comment, file or document
  names a tool that helped to write it.
- A pull request says what was wrong, what changes, how it was tested and what
  risk is left. It follows the pull request, self-review and release gates of
  `docs/ENGINEERING.md`.
- Merge with a merge commit, once every check on its head is there and green.
  Never squash, rebase, force-push, use auto-merge, or bypass a rule as an
  administrator.
- Releases follow [`docs/RELEASING.md`](docs/RELEASING.md). Only the maintainer
  creates a release tag, runs `release.ps1` or uses the release key.

### Other repositories

Porch, Rootwell and the other Denyfirst repositories are read-only references
from here. Do not edit their files, worktrees, Git configuration, index,
branches, tags, remotes or releases, and do not run their build, formatting,
dependency or release scripts. Make Keybash changes only within this
repository.

## The names

The code is AGPL-3.0; the names "Keybash" and "Denyfirst" belong to Denyfirst
and are not part of that licence. See [`TRADEMARKS.md`](TRADEMARKS.md).
