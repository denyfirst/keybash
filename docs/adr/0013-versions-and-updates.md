# 0013 — Versions and updates: signed releases, and knowing of a newer one

Date: 2026-11-29. Status: accepted. The maintainer approved the privileged-
access roadmap on 27 November with versions and updates second. On 29
November they asked for every feature to be finished before production, in
the order this work proposes. This ADR closes KB-10 for releases. It follows
Porch's method (Porch `docs/releasing.md`, invariant S18), adapted to an
installation on systemd instead of a container.

## Context

Keybash is installed and updated from source. `build-stage.sh` builds on the
server and `upgrade.sh` installs as root. That has three costs:

- **KB-10.** An update trusts whatever GitHub serves over HTTPS. Commits are
  signed and CI checks them, but the server never checks anything.
- **No versions.** The Installation page shows a commit. Nobody can say which
  release they run, or compare it with another.
- **Nobody is told.** An administrator learns of a fix only by looking at
  GitHub.

What we have to build on:

- **The release identity.** `.allowed_signers` already holds the public half of
  the Denyfirst release key (`releases@denyfirst.dev`, namespace `file`). Porch
  and Rootwell sign with the same key. The private half lives only on the
  maintainer's computer.
- **Reproducible programs.** The Go programs build with `CGO_ENABLED=0` and
  `-trimpath`. The same commit gives the same bytes on any machine, Windows
  included, because `go.mod`'s `go` line pins the toolchain. CI already builds
  the RDP proxy and the IronRDP module twice and compares the bytes.
- **The network lock.** The gateway's unit denies every address except
  loopback, the networks people connect from, and the networks servers are in.
  Only root changes it. A stolen administrator account must never widen it.
- **Porch's answer.** A workflow builds a release from a signed tag, in a
  public log, and cannot sign it. The maintainer rebuilds on their own
  computer, compares the bytes, and only then signs the list of checksums.
  Porch believes a newer version only when that signed list verifies with the
  key compiled into it. Its operator installs the update with the commands the
  page shows.

## Decision

Two parts, each its own pull request: first releases and the version a copy
runs, then knowing of a newer release. A one-button update is a later
decision, with its own ADR.

### Releases, the Porch way

- **Names.** `vMAJOR.MINOR.PATCH`, each number at most four digits. A tag such
  as `v0.1.0-rc1` is a dry run; nothing ever takes it for a release.
- **Two parties.** Neither can ship a release alone.
  - **The build workflow** (`build-release.yml`) runs on the maintainer's
    signed tag. It checks the tag out, refuses while a pull request waits on
    `main`, and builds with `scripts/build-release.sh`, the only copy of the
    build. It writes `BUILD` and `SHA256SUMS`. It refuses a build that fails
    its own tests or carries a known vulnerability. It leaves a **draft**
    release that says it has no signature yet. It holds no key.
  - **The maintainer**, on their own computer, runs `scripts/release.ps1 -Tag
    vX.Y.Z -Compare`. It downloads the draft and checks `BUILD` against the
    tag and the build script. It rebuilds what a Windows computer can rebuild
    and requires those bytes to be identical. Only then does it sign
    `SHA256SUMS` with `ssh-keygen -Y sign -n file` and the release key. It
    verifies the signature as a user would, uploads it with the notes, and
    publishes.
  - **The reproduce workflow** (`reproduce.yml`) runs when a release is
    published. It verifies the signature and requires the tag's
    `.allowed_signers` to match `main`'s. It rebuilds everything and requires
    the same checksums.
- **What a release holds**, all named with the version:
  - `keybash_vX.Y.Z_linux_amd64.tar.gz`: a stage that `install.sh` and
    `upgrade.sh` take as they are. It holds the Go programs, built with
    `-buildvcs=false` and with the version and commit stamped in, and the
    scripts that install, upgrade and remove Keybash, so the server needs no
    checkout. The archive is made the same way every time: sorted names, the
    commit's time, owner 0, and gzip without a name or time.
  - `keybash-rdp-runtime_vX.Y.Z_linux_amd64.tar.gz`: the RDP proxy and the
    runtime around it, for an installation with RDP. It is built on the
    runner's Ubuntu 24.04 and carries that system's libraries.
  - `BUILD`: the tag, commit, Go toolchain, Rust toolchain, runner, the build
    script's hash and the workflow run.
  - `SHA256SUMS`, which lists every file above, and `SHA256SUMS.sig`.
- **The key never enters GitHub.** No secret, workflow or CI step can sign.
- **Repository setting.** Before the first release, a rule must stop release
  tags from being deleted or moved. Only the repository's owner can set it.

### The version a copy runs

- **Where it is kept.** A release build carries its version and commit in
  `internal/version`, set at build time. A build from source keeps the commit
  Go records, as today.
- **What a version may be.** A name is believed only if it is a release name
  (`^v\d{1,4}\.\d{1,4}\.\d{1,4}$`). Anything else counts as a build from
  source.
- **What people see.** The Installation page says "v0.1.0, commit abc1234" for
  a release, or "Built from source, commit abc1234" otherwise. A backup
  records the same version.

### Knowing of a newer release

- **Nothing is asked until someone asks.** Keybash contacts GitHub only when
  an administrator presses **Check now**, or after an administrator turns on
  the **daily check**.
  - The daily check is off by default.
  - Turning it on or off needs fresh proof, and Activity records who did it.
  - The setting is kept sealed in the database.
- **The gateway stays locked.** The check is made by `keybash-updates`, a small
  separate program that systemd starts for each request on a socket only the
  gateway may open: `/run/keybash-updates/check.sock`, group
  `keybash-gateway`, mode 0660. Its unit has:
  - a temporary user of its own (`DynamicUser`);
  - no access to Keybash's data, keys or settings;
  - no capabilities, and a read-only system;
  - at most 30 seconds and a small memory limit.
- **Its network.**
  - **The kernel** denies it loopback (except the system's DNS stub,
    `127.0.0.53`), private, shared, link-local and multicast addresses. It
    cannot reach the servers or the gateway.
  - **In code** it dials only public addresses, on port 443, with no proxy, TLS
    1.2 or newer, and the system's certificate authorities. It follows at most
    five redirects, and only to `github.com`,
    `objects.githubusercontent.com` and
    `release-assets.githubusercontent.com`. These are Porch's rules.
- **What it fetches.** Two files of the latest release, from
  `https://github.com/denyfirst/keybash/releases/latest/download/`:
  - `SHA256SUMS`, at most 16 KiB;
  - `SHA256SUMS.sig`, at most 4 KiB.

  It sends only `User-Agent: keybash`: no version, address or identity. It
  hands both files back over the socket, each prefixed with its length, or
  one fixed word if it could not.
- **What the gateway believes.** The checker is only a carrier. The gateway
  believes nothing it hands back unless all of these hold:
  - the signature verifies with the release key compiled into Keybash, in the
    `file` namespace, with SHA-512 and Ed25519. The verifier is Porch's
    `sshsig`. A test ties the compiled key to `.allowed_signers`.
  - every release file named in the list names the same version;
  - that version is a release name, newer by number than the one running.
    `v0.1.10` is newer than `v0.1.9`. A build from source is never "behind".
- **A list that does not verify.** If a list does not verify with the key, the
  page says **Do not update**, with no commands. Activity records it.
- **Spacing.**
  - **Check now** asks GitHub at most once a minute.
  - **The daily check** first asks 1 to 10 minutes after it is turned on, then
    every 23 to 25 hours, at a random moment.
  - A check of any kind within the last day counts as that day's.
- **What administrators see.**
  - **Installation, under Updates:**
    - the running version, and the latest signed release found, with when;
    - **Check now**;
    - the **daily check** switch, with the words "GitHub sees this server's
      address. Nothing about this installation is sent."
  - **A notice when a newer release verified.** On Your servers, and a mark on
    Installation in the menu: "Keybash vX.Y.Z is available. Its signed list
    verified with the release key. Installation shows how to update."
  - **Users and auditors** see none of it, since they cannot act on it.
- **What a restart forgets.** The result of the last check lives in memory. It
  is gone after a restart, until the next check.

### Updating

- **On the server, by its operator.** The Installation page shows the
  commands for exactly the version found. Each line is safe to paste on its
  own. Together they:
  - download the release's archives and signed list into a new directory;
  - write the release signer line that the page carries, never one fetched;
  - verify the signature, and require that version's name in the list, so a
    moved "latest" cannot bring an older signed release;
  - check every sum, unpack, and run the release's own `upgrade.sh`.

  If anything fails, the download is removed and nothing changes.
- **What `upgrade.sh` adds.** It keeps the previous version and puts it back
  if the new one does not start, as now.
- **One button.** A root helper that installs only a newer release signed with
  this key would let the page update Keybash itself. That is a later decision,
  with its own ADR.

## Tests

- **Releases:**
  - the build is the same bytes twice, in different directories;
  - the archives hold exactly the expected files, owned by root and dated by
    the commit;
  - a build from a dirty tree is refused;
  - `BUILD` names its tag and commit.
- **Versions:**
  - a release name is believed and anything else is not;
  - the stamp reaches the Installation page and a backup.
- **Signature (Porch's tests):**
  - a real release signature verifies;
  - a list signed by another key, in another namespace, with SHA-256,
    tampered, cut short or oversized is refused;
  - only an Ed25519 key is a key, plus a fuzz target;
  - the compiled key is the one in `.allowed_signers`.
- **The check:**
  - the version is the one every name in the list agrees on, and numbers
    compare as numbers;
  - redirects stay on GitHub;
  - **Check now** is spaced, the daily choice is kept, and it is off by
    default;
  - only administrators reach any of it;
  - the checker's unit denies private and loopback addresses in the kernel;
  - a list that does not verify warns and gives no command.
- **Updating:** the commands carry the compiled release key and stop on
  failure.

Each is sabotaged both ways before it merges.

## Limits

- **The maintainer's computer rebuilds the Go programs, not the RDP runtime.**
  The runtime carries Ubuntu 24.04's libraries, which a Windows computer does
  not have. The build workflow builds it twice and compares the bytes, and
  the reproduce workflow builds it again after publishing. Both are GitHub's
  runners.
- **Releases are for Linux on x86-64,** built against Ubuntu 24.04 LTS's
  libraries, the system the tests run on.
- **GitHub sees the server's address and the time of each check.**
- **DNS.** A host whose DNS does not go through systemd-resolved closes the
  checker's resolver, so the check says GitHub could not be reached.
- **"Nothing newer" is not "up to date".** A release taken down, or a
  "latest" moved back, shows as nothing newer. It is never offered as an
  update.
- **The first install trusts its own source.** A copy installed from a
  tampered download trusts that download's key. `docs/VERIFY.md` shows how to
  check the first archive by hand.
