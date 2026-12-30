# 0013 — Versions and updates: signed releases, and knowing of a newer one

Date: 2026-11-29. Status: accepted; ADR 0030 (25 December 2026) amends how a
release is checked, rebuilt and signed. The maintainer approved the privileged-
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
    signed tag. It checks the tag, refuses while a pull request waits on
    `main`, and refuses a source that fails its own tests or carries a known
    vulnerability. Then it builds with `scripts/build-release.sh`, the only
    copy of the build, and writes `BUILD` and `SHA256SUMS`. It leaves a
    **draft** release that says it has no signature yet. It holds no key.
    (Since 30 December 2026 the tests and scans run before the build, on a
    machine of their own with a token that only reads. Until then they ran
    after it, beside the finished files and with the token that stages them.)
  - **The maintainer**, on their own computer, runs `scripts/release.ps1 -Tag
    vX.Y.Z`. It downloads the draft and checks `BUILD` against the
    tag and the build script. It rebuilds the programs, requires those bytes to
    be identical, and requires the RDP runtime to be the one the maintainer's
    own Linux machine built. Only then does it sign
    `SHA256SUMS` with `ssh-keygen -Y sign -n keybash-release@denyfirst.dev` and
    the release key. It verifies the signature as a user would, uploads it with
    the notes, and publishes. (Until 24 December 2026 the name was `file`,
    shared with other Denyfirst products, whose lists then passed the same
    check. No Keybash release was ever signed for it.)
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
    runtime around it, for an installation with RDP. It is built with Ubuntu
    24.04's compiler, pinned by hash (ADR 0030). Since 20 December 2026 it carries none of that
    system's libraries (ADR 0026).
  - `BUILD`: the tag, commit, Go toolchain, Rust toolchain, runner, the build
    script's hash and the workflow run.
  - `SHA256SUMS`, which lists every file above, and `SHA256SUMS.sig`.
- **The key never enters GitHub.** No secret, workflow or CI step can sign.
- **Repository setting.** Before the first release, a rule must stop release
  tags from being deleted or moved. Only the repository's owner can set it.
  (On since December 2026, with a rule that only an administrator creates one,
  and immutable releases.)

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
- **The gateway stays locked.** The check is made by a separate checker,
  `keybash fetch-release-list` in `keybash-updates.service`, which systemd
  starts for each request on `keybash-updates.socket`: the socket
  `/run/keybash-updates/check.sock`, owned by root, group `keybash-gateway`,
  mode 0660. The command runs only from that socket (systemd's `LISTEN_PID`
  and `LISTEN_FDS` for this process), takes no option, answers one
  connection and exits. Its unit has:
  - a temporary user of its own (`DynamicUser`), so `upgrade.sh` adds no
    account;
  - no access to Keybash's data, keys, settings, backups or managers'
    sockets;
  - no capabilities, a read-only system, `@system-service` system calls only,
    no other address family than IPv4 and IPv6;
  - at most 30 seconds, 128 MiB and 32 tasks, inside `keybash.slice`.

  `systemd-analyze security` rates it 1.3 on Ubuntu 24.04. One that cannot
  start leaves its socket open, and the gateway asks it one thing at a time
  (ADR 0024, "Within the unit's limits"). Since 30 December 2026 the gateway
  itself has the same sandbox, but for two lines (`internal/servicepolicy`
  says why), and is rated 1.4; it was 3.6.
- **Its network.**
  - **The kernel** denies it this network, loopback (except the system's DNS
    stub, `127.0.0.53`), private, shared, link-local, protocol, documentation,
    benchmarking, multicast and reserved addresses, the clouds' own services,
    and the IPv6 ranges that carry an IPv4 address, except NAT64's
    (`servicepolicy.CheckerDeny`, `CheckerAllow`). It cannot reach the servers
    or the gateway, and does not start where the kernel does not keep to this
    (ADR 0041).
  - **In code** it dials only public addresses, on port 443, judged after the
    name is resolved, on the address really dialled (`addresses.Public`). An
    address in the well-known NAT64 prefix is judged by the IPv4 address it
    carries. No proxy, TLS 1.2 or newer, and the system's certificate
    authorities. It follows at most five redirects, and only to
    `github.com`, `objects.githubusercontent.com` and
    `release-assets.githubusercontent.com`. These are Porch's rules.
  - Both come from one list (`internal/addresses`), and a test asks them about
    both ends of every range.
- **What it fetches.** Two files of the latest release, from
  `https://github.com/denyfirst/keybash/releases/latest/download/`:
  - `SHA256SUMS`, at most 16 KiB;
  - `SHA256SUMS.sig`, at most 4 KiB.

  "Latest" redirects to the release's own address. The signature is fetched
  from that release, not from "latest" again, so a release published between
  the two requests cannot pair one release's list with another's signature.

  It sends only `User-Agent: keybash`: no version, address or identity. It
  hands back a fixed first line and one status byte, then, for a fetched
  list, both files, each after its length. The gateway reads at most the
  sum of those bounds, and believes none of it until the signature verifies.
- **What the gateway believes.** The checker is only a carrier. The gateway
  believes nothing it hands back unless all of these hold:
  - the signature verifies with the release key compiled into Keybash, for
    `keybash-release@denyfirst.dev`, with SHA-512 and Ed25519. The verifier is Porch's
    `sshsig`. A test ties the compiled key to `.allowed_signers`.
  - every release file named in the list names the same version;
  - that version is a release name, newer by number than the one running.
    `v0.1.10` is newer than `v0.1.9`. A build from source is never "behind".
- **The same key signs Porch's and Rootwell's releases**, each for its own name,
  so their signed lists do not verify as Keybash's.
- **A list that does not verify.** If a list does not verify with the key, the
  page says **Do not update**, with no commands, and forgets the release it
  knew. Activity records it, with the administrator who asked, or none for
  the daily check.
- **Spacing.**
  - **Check now** asks GitHub at most once a minute.
  - **The daily check** first asks 1 to 10 minutes after it is turned on, then
    every 23 to 25 hours, at a random moment.
  - A check of any kind within the last day counts as that day's.
- **What administrators see.**
  - **Installation, under Signed releases:**
    - a mark beside the title (Up to date, a release available, No release
      yet, Check failed, or **Do not update**) and one line saying why, with
      when it was last checked;
    - **Check now**, which counts down the minute;
    - the **Check daily** switch, with the words "GitHub sees this server's
      address, and nothing else. Turning it on or off asks for your phone."
  - **Installation, under Update:** from a signed release (the default for a
    copy that runs one) or from the source checkout.
  - **A notice when a newer release verified.** On Your servers, "Keybash
    vX.Y.Z is available, signed with the release key", with a way to the
    steps, and a dot on Installation in the menu.
  - **Users and auditors** see none of it, since they cannot act on it; the
    server tells them nothing.
- **What a restart forgets.** The result of the last check lives in memory. It
  is gone after a restart, until the next check.

### Updating

- **On the server, by its operator.** The Installation page shows two
  commands for exactly the version found, as the administrator's own user
  and then as root. The first:
  - downloads the release's archives and signed list into
    `~/keybash-releases/vX.Y.Z`;
  - writes the release signer line that the page carries, never one fetched;
  - verifies the signature, and requires the list to name that version's
    archives, each exactly once, so a moved "latest" cannot bring an older
    signed release;
  - checks every sum and unpacks.

  A failed check prints `STOP` and removes what was downloaded and any copy
  unpacked before, so the second command has nothing to run. They are the lines
  of `docs/VERIFY.md`, and CI runs those as they are written. The second
  command runs the release's own `upgrade.sh` on the unpacked directory. A copy
  built from source keeps its two steps (pull and build, then `upgrade.sh`),
  and the page shows them first for it.
- **What `upgrade.sh` adds.** It keeps the previous version and puts it back
  if the new one does not start, as now. Since ADR 0038 it runs as a unit of its
  own, and one that was cut off is taken back by the next.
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
    compare as numbers; Porch's real signed list verifies and is refused;
  - only public addresses on port 443 are dialled, redirects stay on GitHub,
    and the signature comes from the list's release;
  - the checker's answer is read only in its shape, plus a fuzz target, and
    a checker that is missing, silent or hung ends the check;
  - **Check now** is spaced, the daily choice needs fresh proof, is kept
    sealed, is off by default and is recorded, and a gateway that starts on
    it writes nothing;
  - only administrators reach any of it, or hear of a release;
  - a list that does not verify warns, gives no command and is recorded.
- **The units, on a real systemd (CI's service lab):** the socket is root,
  the gateway's group and 0660; the checker answers the gateway from GitHub
  and refuses the worker; its two lines make the kernel refuse seven private,
  loopback, link-local and shared addresses but not `127.0.0.53`, and the same
  probe without them is refused none.
- **Installing (CI's install lab):** the installed checker works; an upgrade
  adds it to an install without it, a failed one does not, half a checker is
  refused, and uninstall removes it, with mutations both ways.
- **Updating:** the page's commands carry the compiled release key, the
  version a verified list named, and stop on failure (the custody browser
  test).

Each is sabotaged both ways before it merges.

## Limits

- **The computer that signs rebuilds the Go programs, not the RDP runtime.** A
  Linux machine of the maintainer's does that, and its hash is required (ADR
  0030).
- **Releases are for Linux on x86-64,** built against Ubuntu 24.04 LTS's
  libraries, the system the tests run on.
- **GitHub sees the server's address and the time of each check.**
- **DNS.** The checker may reach systemd-resolved's stub at `127.0.0.53`, or a
  public DNS server named in `/etc/resolv.conf`. A host that resolves through
  a DNS server on its own network is refused it by the kernel, and the page
  says github.com could not be resolved.
- **No proxy.** A host that reaches the internet only through an HTTP proxy
  cannot check.
- **"Nothing newer" is not "up to date".** A release taken down, or a
  "latest" moved back, brings no word of the newer one. When that leaves an
  older one than this copy, the page says so and offers no steps, and
  `upgrade.sh` refuses it without `--back` (ADR 0041).
- **The first install trusts its own source.** A copy installed from a
  tampered download trusts that download's key. `docs/VERIFY.md` shows how to
  check the first archive by hand.
