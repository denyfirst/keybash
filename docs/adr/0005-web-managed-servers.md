# 0005 — Servers managed from the web, with per-user access

Date: 2026-11-02. Status: accepted direction; built in phases, each its own
pull request. Since ADR 0010 (2026-11-24) a server has accounts with people on
each instead of an access list, and nobody brings their own credential.

## Context

Today an operator adds servers on the Keybash host as root, with
`keybash server-add` or by editing `/etc/keybash/targets.json`. The gateway
reads that catalog once at start. Every user can see every server in it and
connect to any of them with their own key or password. Adding a server needs a
restart, which closes open sessions.

The maintainer decided:
- Everything is done from the website.
- Only administrators add servers.
- A new server is visible to nobody until an administrator assigns it.
- This work comes next, before the release process.

The gateway itself dials targets. `targetguard` dials only pinned addresses
outside protected networks, and the connected socket is then handed to the
worker. The SSH manager reads only capacity from the catalog. The gateway's
systemd unit has no IP address restriction. So the root-owned catalog is a
policy the gateway applies to itself: a compromised gateway can reach any
address its host can reach, including cloud metadata services and the
internet.

A user who could add servers would turn Keybash into a bridge into the
internal network. Through the gateway's position they could reach hosts they
cannot reach themselves. An administrator who adds servers from the web has
the same power, so their reach needs a limit the gateway cannot lift.

## Decision

### A. A kernel network boundary, set by root

- Root names the networks servers may be in with `--target-networks` at
  install or upgrade. They are an argument of the root-owned gateway unit,
  rendered by `keybash-service-plan` and read back by `upgrade.sh` like
  `--allow-from`. So one root-owned source sets both the gateway's own check
  and the kernel's.
- `keybash-service-plan` renders, on the gateway unit:
  - `IPAddressDeny=0.0.0.0/0 ::/0`, every address;
  - `IPAddressAllow=` for two addresses of loopback (`127.0.0.1/32 ::1/128`:
    clients through a tunnel), the `--allow-from` networks when exposed, and
    the target networks. Until 29 December it was all of `127.0.0.0/8`, the
    system's DNS stub included.
  - The prefixes are written out rather than as systemd's `any` and
    `localhost`, which `systemd-run` does not read, so a test probe runs with
    the unit's very lines.
- systemd enforces this in the kernel (cgroup BPF), for incoming and outgoing
  traffic alike. Even a compromised gateway cannot send to, or hear from, an
  address outside those networks. What it can still ask others to do is under
  "What a compromised gateway can still do". Where the kernel does not keep to
  the two lines, the gateway does not start (ADR 0041).
- **Nor the host's own services** (29 December). A system service that answers
  on a socket under `/run` can look up a name, reach the internet or change the
  host for whoever asks: D-Bus, systemd-resolved, snapd. The gateway's unit has
  an empty `/run` of its own (`TemporaryFileSystem=/run:ro`), and in it only the
  folders of what it asks: the managers, the update checker and the alert
  sender (`BindReadOnlyPaths=`); systemd adds one of its own, empty and closed
  to the gateway. It takes them as it starts, so it starts after them. Without the checker or the sender it runs without that one, and
  one added later is seen when the gateway starts again.
- An allowed network cannot have a hole in it, so a target network may touch
  no protected network, loopback, link-local, multicast, translation range or
  metadata endpoint.
- `install.sh`, `upgrade.sh` and the gateway itself refuse target networks
  that leave a catalog server out.
- An install that names none gets one host network per catalog address. It
  reaches what it reached before and nothing new, until the operator names
  networks with `upgrade.sh --target-networks=…`.
- The gateway looks up no name (since 29 December, ADR 0002): it dials the
  addresses a server was approved with. So it needs no resolver, and a name
  that is really data for whoever answers for its domain does not leave.

#### What a compromised gateway can still do

- **Everything inside the networks root named,** on any port. A router there
  that looks up names, or a proxy or mail server there, does so for whoever
  asks it. Name the servers' own network, or the servers alone, and not one
  with such a machine in it.
- **A service of the host's on 127.0.0.1 or ::1,** such as a mail server or a
  resolver installed there, and one on an abstract socket, which is no file.
- **Its own database,** and what the managers do for it.
- **An alert channel** (ADR 0024): it chooses the mail server or the chat, so
  through the fields of a channel a little data can still leave, a few
  kilobytes a message and twenty messages a minute. Only the words are not its
  own.

### B. Servers in the encrypted store, managed by administrators

- Server records are kept beside accounts, sealed like other records: ID,
  name, protocol, address, port, the pinned identity (SSH Ed25519 host key or
  RDP certificate), who added it and when, and a revision.
- On the Servers page, administrators can:
  - **Scan** an address and port. The gateway reads the server's identity: SSH
    stops at the host key, offers only Ed25519 and never authenticates; RDP
    fetches the certificate. It shows the fingerprint and the command that
    prints the same fingerprint on the server's own console. Scans are
    admin-only, limited to the target networks and rate-limited, so they
    cannot map the network.
  - **Add** a server with the fingerprint they compared. This needs a fresh
    phone code, and the server takes effect with no restart.
  - **Edit** a server: its name, and where a server at a literal address is
    (see "Moving a server" under Progress).
  - **Remove** a server. This ends its sessions at once and marks connections
    to it unavailable.
  - **Accept a changed identity.** This needs a fresh phone code, and owners
    then re-approve their connections, as today.
- Catalog servers from `targets.json` are listed as "from the server file":
  their access can be assigned on the page, but they are changed only on the
  host.
- The gateway's target set becomes a guarded map rebuilt on each change.
  Starting with no server at all becomes valid.

### C. Access per user

- Each server has an access list of accounts, empty when the server is added.
- The same rule applies to administrators: they manage every server but
  connect only where they are on the list.
- `/api/targets`, the connection form, the lease grant, the lease redeem and
  the socket all check the list. Removing a person ends their sessions on that
  server at once, as a role change does.
- Auditors see servers and access lists read-only, and hold no key.
- On the first start after the upgrade, each catalog server is granted to the
  accounts that already have a connection to it, so nobody loses access they
  use today.

### D. Shared keys, later

- An administrator can attach one credential to a server for its users.
- They connect with it without ever seeing it: no reveal, no export.
- It needs its own design: rotation, who can replace it, and how a removed
  person loses it. That design is ADR 0009.

## Progress

- **A** is merged: the gateway unit's kernel boundary and `--target-networks`.
- **B**, with access lists for web servers from the start (part of **C**):
  - SSH servers at first; RDP servers came with the update below.
  - The gateway reads the host key itself, through the target guard: an
    Ed25519- and Curve25519-only handshake stopped at the key, capped at
    64 KiB and ten seconds. The SSH worker sandbox is not used for this; the
    parser is Go's, and the kernel boundary keeps the dial inside the target
    networks.
  - Adding and accepting a new key scan again and compare the fingerprint the
    administrator confirmed; the browser never supplies a key.
- **C**, decided on 2026-11-06: after the install, servers are managed only on
  the Servers page.
  - The servers in the server file move into the store once, at the first
    start: the same ID, so every connection keeps its approval, and on the
    access list exactly the accounts with a connection to it. A server removed
    on the page stays as a marker, so the file never brings it back.
  - Every server is reached only through its access list; nothing is open to
    everyone. Auditors read the page.
  - The gateway starts with no server in the file. An install without one
    must name its target networks: nothing wider is allowed by default.
  - `keybash server-add` and the root-side catalog replacement are removed.
  - The target networks stay a root setting (`upgrade.sh`): the website
    cannot widen what the kernel lets the gateway reach.
- **RDP servers on the page,** decided on 2026-11-06:
  - A server at a literal address, identified by its exact certificate; the
    reasons and what stays checked are in ADR 0003.
  - The gateway reads the certificate through the target guard: a negotiation
    that must select HYBRID and a TLS handshake that proves the key, capped at
    64 KiB and ten seconds, with no credential. The parser is Go's.
  - Adding and accepting a new certificate take the fingerprint from the
    server's own screen; the page is never told what it should be.
  - The gateway reads every RDP server hourly and before each session. An
    administrator sees a mark on the rail and a line above every page, and the
    person connecting is told no password was sent. Since 28 December Activity
    and an alert say it too (ADR 0024). What was read is kept in memory only and
    changes no server's record.
  - After an administrator accepts a new certificate, everyone on the server's
    accounts can connect again; since ADR 0010 nobody else accepts it. What a
    compromised administrator account could do with that is under "Consequences".
- **Moving a server,** decided on 2026-12-04: a server at a literal address
  moves to another address or port inside the target networks without being
  added again. Its accounts, the people on them, its folder and its record
  stay.
  - The gateway first reads what answers at the new address, through the
    target guard and under the scan limits, as for a new server. The address
    and port must be ones a new server of its kind could take, and no other
    listed server may answer there.
  - **The identity pinned now:** the server moves at once and stays checked or
    not checked as it was. Each session's own handshake still proves that exact
    identity, so nothing else can answer as the server afterwards.
  - **A different identity** is pinned only as for a new server: the SSH key the
    administrator compared on the console, the line from an RDP server's own
    screen, or, for an RDP server an administrator added, a certificate taken
    unchecked, which marks it **Not checked**. The page is never told an RDP
    server's new fingerprint.
  - A move needs a fresh factor. Sessions through its accounts end, the
    certificate watch learns what answered at the new address, and the
    activity record keeps the old and new address, and the new fingerprint
    when it changed.
  - A server at a DNS name came from the server file with the addresses its
    name was pinned to. It does not move on the page; it can be added again at
    its new address.
  - The store refuses a move computed against an identity that changed
    meanwhile, one to where another listed server answers, and an unchecked
    identity for anything but an administrator's own RDP server.
- **D** was decided as ADR 0009, then replaced by ADR 0010, which is built.

## Consequences

- Kernel enforcement adds a boundary that does not exist today. A
  compromised gateway can no longer reach metadata services, other subnets
  or the internet itself; what it can still ask for is listed under A.
- A compromised administrator account can add servers inside the target
  networks and connect to them with credentials it holds. The fresh phone
  code, the kernel boundary and Activity (ADR 0012) limit and record that. It still cannot read other people's secrets.
- With its phone code, such an account can already put itself on any server
  account and connect. Moving a server to a different identity adds one
  thing: a host it controls inside the target networks can be pinned as the
  server, and then receives the passwords sent through that server's password
  accounts. A key account's key never leaves the gateway, and its signature is
  bound to one session. The move needs a fresh factor and is recorded with the
  new fingerprint. ADR 0019 asked whether a move to a different identity, like
  putting oneself on an account, should need a second administrator: it was built,
  and removed before any release.
- Changes to servers and to who is on their accounts are written to Activity
  (ADR 0012).
- Each phase is merged only with success, refusal, malformed-input and abuse
  tests, and with sabotage in both directions:
  - A: unit rendering and a real systemd install that cannot reach an
    address outside the target networks;
  - B and C: the store and HTTP tests, and the browser tests.
