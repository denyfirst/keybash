# 0041 — What an update must not undo

Date: 2026-12-30. Status: accepted and built. It amends ADR 0005 and ADR 0013
(the network boundary of the gateway and of the update checker), ADR 0013 (what
the Installation page offers and what `upgrade.sh` takes) and ADR 0024 (the
alert sender's boundary).

## Context

- **The host updates itself.** Ubuntu Server installs security updates every
  day, and its `needrestart` then restarts each service that still runs on a
  library that was replaced. The sandbox of every open session is such a
  process, and it is part of its manager's service. So an ordinary update of a
  library, at a time nobody chose, would end every session at once.
- **systemd's network lines can do nothing, silently.** `IPAddressDeny=` is a
  small program in the kernel. Where systemd cannot load one, as in some
  containers, it starts the service all the same, and only a debug message says
  that the lines have no effect. The gateway's network boundary would then be
  its own code alone, which is what the boundary is there to back up.
- **A signature does not say "newest".** Every release is signed, an old one
  with known faults too. What GitHub calls the latest can be moved back, by
  whoever holds the account or by a release taken down. The page then said "Up
  to date" and still showed the steps for the older one, and `upgrade.sh` took
  any version there is.
- **Which addresses are refused stood in three lists,** one for servers, one for
  the checker and the sender in code, one for the kernel, and they had drifted
  apart: a range added to one was missing in another.

## Decision

**An update of the host leaves open sessions alone.** The installer and every
upgrade write `/etc/needrestart/conf.d/keybash.conf`, which takes the gateway
and the two managers out of what `needrestart` restarts. Nothing old keeps
running for long: Keybash's own programs use no library of the host, and each
session starts its sandbox anew, so the next one has the new library. The file
is written also where `needrestart` is not installed, since it may be later.

**A service starts only with its boundary.** Each unit that has the two address
lines first runs `keybash-service-check --role=network`: it sends one datagram
to an address of the machine's own that every such unit is denied, and only the
kernel's "not permitted" lets the unit start. The datagram never leaves the
machine. `install.sh` tries the same before it changes anything, and
`upgrade.sh` before it stops anything.

**An older release only when asked.** The Installation page gives steps for a
newer release, or to a copy that is not a release and so cannot tell. When the
latest is older than this copy, it says so in red and offers nothing.
`upgrade.sh` compares what the two programs say they are, and refuses an older
stage unless `--back` is given. A dry run comes before its release. A build from
source has no place in that order, and is not compared.

**One list of addresses** (`internal/addresses`). Servers, the checker, the
sender and the kernel's lines for those two all come from it. What is not on the
internet follows IANA's registries of special-purpose addresses. An address that
NAT64 carries is judged in code by the IPv4 address in it; the kernel cannot do
that, so its lines let the NAT64 prefix through.

## What it does not do

- An administrator who restarts the managers by hand, or restarts the server for
  a new kernel, ends the sessions, as before.
- An open session keeps the old library until it ends. How long that can be is
  the limit of a session.
- The check is made as a unit starts. It does not watch a running one, whose
  boundary only root can take away.
- `--back` is no protection from root, who can install anything. It is there so
  that nobody goes back without knowing it.
- A DNS64 prefix of a site's own is not known: the checker and the sender reach
  the internet through the well-known one or not at all.

## Consequences

- Keybash cannot be installed where the kernel holds no boundary for services,
  as in some containers. A virtual machine or a machine of its own always works.
- A gateway whose boundary stops working after an update of the host does not
  start, and the journal says why. Keybash being down is seen; a boundary that is
  gone is not.

## Tests

- `TestAnAutomaticUpdateLeavesOpenSessions` holds the file to the units there
  are; the install lab reads it as `needrestart` does, after an install, after an
  upgrade from a version without it, and after an uninstall.
- `TestEveryUnitWithABoundaryTriesIt`, `TestKeybashSystemdServiceBoundary` (the
  installed check with the units' lines and without them) and the install lab (a
  gateway whose line is gone does not start; a host without a boundary is refused
  before any change).
- `TestUpgradeGoesBackOnlyWhenAsked`, `TestUpgradeTriesTheNetworkBoundaryFirst`,
  and in the install lab stamped builds, there and back; in a browser,
  `TestBrowserDurableCustody`.
- `TestTheCheckerBoundaryMatchesItsCode` asks the kernel's lines and the code
  about both ends of every range and the addresses beside them.
