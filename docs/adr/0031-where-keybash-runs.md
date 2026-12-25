# 0031 — Where Keybash runs, and a session that does not start

Date: 2026-12-25. Status: accepted and built. It amends ADR 0024's alerts and
ADR 0026's limits.

## Context

Keybash carries its own programs, but every session's worker runs in a sandbox
that the server's own Bubblewrap builds (ADR 0026). Until now it had been
installed on Ubuntu 24.04 only. On Debian 13 it installed, served its pages,
and started no session:

- **The cause was one setting.** Each unit had `RestrictSUIDSGID=yes`. systemd
  cannot see what a program asks `openat2` for, so with that setting it answers
  every such call "not implemented".
- **Bubblewrap began to use that call** in a security fix (CVE-2026-87766),
  released as 0.12. Its own source falls back to an older way when the call is
  missing; Debian builds it for kernels that always have it, and that way is
  left out. Debian 12 and 13 have it through their security updates. Ubuntu
  24.04 had the same fix for a while and took it back.
- **Nobody was told.** The page said that the server could not be reached, so
  people would have looked for a fault in a server that had none. The install
  had said that all was well.

Bubblewrap comes with the server's daily security updates, so this can happen
to an installation that worked the day before.

## Decision

- **The managers do without `RestrictSUIDSGID`,** and no other service does.
  Only the two managers run Bubblewrap. The setting stops a service from
  leaving a setuid file behind for somebody else to run. A manager can write
  only its own runtime directory and a `/tmp` of its own, both gone when it
  stops, and the gateway, which is what an attacker meets first, keeps it.
- **A session that Keybash itself cannot start is told as that.** The worker
  says hello from inside its finished sandbox, before it is given anything.
  Everything that fails before that hello, except the way to the server, is
  Keybash's own fault: the page says so and that no password or key was used,
  Activity records `not-started`, and a Health alert goes out. A start that
  runs out of time after a server that was slow to answer is still told as a
  server that could not be reached.
- **The journal says why.** The managers' journal gets one quoted line with what
  Bubblewrap and `setpriv` said, at most 512 bytes. The worker gives up its
  standard error before it reads anything, so nothing of a session can get
  there.
- **The install and every upgrade try it.** `keybash check-sessions` has the
  running managers start one worker of each kind, the way a session's is, and
  end it, over a connection of its own: no server is contacted and no account
  is used. An install on a host where it fails stops before there is any data.
  An upgrade puts the previous version back.
- **A system is named as supported only when Keybash was really installed on
  it** and sessions ran there. `INSTALL.md` lists them.

## Alternatives

- **Carry our own Bubblewrap.** It would not change under us, and it would not
  get the server's security fixes either; ADR 0026 took the opposite way for
  the libraries.
- **Ask for an older Bubblewrap.** It leaves the hole the new one closes.
- **Look at Bubblewrap's version at install.** It changes later, and a version
  does not say how a system built it. Starting a worker does.
- **Stop the managers when a check fails.** The gateway stops with them, and an
  administrator could then not even sign in to read why.

## Limits

- The check runs at install and at an upgrade. Between them, the first session
  that does not start is what tells.
- Paths of the system's libraries are fixed in the programs as Debian and Ubuntu
  have them. Fedora, Red Hat and their family have others, and SELinux; Keybash
  does not run there yet, and the installer says so before it changes anything.
- Debian 13 and 12 were tried by hand, in containers on Ubuntu's kernel
  (`INSTALL.md`, "Evidence"). Every change is tested on Ubuntu 24.04 only.
