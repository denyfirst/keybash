# 0038 — An upgrade or a start that is cut off

Date: 2026-12-29. Status: accepted and built. It amends ADR 0013 (what
`upgrade.sh` does with the previous version).

## Context

Keybash is often the only way to the servers behind it, and sometimes to its
own. Four things could leave it down with nobody at hand to start it:

- The upgrade ran in the terminal it was started from. A connection that
  dropped while the services were stopped ended the script there: nothing was
  put back and nothing was started. A terminal opened through this Keybash
  always drops at that moment.
- The previous version and the database were copied after the services had
  stopped. A disk that filled up then left Keybash stopped, and the copy of the
  database that the script named was not whole.
- A machine that went down between two files of the upgrade came up with some
  of the old version and some of the new, which start as neither.
- The gateway asked for its one address once. A machine that is up before its
  network, as after a power cut, does not have it yet, and nothing started the
  gateway again.

Going back also had root write the database by its name in a folder that the
gateway's account owns, where whoever has taken the gateway over chooses what a
name leads to.

## Decision

**The upgrade is a systemd unit.** `upgrade.sh` copies itself aside and has
systemd run the copy as `keybash-upgrade`. The terminal only waits and shows
what it said. The unit's name is also the lock: there is one at a time.

**All that needs room comes first.** While Keybash runs, the upgrade copies the
previous version, writes the new one beside the installed files, and sees that
there is room to put the database back. If anything fails there, nothing has
stopped and nothing has changed. With the services stopped, it copies the
database again over the copy that has its room already, compares the two, and
only then gives the backup its name.

**The change is made of renames.** `X` becomes `X.old` and `X.new` becomes `X`,
for the programs' folder, the runtime and each unit. A rename needs no room and
is whole or has not happened. Going back is the same in the other direction.

**What is beside the files says how far it came.** With both a `.new` and an
`.old` there, an upgrade was cut off in the middle; with one kind, the installed
files are whole. The next `upgrade.sh` reads that before anything else, takes a
half-made change back, starts what is installed, and then does what it was
asked. So the way out is one sentence: run the same line again.

**The database goes back as the gateway.** The gateway's own account writes a
new file and puts it in the old one's place. Root follows no name in that
folder while the gateway runs, and takes the database only once nothing runs as
the gateway and it is a plain file. The certificate from the page (ADR 0037) is
read by the gateway's account too, up to a size and a time.

**The gateway does not wait for its address.** When the machine does not have
the address at the start, the gateway listens on it all the same (`IP_FREEBIND`,
which needs no privilege), says so in the journal, and answers once it is there.
A mistyped address would no longer show as a gateway that does not start, so the
installer refuses one that the host does not have.

## What it does not do

- Nothing starts by itself what a machine that went down between two renames
  left. The renames take a moment, and the next `upgrade.sh` heals it, but until
  somebody runs it Keybash can be down.
- A new version that was started, and then lost its machine before it was seen
  to work, stays installed: it may have been used since. The next `upgrade.sh`
  says so and names the folder of `/var/backups/keybash` that holds the previous
  one, since its own backup is newer and holds the version that may not run.
- The installer is not a unit. It changes nothing before its checks are done,
  stops nothing that runs, and says what is left when it is cut off.

## Consequences

- The programs' folder is replaced whole. An upgrade refuses one that holds
  anything that is not Keybash's.
- An upgrade needs room for the new version beside the previous one, and for
  the database once more.
- What an upgrade said is in the journal: `journalctl -u keybash-upgrade`.

## Tests

- `TestUpgradeCutOffAnywhereIsFinishedByTheNext` runs the real script on a host
  made of stand-ins and ends everything at each step that changes something, in
  turn, on a host with remote desktops and on one without; the next upgrade must
  end with one whole version and the database, leave no unfinished copy, and
  name the folder of the previous version where a new one had been started.
- `TestUpgradeStepsThatFailLeaveOneVersionRunning` and
  `TestUpgradeGoingBackIsFinished` fail each step in turn, and have systemd end
  the unit at each.
- `TestUpgradeFollowsNoNameInTheGatewaysFolder` and
  `TestUpgradeReadsNoPipeAsACertificate` leave links, pipes and folders where
  the script looks.
- `scripts/install-lab.sh` does the main ones on a real systemd: a terminal that
  closes, a unit told to end, a full disk, a cut between two renames, links in
  the data folder, a release unpacked under a strict umask, and a gateway that
  starts before its address is there.
