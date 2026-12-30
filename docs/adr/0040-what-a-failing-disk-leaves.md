# 0040 — What a failing disk leaves

Date: 2026-12-29. Status: accepted and built. It amends ADR 0004 (the store),
ADR 0015 (copies on this server) and ADR 0035 (what is removed leaves the
file).

## Context

Everything Keybash knows is in one file, `custody.db`, which bbolt keeps. Two
faults of the disk under it cost more than they had to.

**A write that the disk refuses at its end.** bbolt puts a change on free
pages and syncs them, then writes the one page that names the new state and
syncs again. When that last sync fails, the system's memory has the new state,
and the disk perhaps the one before it. bbolt goes on from the new one, and at
once takes the pages of the one before as free. The next write goes over them.
A power cut then could leave a file whose only named state had lost its pages.
Syncing again does not help: Linux takes a page whose sync failed as written,
and the next sync says that all is well without writing it.

**A page that does not read.** bbolt answers a page that is not what its
number says with a panic, and the system answers one that the disk does not
give with a fault. Either ended the gateway, and with it every session, for
one page that may be years old. The daily copy reads every page, so it did so
every day.

A copy also took five times its own size in memory, in the one process that
holds everybody's sessions.

## Decision

**After a write that failed, the page that names the state is written again
and synced before anything else is written or erased.** Keybash reads that page
once, right after the failure, and keeps it, since the system may forget what
the disk did not take. Until the disk has it, every change is refused, and the
journal says why. An open begins the same way, because the program before it may
have been stopped at such a moment.

**The answer says what is true.** When the disk has the new state in the end,
the change was made, and is said to be. When it does not, nobody is told that
a change was made that a power cut could still take back.

**After such a write a change is refused while reads from before it are open.**
They are on pages that bbolt counts as free already. Once they are over,
writes wait for nobody, as before.

**A page that does not read costs what needs it, and nothing else.** Whatever
reads or writes pages is guarded: a page that is wrong, or that the disk does
not give, refuses that request. The journal says once that the file is damaged
and where to read on. In the Activity record:

- the rest of it reads, on both sides of the damage, and the page says that the
  record is not whole;
- nothing leaves a part of the record that has such a page. Taking an old block
  out can need the pages beside it, and the write it belongs to, perhaps a
  sign-in, would be refused with it. The part grows past its size instead,
  until a copy is restored.

The daily copy fails and says that a page of the file does not read, and the
administrators get the alert for it.

**When bbolt cannot even take a write back, no other begins.** It then still
holds its own lock, so whoever came next would wait for good. The store refuses
every change until Keybash starts again, and goes on reading if it can. The
journal says so.

**A copy needs its own size in memory once.** The records are counted first,
then the file is put together, sealed and opened again in the same memory. What
the disk holds is read back in pieces and compared by its SHA-256 with what was
written.

**When memory runs out, a session ends and not the gateway.** Its unit has
`OOMScoreAdjust=-500`: the kernel counts half of the slice's memory less for it
when it chooses. No other unit has it.

**Saving how the pages look writes only a change,** and at most 60 a minute for
each account: every write is work for the one disk everybody waits for.

## Why this is safe

- The page that is written again is the one the file already names, or the one
  bbolt goes on from. It is checked to hold the number of the state that is
  read, and is written to its own place.
- The state before a write that failed is never written over or erased before
  the disk has the newer one.
- A guard changes nothing in the file. A change that meets a bad page is taken
  back whole, as any change that is refused.

## What it costs

Nothing while the disk does what it is asked: the page is written again only
after a failure, and once at an open. The two passes over the records of a copy
take less than the copying they replace.

## Evidence

- A disk that refuses a page, a sync, the page that names the state, or that
  page's sync alone; one that goes on refusing; and one that takes it later
  (`TestAWriteTheDiskLeavesInDoubt`).
- Power cuts after every step of writes that failed, on a disk that forgets as
  Linux does: the file opens each time, with the last change that was said to
  be made or the one on its way
  (`TestNoPowerCutAfterADiskFailedLosesTheDatabase`).
- A read that is open when a write fails (`TestNoWriteGoesUnderAReadAfterADiskFailed`).
- A page with an old block of the record that does not read, with the copy,
  the pages, further entries, and a part that is full or too old
  (`TestADamagedPageStopsOnlyWhatNeedsIt`, `TestTheEndOfAPartThatDoesNotRead`),
  and on Linux a page the disk does not give
  (`TestAPageTheDiskDoesNotGiveEndsNothing`).
- bbolt stuck in a write or in a read
  (`TestAWriteThatCannotBeTakenBackIsTheLast`,
  `TestAReadThatCannotBeginIsTheLast`), and a start on a damaged file or on a
  disk that takes nothing (`TestAStartSaysThatTheFileIsDamaged`).
- The memory of a copy (`TestACopyNeedsItsOwnSizeOnce`) and the unit's line, in
  the plan and on a running systemd (`TestServicePlanFiniteIdentityAndInjection`,
  `TestKeybashSystemdServiceBoundary`).

## Limits

- A disk that says a sync succeeded and lost it is not found out. Backups, kept
  elsewhere, are the answer to that.
- A page with the record of a person, a server or the store itself is needed
  often. What needs it is refused until a copy is restored: with the newest
  block of the main part of the record, that is every sign-in.
- A damaged file is not mended. The way back is the newest copy
  (`BACKUP-RESTORE.md`), on another server when the disk is failing.
- A mistake in Keybash's own code inside a read or a write is caught by the
  same guard, and the journal calls it a damaged file, with what went wrong
  in brackets.

## Considered

- **Stopping the gateway after any write that failed:** it ends every session,
  and the next start has the same page to write.
- **Syncing a second time instead of writing again:** it succeeds without
  writing anything.
- **Leaving the damaged block out by hand, or mending the tree:** a tool that
  writes to a file nobody understands any more can lose the rest of it. The
  copies are there for this.
- **Reading the whole file at every start, to find a bad page early:** it makes
  a start on a large database slow, and the daily copy does it already.
