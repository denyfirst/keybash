# 0035 — What is removed leaves the database file

Date: 2026-12-27. Status: accepted and built. It amends ADR 0004 (the store)
and says more plainly what ADR 0010 and ADR 0024 mean by a key destroyed and a
password forgotten.

## Context

Removing an account deletes its record, and nothing in Keybash finds it any
more. Its bytes stayed in the file, though. bbolt, which keeps the database,
never changes a page in place: a write puts what it changes on free pages and
frees the ones it was on before, and a free page keeps its bytes until some
later write happens to take it. On a quiet installation that can be months.

So `custody.db` still held the sealed key or password of accounts removed, and
every password, phone seed, token and mail password since replaced. Each is
sealed under the instance key. Whoever has both the file and that key, which
takes root on the server or a copy of both, could open what the pages said was
destroyed.

## Decision

**Every write ends by putting zeros on the pages that hold nothing any more.**
bbolt says which pages are free, in a write transaction. Those that are not
zeros already are overwritten before the write returns, so a copy of the file
made after the answer holds nothing of what was removed.

**An open does the same for the whole file,** also past the last page in use,
where a commit that failed can have written. This cleans what earlier versions
left, at the first start of this one. A Close does it too.

**Nobody waits for a long read.** A read sees the state it began with, so it
can still be on a page that a later write freed; a backup of a large store
reads for seconds. When such a read is open, the write returns without erasing
and the last read that began before it erases as it ends. The person can then
be answered before the pages are zeros, by as long as that read takes.

**A write does not wait for the disk a second time.** The zeros are in the
file at once for whoever reads it. They get to the disk with the next commit,
or within about half a minute by the system. A power cut before that leaves
them to the next open.

**Only over a state that is on the disk.** bbolt syncs a commit before it
returns, so the zeros come after it. After a commit that failed, which of the
two states the disk holds is not known, and the older one uses the pages the
newer has freed. So the page that names the state is written again and synced
first, and until the disk takes it nothing is erased and nothing else is
written ([ADR 0040](0040-what-a-failing-disk-leaves.md), which replaced a sync
alone here on 29 December 2026). An open does the same, since the program
before it may have been stopped in the middle of a commit.

**A disk that refuses the zeros does not undo the change.** The account is
removed; its pages are erased by the next write, Close or open, each of which
looks at every free page again. Nothing is remembered between them, so nothing
can be remembered wrongly.

**The pages say what this cannot reach.** A backup holds what was there when
it was made. Removing an account or a server now says that backups made before
still hold its key or password.

## Why this is safe

- bbolt itself writes its next records to those pages, so nothing it still
  needs is there. The one state a power cut can bring back is the last one on
  the disk, which uses none of them.
- A power cut in the middle leaves some free pages as zeros and others not.
  The file opens with every record either way, and that open erases the rest.
- The file is neither replaced nor renamed: its lock, its owner and its mode
  stay, and there is never a second copy of it.

One margin gets smaller. bbolt keeps the page that names the state before the
last, and falls back to it when the newest is damaged. Once its freed pages are
zeros, that older state is whole no more. Before, the next write did the same,
some moments later; a disk that loses what it said it had written was never
safe under either, and backups are the answer to it.

## What it costs

About 0.4 ms for each write, on a small Linux server: 1.6 ms before and 2.0 ms
after with a small database, and no difference to see with one of 40 MB. A
write beside a running backup takes as long as any other, unless bbolt has to
grow its map of the file: that waits for every open read, as it did before.

Each write reads every free page again, since only that proves the page empty.
The file never shrinks, so after much has left at once a write costs more:
measured on the test server, 1 ms with none free, 4 ms with 16 MB and 17 ms with
64 MB. Remembering which pages were empty would save that and rest on how bbolt
uses them inside; a wrong memory would leave a removed key in the file.

## Evidence

- Accounts, passwords, tokens and people removed or replaced through the web
  addresses: the sealed records they had are not in the file when the answer
  arrives, and every record in use is
  (`TestWhatIsRemovedLeavesTheDatabaseFile`).
- 200 random writes, from records that share a page to ones over many: after
  each, nothing removed is in the file, everything else is, and copies of the
  file open and pass bbolt's own check
  (`TestNothingRemovedStaysThroughManyWrites`).
- Files put together sector by sector from before and after the zeros open
  with every record (`TestAPowerCutWhileErasingLosesNothing`).
- What an earlier program left goes at the first open, past the last page too
  (`TestAnOpenErasesWhatWasLeft`), and at a Close
  (`TestACloseErasesWhatIsLeft`).
- Writes go on beside a read that stays open, which sees its own state to its
  end; the pages go as it ends (`TestALongReadIsNotWaitedFor`,
  `TestReadersGoOnWhileTheFileIsErased`).
- Zeros only over a state that is on the disk, a disk that refuses, and a
  commit that fails (`TestErasingWaitsForTheDisk`, `TestAnOpenIsNotSettled`).

## Limits

- Copies made earlier keep what they had: Keybash's own backups (the newest 14
  by default), the copy an upgrade makes in `/var/backups/keybash`, a snapshot
  of the disk or of the machine. A key taken off its server, or a password
  changed there, is worth nothing in any of them, which is why the pages ask
  for that too.
- A file system that never writes in place (btrfs, ZFS), and the spare blocks
  of an SSD, can keep the old bytes below the file. Only encrypting the disk
  answers that.
- The Activity record keeps the names of what was removed, on purpose. It
  never holds a secret.

## Considered

- **Writing the database anew after each removal and renaming it over the old
  one:** a second copy for a moment, a lock that belongs to the file replaced,
  and a cost that grows with the database.
- **Doing that once a day or at a start:** what was removed would stay until
  then, and a start can be months away.
- **A key of its own for each record, destroyed with it:** the store has that,
  and the wrapped key lies in the same record; kept anywhere else in the file
  it would have the same trouble.
- **Erasing only after a removal:** every change replaces some record, and
  whether it held a secret would have to be known, and kept right, in each
  place that writes.
- **Making a write wait for the reads before it:** it held everyone up for as
  long as a backup reads.
- **Syncing the zeros in every write:** each write then took about 5 ms more,
  two to four times as long. It would help only when the power fails in that
  half minute and the server is never started again.
