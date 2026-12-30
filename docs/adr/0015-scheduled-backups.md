# 0015 — Backups from the page: made on a schedule, checked, kept and downloaded

Date: 2026-12-01. Status: accepted. The maintainer approved the privileged-
access roadmap on 27 November, and on 29 November asked for every feature to
be finished before production, in the order this work proposes. Scheduled
backups come fourth, after the activity record (ADR 0012), versions
(ADR 0013) and live sessions (ADR 0014).

## Context

`keybash backup` (BACKUP-RESTORE.md) writes a sealed copy of the custody
database. It is an offline command:

- the service must be stopped, so every session closes;
- it needs a shell on the server, as root;
- nothing makes copies on a schedule, keeps a few, or removes old ones.

Keybash's rule is that after installation every task happens on its pages.
An installation whose administrators never open a shell therefore has no
backups at all. Its database holds every server, account, key and password
Keybash manages, and one mistake or one damaged disk loses all of them.

## Decision

### What a copy is

Exactly the file `keybash backup` writes, in the same format (version 1).
`keybash restore` restores it unchanged, MFA reset included.

- **Made by the running gateway.** Its records are verified and copied out
  in one read transaction of the database, which ends before they are
  sealed: a writer that must grow the database's map waits only for the
  copying. Sessions and changes go on while a copy is made.
- **Sealed** with AES-256-GCM, under a key derived from the instance key for
  that one file. It holds no key and no plaintext secret.

### Where copies are kept

In `backups/` in the data directory: `/var/lib/keybash/backups` on an
installed server.

- The gateway makes the folder, mode 0700, through the store's own handle on
  its data directory. A folder that is a link, or not a directory, is
  refused.
- Each copy is a new file, mode 0600, named for the time it was made:
  `keybash-20261201T031500Z.backup`. It is never replaced.
- **A copy is written and checked under a temporary name** that no copy has
  (`.keybash-partial-` and 32 random hex digits). It takes its own name, by a
  link that never replaces a copy, only once it is checked and its entry is
  written. A copy cut short at any point (a crash, a kill, a power cut)
  leaves at most a temporary file, never listed, kept, counted or
  downloaded, and swept at the next start; or an entry whose copy is not
  there. Never a copy without its entry.
- No path from a request reaches the disk. The only name a request may give
  is a copy's, matching that exact pattern, and the copy must be a regular
  file in the folder.
- Files in the folder that are not copies are left alone and not listed.

**Why there.** The gateway's service may write only its data directory
(`ProtectSystem=strict`), so no unit, installer or upgrade changes. The
instance key is in another directory (`/etc/keybash/keys`). `upgrade.sh`
copies and puts back `custody.db` alone, so a rollback never removes newer
copies. A separate disk can be mounted at the folder.

### When a copy is made

- **On a schedule:** every day, every week, or off. **Every day is the
  default.** A copy holds nothing the database beside it does not, and it is
  the only way back from a mistake.
- **The next copy is due** when the newest copy in the folder is as old as the
  interval. Restarts therefore neither skip nor repeat one.
- **After a start,** if a copy is due, it is made 10 to 20 minutes later.
  Starting writes to the database only that Keybash started (ADR 0012), and
  an upgrade that fails puts back the database it copied.
- **A copy named after now** (the clock once ran ahead) counts as none. It
  holds no copy back, it does not count as the newest, it is the first to go
  when there are more than are kept, and the page says that its date is ahead.
  Counting it as made now, as this ADR first had it, moved the next copy one
  interval further at every start, and kept it while newer ones went.
- **The clock is asked again.** A next copy that is more than one interval away
  was planned by a clock that has been put right since, and is planned again as
  after a start. Just before a scheduled copy the newest one is looked at once
  more, and a copy that is not due after all is not made.
- **Back up now,** by an administrator, at most once a minute for everyone.
  A copy may replace the oldest, so it is a change like any other: it needs
  a factor proved within ten minutes and counts against the administrators'
  change limit. Pressed again and again, it would otherwise replace every
  copy.
- **Never two at once.** A copy that fails on the schedule is tried again an
  hour later.

### Each copy is checked

After it is written and synced, the copy is read back. (After the sync this
read is most likely served from the page cache: it proves what the file
holds, not the platter.) It must:

- be what was written, by its SHA-256;
- open with this installation's backup key;
- name this instance;
- parse;
- hold exactly the body that was sealed.

A copy that fails any of these is removed. The page says a copy was checked
only after this passed.

Since 29 December 2026 the file is read back in pieces, and the same bytes in
memory are what is opened: a copy needs its own size in memory once, and not
five times (ADR 0040).

### What does not read

One record that does not read used to end every backup from then on, with
"the database could not be read" as the only words. Now (2026-12-29):

- **A block of the activity record** is copied as it is, and counted. The
  chain shows the break, before and after a restore.
- **A person's chosen look** is left out, and counted. It is written anew when
  the person chooses again.
- **Anything else stops the copy**, since a Keybash restored without it would
  let somebody in, or keep somebody out, that it should not. Activity, the page
  and the commands name the kind of record, never whose it is; so does the
  journal when Keybash cannot start for it.

### Going back

`install.sh --restore=FILE` starts a fresh installation on a copy. It asks for
the recovery code on the terminal, and opens the copy in memory before it
changes anything on the server. Everyone's phone is set up again, as after
`keybash restore`. There is no such button on the page: a restore replaces the
installation the page runs in, and whoever holds a stolen administrator session
could then put back people who were removed.

### Room on the disk

A copy is not made when it would leave less than 512 MiB and twice its own
size free on the disk. The database must always have room to record: on a
full disk Keybash refuses changes and sign-ins, since nothing may happen
unrecorded (ADR 0012).

### How many are kept

The newest 7, 14 (the default), 30 or 90 copies. Older ones are removed only
after a new copy was checked and recorded. A failed copy never removes one.

### Recorded

Four new kinds of entry in Activity, in a Backups group:

| Kind | Details | Who |
|---|---|---|
| `backup-made` | the copy; how many older ones it replaces; how many blocks and looks did not read | the administrator, or none for the schedule |
| `backup-failed` | why: folder, room, write, check, record, or store with the kind of record that did not read | the same |
| `backup-downloaded` | the copy | the administrator |
| `backups-changed` | how often; how many are kept | the administrator |

**A copy takes its name only once its entry is written.** If `backup-made`
cannot be recorded, the copy is removed. So every copy on disk has its entry.
If the copy then cannot take its name, a `backup-failed` entry follows. The
entry counts the older copies the new one replaces, before they go: one
whose removal fails is past keep at the next copy, which removes it.

`backups-changed` and the setting are saved in one transaction (ADR 0012).
`backup-failed` is recorded when it can be: a disk that cannot record is one
of the failures it reports.

### Downloading a copy

To keep one elsewhere: on another disk, or at another site.

- **Administrators only.** Auditors see the entries in Activity, never a
  copy: it holds every credential, sealed.
- **A factor proved within ten minutes,** like every change to people and
  servers (428 asks the page for a code).
- **Limited** like those changes: 20 a minute for each administrator.
- **Recorded first.** If `backup-downloaded` cannot be written, the answer is
  503 and nothing is sent.
- **Time to send it.** The server allows any answer ten seconds. A download
  gets a write limit sized to the copy instead: a minute, and a second for
  every 128 KiB (one megabit a second), at most 20 minutes. A reader that
  stalls is still cut off.
- `POST /api/backups/{copy}/download`, with the request headers every change
  carries, so another site cannot start one. The answer is the file as
  `application/octet-stream`, an attachment, never cached.

A downloaded copy opens only with the instance key. Its recovery code
(`KB1-…`) is kept apart from the server and from the copies.

### The page

**Backups** in the menu, for administrators (`/backups`):

- the last copy: when it was made and that it was checked, or why it failed;
- when the next one is due;
- **Back up now**;
- the schedule and how many to keep, saved together with a fresh factor;
- the copies, newest first, each with its time, size and **Download**;
- where they are kept, how to keep one elsewhere, and how to restore.

When the last copy failed, administrators are told on Your servers, and
Backups is marked in the menu, as a newer release is (ADR 0013).

### What the gateway keeps

- The setting lives in the installation namespace, sealed like the update
  check's. With no record the default applies.
- The list comes from the folder each time the page asks.
- How the last copy ended is in memory, as a check's result is. A restart
  forgets it; the next copy says it again.

## Tests

- **Made, checked and kept:** on the schedule and now; the file opens with
  the offline restore; only the newest are kept; files that are not copies
  stay.
- **Checked:** a copy that does not read back as written is removed and
  reported.
- **Recorded:** made, failed, downloaded and changed, with who. A copy whose
  entry cannot be written is removed, and removes no older one.
- **Named last:** while a copy is written and checked nothing in the folder
  has a copy's name; a temporary file left behind is not listed or counted,
  and a start sweeps it and nothing else.
- **Due:** a fresh copy defers the schedule; an old one or none makes it due
  10 to 20 minutes after a start; a copy named in the future counts as none;
  off makes none.
- **Back up now** needs a fresh factor: 428, and no copy, without one.
- **Downloading:** administrators only; a fresh factor; the limit; recorded
  first, and nothing sent when it cannot be; names outside the list, links,
  and anything that is not a copy are refused; a copy larger than the
  server's ten seconds allow arrives whole over a slow link.
- **Who sees it:** users and auditors are refused every route.
- **The page:** the browser test makes a copy, changes the schedule and
  downloads a copy.

## Limits

- **On the same server.** A lost disk loses the copies with it, unless one
  was downloaded or another disk is mounted at the folder. Copying them off
  the server by itself (for example to a server account over SFTP) is not
  built yet.
- **A copy is a point in time.** A person removed, or a password changed,
  since a copy was made stays in it until the copy is removed. With the
  defaults that is up to 14 days.
- **Restoring stays offline** (`keybash restore` into a new data directory).
  A restore replaces an installation, so it cannot run inside the one it
  replaces. The page shows the steps.
- **No passphrase of its own.** As with `keybash backup`, a copy's secrecy
  rests on the instance key alone.
- **One gateway.** The schedule is that process's.
