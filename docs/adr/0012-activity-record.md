# 0012 — Activity: a record of who did what, where and when

Date: 2026-11-27. Status: accepted. The maintainer asked for the whole
privileged-access set on the same day, starting with this record, and for
"no confusion at all": users and administrators must understand it plainly.
It builds the audit record PRODUCT-PLAN decided on 1 November 2026, and the
transfer record ADR 0011 promised.

## Context

Keybash decides who may reach which server, as which account. Until now it
kept no account of what was done with that: an administrator could not see
who connected to a server last night, who changed an account's password, or
who downloaded a file. A privileged access manager is trusted for exactly
that answer.

PRODUCT-PLAN decided on 1 November 2026:
- auditors and administrators read an append-only record of administrator
  actions and of who connected where and when;
- it also holds the command lines typed in SSH sessions, as the screen showed
  them at Enter, so hidden input such as a sudo password is never recorded;
- no keystrokes, terminal output, clipboard content or session video;
- users are told that commands are recorded;
- encrypted, hash-chained, size-capped and kept for a set time, without
  claiming immutability against the host administrator.

What we build on:
- **The store.** Every change is one bbolt write transaction, and every
  record is sealed with a fresh key wrapped by the instance key.
- **Backups.** A backup holds at most 8192 records and 96 MiB.
- **Who is who.** Every handler knows the person and the source address; the
  gateway admits only its `--allow-from` networks, and there are no
  forwarded-address headers to trust.

## Decision

### What is recorded

Part 1, this change:
- **Signing in:**
  - a sign-in (after the second factor), with the address it came from;
  - refused sign-ins, grouped: one entry per person and address for each
    ten minutes, with the count. A name that is no account is never written,
    since people type their password into the name field by mistake;
  - a recovery code used, a confirmation (step-up) and a refused one, signing
    out, and a sign-in ended for being idle or at its 8 hours;
  - setting up the first administrator, and an invitation or a reset code
    taken up.
- **A person's own account:** a new password, a new phone, new recovery codes.
- **People:** invited, role changed, blocked and unblocked, phone reset,
  password reset, started over, deleted.
- **Servers:** added (with its identity's fingerprint), renamed, its picture,
  its file transfer setting, a new identity accepted, removed.
- **Server accounts:** added, a person put on or taken off, a password
  replaced, a new key made, dropped or switched to, removed, and a key made
  here used for the first time.
- **Sessions:** a terminal, a desktop or a Files page opened, with the
  server, the account and the address; and its end, with how long it lasted
  and why it ended, in the same fixed words the page shows.
- **Files:** each download, upload, replace, new folder, rename and delete,
  with the path, the size and how it ended (done, cancelled, the failure's
  word, cut off by the end of the session, or no answer). A download that did
  not end says how many bytes had gone out. Opening a folder is not recorded.
- **The server's console:** an account added or recovered there, a new setup
  code, a restore.
- **Keybash itself** (since 30 December 2026): each start and each stop. A stop
  waits up to four seconds for the ends of the open sessions and says how many
  are missing; a start that follows no stop says that Keybash was cut off, so
  sessions that were open then have no end here.
- **The record itself:** when old entries leave it (how many, up to when), and
  when one person's entries have filled the room one person has.

Part 2, the change after it: **command lines** typed in a terminal, below.

Never recorded: the passwords, keys and codes Keybash is given, file contents,
terminal output, keystrokes, the clipboard, names typed that are not an
account.

One thing can bring a secret in: a command line is recorded as the screen shows
it. A password that is part of a command, or a key pasted into `cat > file`, is
such a line. Leaving out what looks like a secret was considered and refused: a
rule that drops lines is a way to hide commands, and whoever knows it writes
every command so. The guide and the title of the terminal's REC light say it
instead, and name Files as the way for a key file.

### Who reads it

- **Administrators and auditors** get **Activity** in the menu: newest first,
  50 at a time, filtered by person, server, kind and day. With one server
  chosen, the page names it once and each line leaves it out ("this server"
  where the server is what the line is about), so the same name is not read
  on every line.
- Each entry is one plain sentence: "aysel connected to Build box as deploy
  (terminal)", "rash allowed uploads and downloads on Build box", with the
  time, the address and, for sessions, how long.
- **Nobody** can change or remove an entry through Keybash: there is no API
  for it.
- **Users** do not read the record. The session and Files pages say that
  Keybash records who connects and what is changed.

### How it is kept

- **Blocks.** Entries go into sealed blocks: at most 32 KiB of entries per
  block, sealed like every other record (a fresh key wrapped by the instance
  key, the block's number and revision in its associated data).
- **Three parts** (since 29 December 2026), each in a namespace of its own,
  so that what fills one pushes nothing out of another:

  | Part | Holds | Blocks at most |
  | --- | --- | --- |
  | `activity-v1` | sign-ins, sessions and every change made in Keybash | 448 |
  | `activity-work-v1` | files and command lines: what people do on servers | 512 |
  | `activity-refused-v1` | sign-ins refused before anything was proved, which whoever reaches the page can cause | 64 |

  Entries are numbered together, in the order they were written, and every
  reader (the page, the alerts) gets them as one record in that order.
- **The chain.** Each entry carries an HMAC-SHA256, keyed by a key derived
  from the instance key for this alone, over the previous entry's HMAC in its
  part, the part's name, its own number and its contents. The next number,
  and each part's head (its last HMAC) and where it now starts, live in the
  store's metadata, which is itself authenticated. A removed, reordered or
  changed entry or block breaks its part's chain, and so does one moved from
  another part.
- **Checked.** The chains are followed whole at every start, once a day while
  Keybash runs, and in every backup. The Activity page goes on from where the
  last check came to, at most every ten minutes. A break does not stop
  Keybash, which would let damage to the file stop it: the Activity page says
  so in red, with where it broke, and the record goes on from its head.
- **Told, not only shown** (since 29 December 2026). A page helps only whoever
  opens it. So whatever finds a break writes an entry, `record-broken`, which
  alerts administrators, and a line in the gateway's journal. A break stays
  until the entries around it leave, so it is told once, also over restarts;
  what is taken out later is told again. The commands `keybash backup` and
  `keybash restore` say it too, when no damage to the file explains it.
- **Nobody waits for the check.** A full record takes a second or two to
  follow, more on a slow disk. It is followed 16 blocks at a time, each time
  in a short read of its own, and never with the gateway's lock held: keys,
  clicks and changes go on. After a start the Activity page waits up to 8 seconds for the
  first answer, and says that it cannot be shown yet rather than that all is well.
- **Fail closed.** An entry is written in the same transaction as the change
  it records, so there is no change without its entry. A sign-in or a session
  whose entry cannot be written does not happen.
- **Files, before and after** (since 29 December 2026). The gateway writes an
  operation down before it asks the server for it, and never asks for one it
  could not write down: `files-asked-v1` holds, for each Files session, the
  one operation without an answer, as the entry it becomes if none ever comes.
  When the answer is there, the entry with its outcome is written and the
  waiting record goes, in one transaction. The page is told only after that.
  - A page may be gone before the answer: closed, cut off, or signed out. The
    worker then has up to five seconds to finish what it has in hand, and the
    gateway reads its answer all the same.
  - What cannot have been done says so (**cut off**): an upload whose bytes
    did not all arrive, a download that did not go out whole. Everything else
    without an answer **may have been done**, and the entry says that.
  - When Keybash itself stops in the middle, its next start writes the entry,
    with the time the server was asked at.
  - An entry the store does not take ends the session, and is tried again
    every minute.
- **Bounded.** At most 1,024 blocks in the three parts together (32 MiB of
  entries, about 90,000), so that sealed it still fits a backup beside
  everything else, and entries are kept for a year. A part's oldest whole
  blocks leave first, and an entry in that part says how many and up to when.
  While a page of the file with some of a part's blocks does not read, nothing
  leaves that part, and it grows until a copy is restored (ADR 0040).
  A block that is wrong in itself leaves with the others: Keybash notes that it
  took one out, so that the check tells of a break and not of somebody's hand.
  Refused sign-ins are grouped, and have a part of their own: someone who
  cannot sign in, from however many addresses, pushes nothing out but older
  refusals.
- **A wrong clock erases nothing much** (since 29 December 2026). The server's
  clock says what is older than a year, and a clock can be wrong: a machine
  that starts without the time, or one told a wrong time. So what is too old
  leaves a little at a time.
  - Once a day, by the clock and by how long Keybash has run: at most one block
    in 64 of what the part may hold. That is still more than comes in a day to
    a record that keeps a year.
  - After the clock went a week further than Keybash ran, in either direction,
    nothing leaves for its age until Keybash has run for a day more. A start
    compares the clock with the newest entry.
  - What a wrong clock wrote keeps the wrong time.
- **Refused sign-ins cost few writes** (since 29 December 2026). The first
  refusal of an address and account is written at once, up to eight in a
  second. The others, and every ten minutes' count, wait for the next second
  and go in together, 32 to a write. What the store does not take is kept and
  tried again after a minute, and all of it is written at a stop.
- **Leaving too soon.** When entries less than 30 days old leave to make room,
  the entry says that, at most once a week, and alerts administrators (ADR
  0024). Older refusals leaving are no alert. So do entries that left before
  they were read for alerts.
- **One person's room** (since 29 December 2026). In each of the first two
  parts a person's entries have 1 MiB at once and 256 KiB more each day: about
  3,000 ordinary command lines, and 700 a day after that. One person, or
  whoever has their sign-in, can then not push out what others did.
  - Past it, **command lines and file operations go on and are counted**. The
    count of a terminal's lines is written with the person's next line that has
    room for both, or at the session's end. The count of a Files page's operations, with
    the downloads, uploads, failures and bytes among them, is held in
    `files-asked-v1` before the server is asked for the first of them, taken up
    to date at most once a second, and written at the session's end, or by the
    next start.
  - Past it, **a change or a session does not happen**: there is no change
    without its entry. 64 KiB are kept back for signing in, confirming, ending
    a session and blocking someone, so that whoever uses a stolen sign-in
    cannot keep its person out by filling the room with changes.
  - What ends, what counts the rest and refused sign-ins are always written: a
    session's start and a sign-in take the room of their end as well. A wrong
    code to confirm with is always written too, and takes what room is left.
  - The first refusal for want of room in a day is an entry of its own,
    `record-limit`, which alerts administrators.
  - The room is counted in memory: a restart of Keybash, which no page offers,
    gives it back.
- **Long paths.** An entry holds at most 6 KiB once encoded, and escaping can
  make a path of control characters six times longer. Such a path loses its
  middle, on whole characters, and the entry says "cut"; where it starts and
  the file's own name stay, and its operation is still recorded. A command
  line is shortened the same way. Nothing else is cut. The page shows a hidden
  character in a path as a visible mark, as the Files page does.
- **Backups** carry the record, and a restore keeps it, with an entry for the
  restore.

### Command lines (part 2)

The gateway already carries every byte between the page and the SSH worker.
It now keeps a model of the terminal's screen, built from the server's output
alone (`terminalweb.screen`). The model does what the page's own terminal
does, xterm.js, down to its oddities: read otherwise, a control would have the
record hold what the person never saw, or miss what they did. A test shows both
the same output and compares every row. Colours, titles and every other control
that moves no text are read and dropped. The model holds at most the screen and
the 200 rows that last left it, 500 columns wide, and no control costs more
than a look at each row.

An Enter is every byte that has a shell run a line: `\r`, `\n` and ^O. Only
those inside a bracketed paste are text, and only when the program asked for
such pastes, the paste came whole, and no ^V or ^Q before it made its mark a
character. At an Enter `terminalweb.CommandStream`:
1. sends what came before the Enter, and holds the Enter;
2. waits until the screen shows what was typed and is quiet for 15 ms. It
   knows the text when the line was typed from its beginning; otherwise it
   looks for the last word typed before the cursor and waits as long as this
   server's echo has been taking. It waits at most 300 ms, or half as long
   again as the echo takes when that is longer, and never more than a second;
3. reads the line: its prompt and the text typed; or, when more than one line
   may have been typed or pasted, every line from where the first one began,
   wherever the cursor stands and whether or not it left the screen;
4. has it recorded, and only then sends the Enter. If the line cannot be
   recorded, the Enter is never sent and the terminal ends as
   `unrecorded`.

A text of many lines pasted where the program did not ask for marked pastes is
held at each of its Enters, and once every key after it waited behind them: 50
lines over a link of 100 ms kept Ctrl+C for 5.9 seconds. Now ^C, ^Z and ^\,
each sent alone, end the Enter that waits at once: neither it nor what came
after it before that key is sent, and nothing of it is recorded, since none of
it ran. A terminal gives up in the same way what no program has read. Where no
Enter is held, nothing is given up.

**Held to what the shell took.** bash and zsh end bracketed paste when they take
a line. The line on the screen at that moment is compared with what its Enter
recorded. One that differs (found by a search, completed at the last moment),
or that no Enter ran (a key bound to run it), is recorded then, marked as read
once the shell had taken it. This one entry comes after the fact: it can only
be made from what the server answers. A key may run many lines, but a server
cannot fill the record with lines nobody typed: past 32 with no key between
them, no more are taken for the person's.

Another program may ask for such pastes once and never take that back; its next
line begins where its next prompt stands. And a shell that asks for none (dash,
BusyBox, bash before 5.1) never says when it takes a line. There a line given up
with ^C, ^Z or ^\ is over once what is asked next stands below it.

**An entry says what it does not know.** *Perhaps not whole*: the wait ended
before the screen showed what was typed, or other output stood in the middle of
the line. *Lines not on the screen*: a paste taller than the screen, which the
line editor never drew, or rows older than the 200 kept.

What follows from reading the screen:
- **Hidden input is never recorded.** A password at a prompt leaves only the
  prompt, because the screen never showed it. Where the screen shows nothing at
  all, the Enter is counted.
- **Full-screen programs** (the alternate screen: editors, pagers, top) are
  not read, because their lines may be a file's contents. The record says how
  many times Enter was pressed there.
- **A bare Enter**, with nothing typed since the last one, records nothing,
  unless something may stand there that no key of this line put there: a line
  the last Enter fetched and did not run, as the one that ends a search in the
  history does, or an answer of the terminal's own that the shell took for keys.
  Such an Enter waits for the screen like any other, and what stands there is
  recorded where it is not the prompt. Of what comes in the frame of an answer,
  only what the page's terminal itself says is no key.
- **Lines pasted with no Enter after them** are counted when the terminal ends.
- **Characters that take no cell** (combining marks, joiners) are dropped, as
  on the page; one that does and shows nothing, such as a direction isolate,
  is written as U+FFFD.
- **A line is at most 4096 bytes**; a longer one loses its middle, on whole
  characters, and says so, as does one that does not fit an entry once escaped.
- **A terminal has at least 20 columns and 5 rows**, the page's own least: on
  fewer a line would never be on the screen.

**The page's own keys.** Ctrl+V pastes there, through the review of a paste of
several lines; it once reached the shell as ^V, which took the next paste's mark
for a character and ran its lines. No control character but tab and line ends
is sent from a paste, so that a text cannot end its own bracketed paste; the
review says how many were taken out. On a phone (1 January 2027) the page has a
row with Esc, Tab, Ctrl and the arrows. They go in as a keyboard's own do, so
lines are recorded as before, and its Ctrl with V is that same paste.

**Flooding.** One person's lines are written one by one while that person has
room in the record (above). Lines past it are counted, and the count is
written with their next line that has room, or at the session's end, so a
flood of lines cannot push out what others did, and still shows. Every other
count is written the same way, with the next line or at the end.

**What it does not claim.** It records what was typed at a prompt, as shown;
it is not a record of everything that ran. A person with a shell can run what
it never shows: a script, a program that reads its own input, a prompt or a
completion that runs something, a shell that shows other than it runs. In
particular:
- **Keys the person has changed.** In a shell that does not say when it takes a
  line, as bash and zsh do, a key bound to run one leaves no entry, and in any
  shell so does one that runs a command without taking the line (bash's
  `bind -x`), one that ^C follows before the server has answered it, or ^D
  itself where nothing is typed: these look like a line given up. The command
  that changed the key is itself in the record.
- **An editor opened from the prompt** (Ctrl+X Ctrl+E) is a full-screen
  program: what is written there is not read.
- **tmux and screen** are full-screen programs, with all that is typed in them.
- **What the shell makes of a line** is not followed: `!!` is recorded as
  `!!`, and an alias under its own name.
- **A line given up with Ctrl+C** and typed on at once may be recorded, with the
  ^C the screen shows at its end; and a line typed ahead while a command still
  runs may read with that command's output.

Desktops have no command lines; their sessions are recorded with who, where and
how long. The terminal's bar says **Commands recorded**, the Your servers page
says Keybash records command lines, and the guide says what this section says.

## Tests

Following `ENGINEERING.md`, with sabotage both ways:
- an entry for every recorded action, with its fixed words and no secret;
- a change and its entry together or not at all, including a store that
  cannot write the entry;
- a Files operation in the record whatever becomes of the page, the link, the
  worker or Keybash itself while the server works on it;
- the chain refusing a changed, removed, reordered or replayed entry or block,
  and a moved head; each told once, wherever it is found, and a whole record
  told of nowhere; the check in steps finding what the check at once finds,
  and holding up nobody;
- a clock a year ahead for a second, a day and from a start on, small steps of
  it, and many restarts, none of which empties the record;
- refused sign-ins grouped, unknown names never written;
- the limits: block size, count, age, and the entry that says what left, also
  when the oldest block does not read, whose leaving is told as a break and as
  nobody's doing;
- a start, a stop and a start after neither, in that order, and a stop that
  waits for the ends of open sessions but not for ever;
- one person doing as much as they can, and strangers from many addresses,
  pushing out nothing that others did; a full room said, counted or refused,
  and keeping nobody from their next sign-in or from blocking someone;
- only administrators and auditors reading it, and no way to change it;
- backup and restore keeping it, and an earlier backup without it restoring;
- command lines: the screen model against the page's own terminal, on named
  cases and 600 made-up outputs, and fuzzed; every line a real bash runs in the
  record, with the keys and settings that once kept it out; each line recorded
  before its Enter is sent, also behind a slow link; every kind of Enter; what
  the shell took against what was recorded; hidden input never recorded; an
  unrecorded line never sent; pastes, full-screen programs and lines past a
  person's room.

## Limits

- **The host's root** holds the instance key and can rewrite the record and
  its head consistently. The record makes a change outside Keybash visible;
  it cannot make one impossible.
- **Rolling the whole file back** to an earlier copy is not detected (KB-05).
- **The server's clock** dates every entry. One that stays wrong is believed
  after a day, a little each day.
- **A machine that never runs for a day** at a time, and is off for more than
  a week each time, keeps entries longer than a year.
- **Addresses** are as Keybash sees them: an IPv4 address or an IPv6 /64,
  and none on a gateway that serves only itself.
- **Grouped refusals** count attempts; they do not list each one.
- **Many people at once.** The room is one person's. An administrator who
  invites a crowd and signs in as each can still fill a part; entries then
  leave too soon, and that alerts.
