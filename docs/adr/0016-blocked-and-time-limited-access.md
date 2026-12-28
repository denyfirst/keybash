# 0016 — Blocking someone on an account, and access that ends on a date

Date: 2026-12-01. Status: accepted. On 1 December the maintainer asked for
a way to keep someone out after ending their session, and agreed to build it
together with time-limited access (roadmap item: access on an account until a
date), before server folders and the rest of the roadmap.

## Context

A person reaches a server only through an account that lists them
(ADR 0010). Today an administrator has three ways to act on someone:

- **End** on the Sessions page (ADR 0014) closes one session. The person can
  open it again at once: in an incident that is not enough.
- **Take off** removes them from the account. Their sessions through it end
  at once, but putting them back means choosing them again, and nothing shows
  that they were ever there.
- **Block** on People stops them signing in to Keybash at all, on every
  server.

What is missing:

- **A pause on one account**: the person stays listed, marked blocked, and
  reaches nothing through it until an administrator unblocks them.
- **Access that ends by itself** at a time an administrator sets: for a
  contractor, a night's maintenance, or someone covering for a week.
- **The person's own page follows.** A server they lost stays on Your servers
  until they reload: its Connect is refused, but the card says nothing.

## Decision

### Terms on a person's place on an account

An account's record keeps, beside the people it lists, a term for each
listed person who has one:

- **blocked**: they reach nothing through it;
- **until**: they reach it until that moment, and not after.

A term belongs to one person on one account. It goes when they are taken off
the account or deleted. Blocking someone on one account leaves their other
accounts, even on the same server. The record is sealed like the rest of the
account, and the backup's check reads it like every record.

### Blocking

On a server's page, each person on an account is a chip an administrator
opens. Its sheet has **Block** or **Unblock**, and the end below. A person's
page opens the same sheet from **Access…**, beside **Take off**, for each
account they are on. Like every change to servers:

- a factor proved within ten minutes;
- the servers limit;
- recorded with the change, in one transaction: `access-blocked` or
  `access-unblocked`, naming the administrator, the person, the server and
  the account.

**At once:**

- Every session of theirs through that account ends, with its own reason,
  `blocked`. Their terminal, desktop or Files page says **An administrator
  blocked your access to this server** (desktop close code 4015).
- Nothing new opens through it: the lease, the redeem and the store's own
  record are each checked.
- The account lists them as **blocked**. Their own page shows the server's
  card shut, saying **An administrator blocked your access to this server**,
  with no Connect and no Files. They know why, and nobody is asked to guess.

### End and block

On the Sessions page, beside **End**, administrators get **End and block**.
The session ends, and its person is blocked on its account. One transaction
records both: `session-stopped`, then `access-blocked`. If it cannot be
written, nothing ends and nothing changes (503).

It asks first, like End, and needs a factor proved within ten minutes. It
counts against the same limit as End.

### Access until a date

The same sheet sets a moment, or removes it. It offers quick choices (in 1
hour, in 8 hours, the end of today, in 7 days) and any moment of the
administrator's own:

- The page takes a date and time in the administrator's own time zone and
  sends the moment. The gateway takes one at least a minute ahead and at most
  366 days ahead.
- Recorded with the change, like blocking: `access-until`, with the moment,
  or with none when it is removed.

**Until then,** nothing changes. Their card shows **Until 3 Dec, 18:00**, in
their own time.

**At that moment:**

- Their sessions through the account end, with the reason `access-ended`.
  The page says **Your access to this server ended at the time an
  administrator set** (close code 4016).
- Nothing new opens. Every check compares the moment with the gateway's
  clock.
- The gateway takes them off the account and records `access-expired`, with
  no administrator. The account then lists only who has access now, and
  Activity says when it ended and who set it earlier.

If that removal cannot be written, nothing opens anyway: the moment alone
refuses. The removal is tried again every minute.

### Sessions end within a second of their moment

Every change to servers already compares each open session with who may use
its account now: blocked, past their moment, or taken off. A moment, though,
comes with no change.

So whenever the accounts are read, the gateway also notes the earliest moment
set for anyone. Every second it compares the clock with that one moment.
Once it has come, it compares every open session, ends those past their
moment, and takes their people off. A session past its moment therefore ends
within a second, and a gateway with no moment set does nothing more than one
comparison each second, however many accounts and people it has.

### Your servers follows by itself

The page asks for its servers again:

- every 30 seconds while it is shown;
- when its tab comes back.

A server taken away disappears, a blocked one greys out, and a new one
appears, without a reload. A Connect refused because access changed says so
in plain words. Files follows the same way. Asking is not use: it never
renews the idle limit.

### Fewer words on Your servers

The page's lead says **Open one, and Keybash signs you in. Sessions and typed
commands are recorded.** People are still told that what they type is
recorded (ADR 0012).

## Tests

- **Blocking:** an administrator blocks and unblocks, with a fresh factor,
  recorded. The blocked person's sessions end with `blocked`. Grant, redeem
  and open are refused. The other accounts and other people stay.
- **End and block:** one transaction. Nothing changes when it cannot be
  recorded. Auditors and users are refused.
- **Until:** moments out of bounds are refused. Before the moment, nothing
  changes. At it:
  - sessions end with `access-ended`;
  - opening is refused;
  - the person is taken off, recorded with no actor;
  - with the store refusing the removal, nothing opens anyway, and the
    removal is retried.
- **Terms:** they go with the person when taken off or deleted. A term for
  someone not listed, two terms for one person, or a term with nothing set
  does not read, and stops a backup.
- **The store's own checks**, whatever the page sends:
  - it refuses a moment out of bounds;
  - it takes nobody off before their moment, or after it moved;
  - a block written to the store alone, before the gateway reads it again,
    already refuses opening.
- **Size:** the largest account the rules allow, with every person listed and
  a term for each, is written and read back whole. A stored term that does
  not belong is refused when read and stops a backup's check.
- **Two ends:** the expirer waits for the earlier one. Forty people sharing
  one end are taken off 32 in the first second and the rest in the next.
- **Sabotage:** each check above is broken on purpose, both ways (too loose
  and too strict), and its test must fail on its own assertion.
- **The person's page:** a blocked card, an end time, and the card going when
  access ends, without a reload (browser).

## Limits

- **An older Keybash refuses a database holding a term.** Records refuse
  unknown fields. Going back to an earlier version after a block or an end
  date was set needs the database copy taken before (`upgrade.sh` keeps one).
- **The gateway's clock decides.** A wrong server clock moves every end.
- **Per account.** A block or an end is set on each account a person is on.
  Folders of servers, later, may set them for many at once.
- **Unblocking does not reopen anything.** The person connects again
  themselves.
- **An account record is at most 96 KiB, written and read** (64 KiB before ADR
  0018). The largest the rules allow is about 85 KiB: the longest password, every
  person listed with a term, every server linked and every approver named. Nothing larger is ever stored, so no record is written
  that every later read would refuse.
- **The expirer takes 32 people off a second.** Each removal is its own
  written transaction while the gateway's lock is held. The access of the
  rest ended at the moment all the same; only their removal from the list
  waits a second or more.

## Update, 2026-12-03: an open session shows its end

The maintainer asked whether a person can see, inside an open terminal or
desktop, how long their access lasts, rather than only on the card they
opened it from.

- **The pill.** The bar of a terminal, of a desktop and of Files shows a
  clock once the person's access to that account has an end:
  - more than an hour away, in the bar's quiet colour: **Until 18:00**
    today, or the day alone otherwise, **Until Thu 3 Dec** (with the year
    when it is not this one), so the bar stays short;
  - within the hour: **Ends in 23 min**, in amber, like the card;
  - in the last minute: **Ends in 42 s**, counting each second.

  Its title gives the whole moment. Nothing shows when there is no end.
- **A narrow bar keeps the clock.** A session's bar already lets its least
  needed parts step out when they do not fit. The clock comes after the
  status word and the kind, in steps:
  1. Its words give way to the short form. Past the hour that is **18:00**
     or **3 Dec** beside the clock's face. Within the hour it is **23 min**
     alone, as its amber says what it is.
  2. Within the hour, a name left shorter than its few letters gives way to
     the minutes, as the tab's title still says it. Past the hour the name
     stays, and the clock keeps its face alone.
  3. Then the other of the two.
  4. Last, only when even the face has no room, the clock steps out and the
     name comes back as it was.

  Until then the words stay for screen readers and in its title. A desktop's
  bar at 320 pixels is the one place where it steps out; the notices still
  say both moments there. Files on a phone shows the face and the short
  form.
- **Said twice, once each.** The notice that floats over the session, read
  out by screen readers, says:
  - ten minutes before: **Your access to this server ends in 10 minutes, at
    18:00. Save your work.**; a session opened with less left says what is
    left;
  - in the last minute: **Your access to this server ends in under a
    minute.**

  In the last ten minutes the tab's title starts with what is left, **9 min
  left · …**, so a session in a tab behind others still says it.
- **An end changed while it is open is said:** **An administrator set an end
  to your access to this server: 18:00.**, **… moved the end of your access
  to this server to 18:30.** and **… removed the end of your access to this
  server.** A new end within ten minutes adds **Save your work.**
- **Where it comes from.** The page reads the list Your servers reads,
  `/api/access`, when it opens, every 30 seconds, and when its tab comes
  back. It keeps only its own account's moment. Asking is not use: it never
  renews the idle limit. Only the latest read asked counts: an answer that
  arrives after a newer read was asked is dropped, so it never brings back an
  end that the newer one replaced. The desktop's socket carries RDP alone (ADR 0008),
  so the gateway could not tell a desktop page by itself, and one way serves
  all three pages.
- **The gateway's clock counts.** The page takes the time from the Date of
  each answer, the middle of its whole second, and counts on from there with
  the browser's monotonic clock. A browser whose own clock is wrong still
  shows the gateway's count, within about a second. Until an answer brings a
  Date of HTTP's one form there is no clock; one without keeps the count of
  the last. The gateway still ends the session at its moment, whatever a page
  shows.
- **Nothing else changes:** no new route, field or record.

Limits:

- **The list is read whole**, at most 1 MiB and 4,096 rows. A person on more
  accounts than that sees no clock. Their end still holds.
- **A tab behind others** has its timers slowed by the browser. Its title
  may change up to a minute late there.
- **A full-screen desktop with its bar aside** still shows the notices over
  the remote. The pill waits on the bar.
- **Files says its words on the line under the toolbar.** Moving around
  keeps them, an operation's own word replaces them, and the page's ending
  clears them.

Tests:

- **The words and their moments, with a fixed clock:**
  - each span;
  - the two notices, each said once;
  - a change in each direction;
  - the title's lead;
  - a Date that is missing or malformed.
- **The browser:**
  - Files: an end set while it is open is said, and the pill shows the
    day, with the whole moment in its title;
  - moved to within ten minutes: said with **Save your work.**, amber, and
    the title's lead, and the word kept while moving to another folder; the
    last minute said once and counted by the second; removed: said, and the
    pill and the lead go; the page's ending clears the word;
  - every answer there an hour behind the browser's clock, so a page
    counting by the browser's clock would say the end had come;
  - a desktop waiting to start: its first answer, without a Date, names
    the tab but shows no clock and says nothing; with the next, an end four
    and a half minutes away is said once, with the pill and the title's
    lead, and both go when it ends;
  - a terminal with no end shows no clock;
  - the bar of a terminal and of a desktop keeps one line at every width
    with the longest pill, past the hour and within it; from 360 pixels up
    the clock keeps at least its face, and within the hour its minutes from
    400 pixels up; above 760 pixels the name keeps its letters. The clock is
    shown again before each width, as a terminal with no end hides it on
    its next read.
- **Sabotage:** each rule above is broken on purpose, and its test must fail
  on its own assertion.
