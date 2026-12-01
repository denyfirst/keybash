# 0014 — Live sessions: who is connected now, and ending a session

Date: 2026-11-30. Status: accepted. The maintainer approved the privileged-
access roadmap on 27 November, and on 29 November asked for every feature to
be finished before production, in the order this work proposes. Live
sessions come third, after the activity record (ADR 0012) and versions
(ADR 0013).

## Context

Keybash already knows every session that is open. Each is a lease (ADR 0010)
that was redeemed, whose start is in the activity record (ADR 0012), and
whose context ends it. What is missing:

- **Seeing them.** An administrator can only piece open sessions together
  from Activity: a `session-started` with no `session-ended` yet.
- **Ending one.** Today a session ends when its person signs out, idles or
  reaches the sign-in's limit, or when an administrator changes the server,
  the account or the person's access. There is no way to end one session and
  change nothing else. In an incident ("who is on the database server right
  now, and why?") that is the first thing an administrator reaches for.

## Decision

### What a live session is

A terminal, desktop or Files session whose start is recorded and which has
not ended. A lease that was issued but not yet opened (one use, 30 seconds)
is not one: nothing is connected yet.

When its start is recorded, the session is given an ID of its own: 128
random bits. The page names a session only by it. The lease's token, and
anything made from it, never leave the gateway.

### Who sees them

Administrators and auditors: `GET /api/sessions`. Auditors already read all
of it in Activity, so the list shows them nothing new. Users are refused (403).

Each row says:

- the person, by their current name;
- the server and the account;
- what is open: a terminal, a desktop, or Files with what it allows;
- where the person signed in from, as Activity shows it;
- when it started.

Never a credential, a command line, a file name or a screen.

### Ending one

Administrators only: `POST /api/sessions/{id}/end`.

- **A factor proved within ten minutes,** like every change to people and
  servers. Without one the answer is 428, and the page asks for a code.
- **Limited** like those changes: 20 a minute for each administrator.
- **Recorded first.** A `session-stopped` entry names the administrator, the
  person, the server, the account and the kind of session. Only once it is
  written does the session end. If it cannot be written, the answer is 503
  and the session goes on. This follows ADR 0012's rule that a change and its
  entry stand or fall together.
- **The session ends with its own reason,** `admin-ended`. The person's
  terminal, desktop or Files page says "An administrator ended this
  session". The session's own `session-ended` entry gives that reason.
- **404** when the session already ended, or never existed.

Ending a session does not take anything away. The person can open it again,
so the dialog says how to keep them out: take them off the account, or block
them. Both already exist, are recorded, and end the session too.

### The page

**Sessions** in the menu, for administrators and auditors (`/sessions`):

- one row per open session, newest first;
- **End** on each row, for administrators;
- the page asks again every five seconds while it is shown and its tab is
  visible, and not while a sheet is open over it. Asking is not use (a `GET`
  never renews the idle limit), so a page left open keeps nobody signed in.

### Memory only

The list is what the running gateway holds, as sessions themselves are. A
restart ends every session anyway (ADR 0010), so nothing is kept or
restored.

## Tests

- Only administrators and auditors list sessions. A user is refused.
- A session is listed only once its start is recorded, and leaves the list
  when it ends. A lease that was issued and not opened is not listed.
- The list names a session only by its own ID, never by its lease. It
  carries no secret.
- Only an administrator ends a session, and only with a fresh factor. An
  auditor is refused, and so is an administrator without the factor.
- The `session-stopped` entry is written before the session ends. If the
  record cannot be written, nothing ends. The ended session's own entry says
  `admin-ended`.
- Ending one session leaves the person's other sessions and sign-in alone.
- Asking for the list does not keep the asker signed in past the idle limit.
- Every page shows `admin-ended` in words: terminal, desktop (close code 4014)
  and Files.
- In the browser, an administrator sees the session, ends it, and the person's
  page says why.

## Limits

- **Ending is not blocking.** Taking someone off an account, or blocking
  them, is what keeps them out.
- **The page polls.** A session can be over for up to five seconds before
  its row goes. Ending it then gives 404, and the page says it had already
  ended.
- **One gateway.** Keybash runs one gateway process, and the list is that
  process's.
