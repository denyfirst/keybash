# 0019 — Access on request, and a second administrator

Date: 2026-12-06. Status: proposed, for the maintainer to read before any
code. It is the roadmap's "access requests with approval" (approved on 27
November), and it answers the question ADR 0005 and ADR 0018 left open:
whether some changes should need a second administrator.

## Context

Today all access is given by an administrator. They put a person on an
account (ADR 0010, ADR 0018), with or without an end (ADR 0016), and nobody
else sees or agrees to it first. What is missing:

- **Asking.** Someone who needs a server for an hour cannot ask in Keybash.
  They write to an administrator elsewhere, who puts them on and must
  remember to set an end or take them off.
- **Someone else agreeing.** Access to an important server is often given
  only when a second person agrees: a team lead for their team's servers, or
  another administrator. Keybash has no place for that person.
- **One administrator alone.** With their phone code, an administrator
  account can put itself on any account and connect (ADR 0005). It can also
  move a server to a different identity, a host it controls, and receive the
  passwords sent through that server's password accounts (ADR 0005, ADR
  0018). If that account is compromised, nothing stops either.

## Decision

### Two more lists on an account

An account already lists its **people**: who reaches its servers now. An
administrator can give it two more lists, on the account's page:

- **May ask:** people who may ask for access to it. They reach nothing until
  a request is approved. Users and administrators can be on it. Auditors
  cannot: they reach no server.
- **Approvers:** people who may approve those requests. Users and
  administrators can be approvers; auditors cannot, since they change
  nothing. An account with no approvers sends its requests to the
  administrators.

It also gets a **longest time** a request may ask for: from 15 minutes to 7
days, and 4 hours unless set.

- **Limits:** 256 people on May ask, as on the people list, and 16
  approvers.
- Every change to these lists, like every change to servers, needs a factor
  proved within ten minutes and is recorded with the change in one
  transaction: `may-ask-changed`, `approvers-changed`, `longest-changed`.
- Deleting a person takes them off both lists.
- On **Accounts**, a row says **On request** when anyone may ask for it.

### Asking

- A person on an account's May ask, and not on its people, sees its servers
  on **Your servers** with **Ask for access** instead of **Connect**. The
  card says how many servers the account reaches.
- **The sheet asks:**
  - **For how long:** 15 minutes, 1 hour, 4 hours, 8 hours, 1 day or 7 days,
    up to the account's longest time.
  - **Why:** a few words, which the approvers read and Activity keeps. One
    line, 3 to 200 characters, no control characters. The sheet says not to
    type passwords there.
- **Sending gives nothing,** so it needs no fresh factor. It is recorded:
  `access-requested`, with the account, the time asked and the reason.
- **While it waits,** the card says **Waiting for approval**, with
  **Withdraw** (`request-withdrawn`).
- **Limits:** one open request per person and account; eight open requests
  per person; twenty sent per person in an hour.
- A request nobody answers expires after 24 hours (`request-expired`, with
  no actor).
- **Your servers follows by itself** (ADR 0016): within 30 seconds an
  approval brings **Connect** with its end, and a denial brings its reason.

### Approving

- **A Requests page** in the rail, for:
  - approvers of any account and administrators, with a count of the requests
    they can answer;
  - auditors, read only.

  Each request shows who asks, the account, its servers (how many, and their
  names), for how long, why, and when it was asked.
- **Approve** or **Deny**, with an optional reason the person is shown. Each
  needs a factor proved within ten minutes, and counts against the servers
  change limit.
- **Nobody approves their own request,** whatever their role. When nobody but
  the asker could approve it, the sheet says so before it is sent, and the
  request cannot be made.
- **Approving puts the person on the account until** the moment of approval
  plus the time asked. The time starts at approval, not at the ask. One
  transaction records `request-approved` (the approver, the person, the
  account, the end) and the `access-until`.
- **From there it is ADR 0016:** at that moment the person's sessions through
  the account end, they are taken off, and `access-expired` is recorded.
  They stay on May ask, so they can ask again.
- **Checked again when approved:** the person still exists, can sign in, is
  still on May ask and not on the account, and the account still exists. If
  not, the request closes with **This request no longer applies**.
- **Ending early:** administrators have Take off, Block and End and block,
  as today. An approver who is not an administrator can **End now** on a
  request they approved: it takes the person off and ends their sessions
  through it, recorded as `request-ended`.

### Administrators can still put people on directly

Standing access stays. An administrator puts someone on an account, with or
without an end, as today. May ask is for people who should have no standing
access. With **Two administrators** on, putting someone on waits for a
second administrator (below).

### Two administrators

On **Installation**, an administrator can turn on **Two administrators**.
It is off unless turned on, so a lab or a team of one keeps working as
today.

- **Turning it on** needs a factor proved within ten minutes and at least
  two administrators who can sign in (not blocked, with a phone set up). It
  is recorded.
- **While it is on,** a change by an administrator that **gives access or
  trust** waits until **another** administrator approves it:
  - putting anyone on an account, oneself included; unblocking; a later end
    or no end; adding to May ask or Approvers; a longer longest time;
  - moving a server to a different identity (ADR 0005);
  - making someone an administrator, by invite or by role; blocking,
    demoting or deleting an administrator, so that no administrator can
    remove the other's say alone;
  - **Reset access → Both** for anyone, since its new invite code hands the
    account to whoever holds it;
  - turning Two administrators off.
- **What takes access away never waits:** Take off, Block, End, End and
  block, an earlier end, taking someone off May ask or Approvers, removing
  an account or a server. In an incident one administrator still acts alone,
  at once.
- **Everything else** is as today: adding servers, folders, names and
  pictures, accounts, new passwords and keys, backups, the other resets.
  Putting an account on more servers does not wait: its people reach those
  servers too, but nobody is given an account they were not on, and a
  password goes onto a new server only when typed again (ADR 0018).
- **How it waits:**
  - The sheet says **Another administrator must approve this**, and its
    button is **Ask another administrator**.
  - The change is kept as waiting, sealed like every record, as exactly what
    it changes: one of the kinds above, not a stored request. For an identity
    move, it keeps the fingerprint the gateway read and the administrator
    compared.
  - It shows on Requests for the other administrators, with before and
    after. Approving needs a factor proved within ten minutes. The
    administrator who asked cannot approve it.
  - **On approval it is made as if made then,** with every usual check. If
    anything it depends on changed meanwhile (the account, the person, the
    server), it is refused and must be asked again. An identity move reads
    the server again, and goes ahead only if it still shows the compared
    identity.
  - Waiting changes expire after 24 hours. The administrator who asked can
    withdraw one. At most 32 wait at a time.
  - Activity records `change-asked`, `change-denied`, `change-withdrawn` and
    `change-expired`. An approved change is recorded as itself, naming both
    administrators.
- **If no second administrator can sign in,** the host's account recovery
  (`INSTALL.md`) recovers one. It needs root on the gateway's server, beyond
  what any web account reaches. It is also the way to turn the setting off
  then, and that is recorded at the next start.

### What a request shows, and to whom

- A person on May ask sees the account's servers as if they were on it:
  names and kinds, not who else is on it.
- An approver who is a user sees, for each request they can answer, the
  account's name and its servers. They see no secret, no other account, and
  reach no server through approving.
- Auditors see all requests and waiting changes, as they see Activity.

### Records

- Requests are kept in their own sealed bucket, one record each: a 128-bit
  random ID, the account, the person, the time asked, the reason, when, the
  state (waiting, approved, denied, withdrawn, expired, ended), who answered,
  when, and the denial's reason. An answered request leaves after 30 days;
  Activity keeps it.
- Waiting changes have their own sealed bucket, typed by kind.
- The account record gains May ask, Approvers and the longest time.
- Backups carry all of them, and a restore reads them like every record. An
  older Keybash refuses a database that holds them, so going back needs the
  backup taken before the upgrade.

### Not in this decision

- More than one approval for one request.
- Asking for an account one is not on May ask for.
- Alerts outside Keybash when a request waits: the next roadmap item adds
  them.
- A request for only some of an account's servers.
- Approving from outside Keybash, by mail or chat.

## Tests

Following `ENGINEERING.md`, with sabotage both ways:

- **The lists:** set only by administrators, with a fresh factor, within the
  limits, recorded; auditors refused as May ask or Approvers.
- **Asking:** success; refused when not on May ask, already on the account,
  blocked on it, over each limit, with a bad time or reason; withdrawn; the
  24-hour expiry.
- **Approving:**
  - success puts the person on with the right end;
  - their own request is refused to everyone, through the page and the API;
  - out-of-date requests are refused;
  - users who are not approvers and auditors are refused (403);
  - a fresh factor is needed;
  - the end comes through ADR 0016;
  - **End now** by the approver.
- **Two administrators:**
  - it cannot be turned on with one administrator;
  - each kind of change waits, and its own administrator cannot approve it;
  - an approved change is checked again and refused when out of date;
  - an identity move reads the server again;
  - nothing that takes access away waits;
  - turning it off waits; the host recovery turns it off and is recorded.
- No secret in any request, page or journal line.
- **The browser:** Ask for access, Waiting for approval, Withdraw, then
  Connect after approval; Requests with Approve and Deny; the account's three
  lists; Two administrators and a waiting change.

## Limits

- An approver who is a user gives access to servers they may not reach
  themselves. That is the point: a team lead approves without being an
  administrator. Administrators choose who approves.
- Two administrators protects against one compromised administrator account,
  not two, and not against root on the gateway's server.
- With Two administrators off, one administrator can still put themselves on
  any account and move a server to a different identity (ADR 0005, ADR 0018).
  This setting is how to close that.
- The reason is typed by people and kept as typed (shown escaped). Someone
  could still type a secret there despite the warning.
- Until alerts exist, a request is answered only as fast as an approver
  opens Keybash.

## Build order

1. **Part 1:** May ask, Approvers and the longest time, asking and approving:
   the store, the API and the pages.
2. **Part 2:** Two administrators.

Each is its own pull request with its tests and sabotage.
