# 0019 — Access on request, and a second administrator

Date: 2026-12-06. Status: accepted, the maintainer's decision of the same
day, with the Approver role they proposed. It is the roadmap's "access
requests with approval" (approved on 27 November), and it answers the
question ADR 0005 and ADR 0018 left open: whether some changes should need a
second administrator. Part 1 (the Approver role, the account's lists, asking
and approving) is built and stays. Part 2 (Two administrators) was built and
then removed on 9 December 2026, the maintainer's decision, before any
release: see "Two administrators removed" at the end. Its sections stay as
the record of what was built. On 17 December 2026 the maintainer made
Requests simpler: see "Requests made simpler" at the end.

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

### What is approved

A request is always **one person, one account, for a time**: "Leyla asks
for `deploy`, which signs in on these three servers, for four hours,
because …". Approving it gives Leyla that account until the time runs out.
It opens nothing to anyone else: someone else who needs `deploy` asks for
themselves. A server is reached only through an account (ADR 0010), so a
request names the account, and the sheet lists the servers it reaches.

### A new role: Approver

The maintainer proposed on 6 December a role of its own for the people who
approve, beside User, Auditor and Administrator:

- **An approver is a user who may also approve.** Like a user, an approver
  is put on accounts, connects, and asks for access. On top of that, they
  answer requests on the **Requests** page.
- **Which requests:** by default, every request. An administrator can name
  an account's own approvers, chosen among the people with this role; then
  only those approvers answer that account's requests. A team lead thus
  approves for their team's servers, and nobody else's.
- **Administrators** may answer any request too: they could put the person
  on directly anyway.
- **Auditors** see the requests and answer none.
- Making someone an approver is a change of role on their page, as for the
  other roles: a factor proved within ten minutes, their sessions ended, and
  recorded.

### Two more lists on an account

An account already lists its **people**: who reaches its servers now. An
administrator can give it two more lists, on the account's page:

- **May ask:** people who may ask for access to it. They reach nothing until
  a request is approved. Users, approvers and administrators can be on it.
  Auditors cannot: they reach no server.
- **Approvers:** the approvers who answer this account's requests. When it
  is empty, every approver and administrator can.

It also gets a **longest time** a request may ask for: from 15 minutes to 7
days, and 4 hours unless set.

- **Limits:** 256 people on May ask, as on the people list, and 16
  approvers.
- Every change to these lists, like every change to servers, needs a factor
  proved within ten minutes and is recorded with the change in one
  transaction, one person per change: `may-ask-added`, `may-ask-removed`,
  `approver-added`, `approver-removed`, and `longest-changed`.
- Deleting a person takes them off both lists. A person whose role stops
  being Approver leaves every Approvers list, and their waiting requests go
  back to the other approvers.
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
- **While it waits,** the card says **Waiting**, with **Withdraw**
  (`request-withdrawn`).
- **Limits:** one open request per person and account; eight open requests
  per person; twenty sent per person in an hour.
- A request nobody answers expires after 24 hours (`request-expired`, with
  no actor).
- **When the server's clock was set back** behind the moment of a request
  (30 December 2026), it can still be withdrawn, denied, ended and closed;
  its entry then carries the request's own time. Only an approval is refused,
  in words of its own: its end would be counted from a time that is wrong.
- **Your servers follows by itself** (ADR 0016): within 30 seconds an
  approval brings **Connect** with its end, and a denial brings its reason.

### Approving

- **A Requests page** in the rail, for:
  - approvers and administrators, with a count of the requests they can
    answer;
  - auditors, read only.

  Each request shows who asks, the account, its servers (how many, and their
  names), for how long, why, and when it was asked.
- **One page for all of it** (added after Part 1, at the maintainer's ask):
  the Requests page also shows the access requests gave that is still
  running, with the time left, and, for administrators and auditors, each
  account's May ask, longest time and Approvers as one rule sentence
  ("carol may ask for kbtest on Desk and Side for up to 1 day, approved by
  any approver"). Administrators make a rule on one sheet and change each
  part by its word; an account's page shows the same sentence. This changes
  only the pages: a rule is those three settings of one account, as before,
  and each change is sent and recorded as before.
- **Approve** or **Deny**, with an optional reason the person is shown. Each
  needs a factor proved within ten minutes, and counts against the servers
  change limit.
- **Nobody approves their own request,** whatever their role. An approver's
  own request goes to the other approvers and the administrators. When
  nobody but the asker could approve it, the card says so in place of
  **Ask for access**, and the gateway refuses such a request.
- **Approving puts the person on the account until** the moment of approval
  plus the time asked. The time starts at approval, not at the ask. One
  transaction records `request-approved` (the approver, the person, the
  account, the end) and the `access-until`.
- **From there it is ADR 0016:** at that moment the person's sessions through
  the account end, they are taken off, and `access-expired` is recorded.
  They stay on May ask, so they can ask again.
- **Checked again when approved:** the person still exists, can sign in, is
  still on May ask and not on the account, and the account still exists. If
  not, the answer is refused and the request closes: `request-expired`
  with the reason `lapsed`, and Requests says it no longer applied.
- **Ending early:** administrators have Take off, Block and End and block,
  as today. An approver can **End now** on a request they approved: it
  takes the person off and ends their sessions through it, recorded as
  `request-ended`.

### Administrators can still put people on directly

Standing access stays. An administrator puts someone on an account, with or
without an end, as today. May ask is for people who should have no standing
access. With **Two administrators** on, putting someone on waits for a
second administrator (below).

### May ask is the only way in for its people

*Added on 8 December 2026, after a live test. Replaced on 9 December 2026 by
"Needs approval: a mark on the people of an account", below.* An administrator
put a person on an account directly, then named them on its May ask. The person kept
connecting without asking, while the rule's sheet said they reached nothing
until a request was approved. One person is now on one side of the line for
each account: someone on May ask reaches it only through a request approved
for it, until that request's end.

- **Refused (409), changing and recording nothing:**
  - putting someone on May ask on the account directly;
  - giving that access a later end or none;
  - unblocking them there with no end;
  - putting someone who is on the account on May ask.
- **Still allowed:** blocking, an earlier end, Take off, and taking someone
  off May ask. Nothing that takes access away is refused.
- **Checked again on approval.** With Two administrators on, a waiting change
  is checked again when it is approved. One the other side has made
  impossible meanwhile closes as `lapsed`.
- **Older access stays visible.** A store from before this rule, or a backup
  of then, can still hold someone on both sides. The account's rule, on
  Requests and on its page, says so in one line ("carol also reaches kbtest
  without asking"), with Take off. Nothing takes that access away by itself.
  An administrator decides.
- **The pages keep the two apart:**
  - Who signs in does not offer someone who may ask.
  - Who may ask does not offer someone on the account.
  - Give access does not offer an account its person may ask for.
  - The access sheet of someone who may ask offers an earlier end only.

### Needs approval: a mark on the people of an account

*Added on 9 December 2026, after the maintainer's live test of Part 1.* Two
lists for one account, who is on it and who may ask, read as two kinds of
access. Moving someone from one to the other took their access away and gave
it back. Larger access managers work the other way round: a person is first
given the account, and a rule then says how they connect. The maintainer
chose that way. It replaces the May ask list and the section above.

- **Who signs in comes first.** Only someone on an account can need approval
  for it. Each person on it either **connects directly** or **needs
  approval**. May ask becomes this mark on the people already there.
- **Approval opens a time, not a place.** Approving a request lets the person
  connect from the approval until the time asked has passed, or until their
  own end on the account if that comes first. Then their sessions through it
  end and `approved-time-ended` is recorded. They stay on the account, and
  its card says **Ask for access** again. **End now** closes the time the same
  way. Approving never puts anyone on an account, and the end of an approved
  time never takes anyone off.
- **One check decides access:** on the account, not blocked, not past their
  end, and, for someone who needs approval, within an approved time. Every
  way in asks it: Your servers, opening a session, Files, and the check that
  ends sessions every second.
- **Putting someone on** says how they connect. On an account where anyone
  needs approval, the sheets choose **Needs approval** unless the
  administrator changes it. Both wait while Two administrators is on:
  connecting directly gives access, and needing approval lets one
  administrator approve the person's request alone. Putting someone on who
  needs approval is recorded as `may-ask-added`, as before.
- **Changing how someone connects:**
  - **To Needs approval** takes access away. It never waits, ends their open
    sessions through the account at once, and is recorded as
    `approval-required`. The sheets ask first when that person connects
    directly now; Cancel leaves them as they are.
  - **To Connects directly** gives access. It waits while Two administrators
    is on, and is recorded as `approval-lifted`. The sheets warn first,
    naming who will connect without asking.
  - **Deleting a rule** makes everyone on it connect directly, each change on
    its own. They stay on the account, so the sheet warns and names them. To
    keep them out, take them off instead.
- **Take off** removes the person and their mark together. **Block** keeps
  both, and also closes an approved time that is still running, so
  unblocking never brings an approval back by itself.
- **The rule's sheet** lists everyone on the account, including those who
  connect directly. People not on it are not listed: the sheet says to put
  them on first, on Who signs in, where Needs approval can be chosen.
- **Earlier records** keep May ask under its old name. Reading one converts
  it, and writing the account stores the new form:
  - each person on May ask is on the account and needs approval;
  - an end such a person had on the account becomes their approved time,
    since only a request, or an earlier end, could set it;
  - someone on both lists, the standing access the section above showed,
    now needs approval, and their direct access stops.

  Backups convert the same way when restored.
- **Gone:** the refusals of the section above, since there are no two sides
  to keep apart; the line about standing access; the May ask API, replaced by
  `approval-require` and `approval-lift` on an account. On the pages, "May
  ask" becomes "Needs approval".
- **Limits:** 256 people on an account, as before. Needing approval is a
  mark on them, so it has no limit of its own.
- **Not in this decision:** an approval that lets someone connect directly
  until the rule is deleted; approval for only some people's requests;
  groups from a directory carrying the mark (a later Business feature).
- **Tests,** with sabotage both ways: someone who needs approval and has no
  approved time is refused at every way in, and connects within one; the end
  of an approved time ends their sessions within a second and leaves them on
  the account; End now and Block close the time; the conversion of earlier
  records; each change of mark, what waits and what does not.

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
  - putting an account on more servers while anyone is on it or may ask for
    it (added 8 December 2026, see below);
  - making someone an approver, since approvers give access;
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
  Putting an account that nobody is on, and nobody may ask for, on more
  servers does not wait: it gives nobody access.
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
  (`INSTALL.md`) recovers one, or the host turns the setting off. Either
  needs root on the gateway's server, beyond what any web account reaches,
  and is recorded at once.

### Two administrators, as built

Building Part 2 settled these details, within the decision above:

- **The answer to a change that waits** is 202 with the waiting change's ID,
  and nothing changes. A sheet that sends several changes sends each on its
  own, so each waits or is made on its own.
- **A new account's people.** With the setting on, an account is made with
  nobody on it (the API refuses people in the same request, 409), and each
  person is then put on, each waiting on their own. Making the account gives
  nobody access.
- **Unblocking a person** on People waits, as unblocking on an account does:
  it gives their sign-in back.
- **The code of an approved invite, or of Reset access → Both,** goes to the
  administrator who approves, shown once, as for an invite of their own. The
  one who asked never sees it.
- **Who may approve.** Any active administrator but the one who asked, so two
  administrators always agree. That includes the administrator a change is
  about: an administrator still never changes their own Keybash account
  alone, and approving one asked by another only gives up their own say
  (being blocked, deleted or demoted) or hands their account back to them
  (Both).
- **Approving** runs the store function that would have made it, in one
  transaction that takes the waiting record, and rolls back if what it made
  is not exactly the change kept. The administrator who asked must still be
  an active administrator. A change refused then closes, recorded as
  `change-expired` with the reason `lapsed`; a server that does not answer
  leaves it waiting.
- **A setting that cannot be read** counts as on, so a damaged record never
  lets changes through alone.
- **The host's way off** is its own command, `keybash two-admins-off`, run
  like `account-recover` with the gateway stopped. Activity records it at once
  as `console-two-admins-off`. Changes still waiting stay until answered or
  expired.
- **Activity** gains `two-admins-on` and `two-admins-off`, and the four
  change entries. An approved change carries `asked`, the name of the
  administrator who asked for it.
- **Requests** shows the changes for administrators and auditors, also on an
  installation without servers. The rail's count adds the changes the viewer
  may approve.
- **Putting an account on more servers** (added 8 December 2026). This first
  did not wait, because nobody is given an account they were not on. But
  everyone on the account, and everyone who may ask for it, then reaches a
  server they did not reach before, which is access. So it waits while
  anyone is on the account or on its May ask:
  - A password account still needs its password typed again. It is
    compared when the change is asked, and never kept.
  - The waiting change keeps the servers and the generation of the
    account's secret. Approving carries no password; if the password or
    key changed meanwhile, the change closes as `lapsed` and is asked again
    with the new one.
  - Once asked, it is made as asked on approval, even if nobody reaches the
    account by then.
  - Activity records `change-asked` with how many servers it adds, and on
    approval one `account-put-on` for each server, naming who asked.

### What a request shows, and to whom

- A person on May ask sees the account's servers as if they were on it:
  names and kinds, not who else is on it.
- An approver sees, for each request they can answer, the account's name
  and its servers. They see no secret and no other account, and approving
  reaches no server for them: they connect only through the accounts they
  are on themselves.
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
- Alerts outside Keybash when a request waits: ADR 0024 added them.
- A request for only some of an account's servers.
- Approving from outside Keybash, by mail or chat.

## Tests

Following `ENGINEERING.md`, with sabotage both ways:

- **The Approver role:** given and taken like the other roles; an approver
  connects like a user; taking the role away takes them off every Approvers
  list.
- **The lists:** set only by administrators, with a fresh factor, within the
  limits, recorded; auditors refused on May ask, and anyone but an approver
  refused on Approvers.
- **Asking:** success; refused when not on May ask, already on the account,
  blocked on it, over each limit, with a bad time or reason; withdrawn; the
  24-hour expiry.
- **Approving:**
  - success puts the person on with the right end;
  - their own request is refused to everyone, through the page and the API;
  - out-of-date requests are refused;
  - users and auditors are refused (403), and so is an approver not named
    on an account that names its own;
  - a fresh factor is needed;
  - the end comes through ADR 0016;
  - **End now** by the approver.
- **Two administrators** (removed on 9 December 2026, with its tests):
  - it cannot be turned on with one administrator;
  - each kind of change waits, and its own administrator cannot approve it;
  - an approved change is checked again and refused when out of date;
  - an identity move reads the server again;
  - nothing that takes access away waits;
  - turning it off waits; the host recovery turns it off and is recorded.
- No secret in any request, page or journal line.
- **The browser:** Ask for access, Waiting, Withdraw, then
  Connect after approval; Requests with Approve and Deny; the account's three
  lists; Two administrators and a waiting change.

## Limits

- An approver gives access to servers they may not reach themselves. That
  is the point: a team lead approves without being an administrator.
  Administrators choose who has the role, and may narrow each account to its
  own approvers. An account that names none can be approved by every
  approver.
- One administrator alone can put themselves on any account, lift their own
  Needs approval, and move a server to a different identity (ADR 0005, ADR
  0018). Nothing stops it in the free edition; Activity records each, and
  auditors read it. In the Business edition a superadmin oversees
  administrators (ADR 0020).
- An administrator who needs approval connects only for a time approved,
  like anyone, and never approves their own request.
- The reason is typed by people and kept as typed (shown escaped). Someone
  could still type a secret there despite the warning.
- Where no alert channel is set up (ADR 0024), a request is answered only as
  fast as an approver opens Keybash.

## Build order

1. **Part 1:** the Approver role; May ask, Approvers and the longest time;
   asking and approving: the store, the API and the pages.
2. **Part 2:** Two administrators (built, then removed on 9 December 2026).

Each is its own pull request with its tests and sabotage.

## Two administrators removed (9 December 2026)

The maintainer removed Two administrators before any release. It made
Keybash harder to use than the protection was worth: one setting changed
what a dozen sheets did and said, Requests held a second queue, turning it
off waited too, and a console command was needed for when the other
administrators had gone. When one of two administrators leaves, the one who
stays could do nothing until that command was run. Security comes first, and
ease of use right after it; this cost too much of the second.

- **What changes:** every change an administrator makes happens at once
  again, as before Part 2, and is recorded in Activity. Nothing waits on
  Requests, and no sheet asks another administrator.
- **Needs approval is the same for everyone.** An administrator marked Needs
  approval connects only for a time approved, like anyone, and lifting the
  mark lets them connect directly again. The sheets carry no note about
  administrators.
- **Oversight:** auditors read Activity, which records every administrator's
  change. In the Business edition a superadmin, one person who signs in with
  a password and a phone code, manages administrators and sees what they do
  (ADR 0020; ADR 0023 will say how). Personal and Team have none.
- **Data from before:** the setting and any change still waiting are erased
  when the database opens, and a restore drops them from an earlier backup.
  `keybash two-admins-off` is gone. Activity entries from before still read.

## Requests made simpler (17 December 2026)

The maintainer looked at approval in use and asked two questions. Why is the
same rule shown in three places? Why does Requests keep answered requests
for 30 days? The answer was that it should not. Requests is for what needs
someone now, and Activity is the record. One rule had two words for it,
"On request" and "needs approval", and a section of its own on the
account's page that repeated the marks on that page's people.

- **Requests shows only what is open:** the requests waiting for an answer,
  the access approved requests are giving now, and, for administrators and
  auditors, the rules. The Answered list is gone. An answered, withdrawn,
  expired or ended request leaves the page, and `GET /api/requests` no
  longer sends it, nor a denial's reason or who ended an access. Activity
  keeps every request and its answer as long as its other entries, a year at
  most, in its Requests tab, and Requests links there for those who read Activity.
- **Approvers still do not read Activity.** It shows people, servers and
  command lines, which approving does not need. An approver sees what waits
  for them and the access they gave that is still running. What they
  answered before is with the administrators and auditors.
- **The asker's last answer stays** on their own card on Your servers, as
  before. The store still keeps a settled request for 30 days for that card
  and for the limits on asking, and never shows it on Requests.
- **One word:** "Needs approval", on Accounts, on Your servers and on an
  account's page. "On request" is gone from the pages.
- **The rule joins the people it is about.** An account's page no longer has
  an On request section. The rule's other two settings, the longest time
  and who approves, are one line at the foot of the People card, under the
  marks they explain. An administrator changes each in place, or deletes the
  rule. With no rule, the line says everyone there connects directly and
  offers Require approval.
- **Activity's groups become tabs:** Everything, Sign-ins, Connections,
  Requests, People, Servers and Keybash. Three of them hold several groups,
  and offer each as a second row:
  - Sign-ins: signing in and out, and passwords, codes and passkeys;
  - Connections: sessions, command lines and files;
  - Keybash: the console and the record, updates, backups and alerts.

  The API takes the three as `signing`, `connections` and `keybash`, beside
  the twelve groups it took before. Every kind of entry is still in exactly
  one group, so no tab hides one.
- **Plainer headings:** an account's page says Servers, People and Settings;
  a server's page says Accounts and Settings; a person's page says Accounts.
- **Tests,** with sabotage both ways: the list sends no settled request to
  anyone, and still sends a waiting one and a running one to everyone who
  saw them before; the three tabs read their groups and nothing else; an
  unknown tab is refused.
