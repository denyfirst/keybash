# 0018 — Accounts across servers

Date: 2026-12-04. Status: accepted, the maintainer's decision of the same
day. It changes ADR 0010's "one sign-in on one server". The rest of ADR
0010 stays: nobody brings their own credential, nobody is shown a secret, and
a person reaches a server only through an account that lists them.

## Context

After testing Edit server (ADR 0005), the maintainer asked on 4 December:
- **The same account on many servers.** Say 50 servers share one account.
  Must an administrator open each server to change its password, or to put
  someone on it? Today they must: an account belongs to one server, so the
  same `deploy` is 50 accounts, each set up and changed on its own.
- **Key to password and back.** On a Linux server a key account has no way to
  become a password account, or the other way round.
- **Active Directory later.** How will a domain account, one password on many
  Windows servers, fit?

The maintainer's own sketch:
- an Accounts section where an account is made;
- the servers and the people chosen for it there;
- every key and password managed there, and shown on the servers;
- the server keeping its own name and address.

## Decision

### What belongs where

- **A server** is where something is and what it is: its name, address and
  port, identity, folder, picture and file transfer. It is edited on its own
  page (Edit server).
- **An account** is who signs in, as which name, and with what: its name on
  the servers, a key or a password, the servers it is on, and the people who
  use it, with their blocks and end dates (ADR 0016). It is edited on its own
  page.
- **One editor, two doors.** The server's page shows the accounts on it, and
  each account's **Edit** opens the account's page. There is no second editor
  for the same thing, so it cannot drift.

### An account is on one or more servers

- An account holds:
  - its name, as typed on the servers, for example `deploy`, `Administrator`
    or later `CORP\admin`;
  - one secret: a key made by Keybash (SSH servers only) or a password an
    administrator typed (SSH and Windows desktops);
  - the servers it is on, at least one;
  - its people and their terms.
- **Access is per account.** A person on an account reaches every server it
  is on, and nothing else. The sheets say how many servers a change reaches,
  for example "Put Leyla on deploy: 50 servers".
- To give someone only some of those servers, those servers get an account of
  their own. Take the account off them and make a second one there; a server
  holds one account of a name. Narrowing one person on an account, for
  example to one folder, is left for later. It would be a term like ADR
  0016's.
- **The limits stay:** 16 accounts on a server, their names different
  ignoring case; 2048 accounts in all; 256 people on one. An account is on at
  most 256 servers, the installation's limit. Its record grows by that list,
  and its size cap grows to match.
- **One key per account, not one per server.** One key per server was
  proposed in the 4 December discussion. It protects nothing more:
  - every private key is sealed in the same store and never leaves the
    gateway, so whatever exposes one key exposes them all;
  - a server sees only the public line and signatures bound to one session.

  One key means one line to put on every server, by hand or by a
  configuration tool, instead of 50 different lines. Replacing the key works
  as today: a new key waits beside the current one, its line goes on the
  servers, and **Switch** moves every server to it at once. The page shows on
  how many servers the current key has opened a session.
- **One password per account.** Servers whose passwords differ are separate
  accounts with the same name; each row says which servers it is on.
- **Changing the kind.** A key account becomes a password account by typing
  the password: it applies at once, and the key is destroyed. A password
  account on SSH servers only becomes a key account in two steps, as when a
  key is replaced: the new key waits, the password stays in use until
  **Switch**, and is then forgotten. As with any new secret, nothing open
  ends.

### Putting an account on another server

- An administrator puts an existing account on a server from either door:
  **Add servers** on the account's page (servers, or a whole folder), or
  **Add account → One you have** on the server's page.
- **A key account** goes on at once. Its line must then be put on that server.
  The key itself never leaves, so a server added this way learns nothing it
  could use elsewhere.
- **A password account goes on only with its password typed again.** Keybash
  compares it with the one it holds and stores nothing new. Without this, a
  compromised administrator account could add a host it controls as a server,
  put a shared password account on it, connect, and read the password in
  plain text. Typing it again proves the administrator already knows it.
  Wrong guesses are limited (five per account and hour) and recorded, so the
  comparison cannot be used to guess it.
- **What cannot go on:** a key account on a desktop; an account on a server
  that already has an account of that name, ignoring case, or already has 16.

### Taking an account off a server, and removing it

- **Taking it off one server** ends the sessions through it on that server.
  For a key account, the page says to delete its line from that server. Only
  Keybash holds the key, but a line left there would still accept it.
- **Removing the account** ends its sessions on every server. Its key is
  destroyed and its password forgotten.
- **Removing a server** takes every account off it. An account left on no
  server is removed with it, as today.

### Pages

- **Accounts** (administrators; auditors read only), in the rail after
  Servers:
  - one row per account: kind, name, where (the server, its folder, or
    "50 servers"), people, and its state;
  - a find field past six rows, and **New account**.
  - The rail's personal **Account** becomes **Your account**, beside **Your
    servers**, so the two are never confused.
- **New account:**
  1. the name;
  2. key or password;
  3. the servers, or whole folders;
  4. the password, for a password account;
  5. the people.

  A key account then shows its one line, with the Linux and Windows commands.
- **An account's page:**
  - **Sign-in:** the key's line, **Replace key** and **Use a password
    instead**; or who set the password and when, **Change password** and
    **Use a key instead**.
  - **Servers:** each with its state there (ready; key not set up; identity
    changed), **Add servers** and **Take off**.
  - **People:** as today, with **Access…** for blocks and end dates.
  - **Remove account.**
- **A server's page:**
  - lists its accounts: name, kind, people, and the state on this server;
  - **Edit** opens the account's page;
  - **Take off this server**, or **Remove** when it is on this server only;
  - **Add account** offers **A new account** (the flow of today, so adding a
    server still leads straight to its first account) or **One you have**.
- **Your servers** shows one card per server and account, as today. A person
  on `deploy` sees 50 cards, grouped by folder.
- **A person's page** lists their accounts, each with where it is.
- **Activity** names the account in every account change, with the servers
  it reaches. Putting an account on a server or taking it off is its own line.

### Connecting

- Unchanged from ADR 0010. A lease is bound to the person, their sign-in, the
  account, the account's generation, the server, and that server's approval.
- When the lease is used, all of these are checked again, and the account
  must still be on that server.

### What happens to accounts now

- On its first start, this version turns each account into an account on that
  one server. It keeps the same ID, secret, people, terms and record of who
  set it. Nobody loses access, and no session needs anything new.
- A backup from an earlier version restores and is turned the same way in the
  restore itself.

### Domain accounts and Active Directory, later

- In this model a domain account is a password account named `CORP\name` or
  `name@corp.example`, on Windows desktops and on Linux servers joined to the
  domain. When its password changes in the directory, one **Change password**
  covers every server.
- For a desktop, Keybash passes the domain part in its own field (since 30
  December 2026; until then the whole of `CORP\ali` went as the name, and
  Windows refused it). A real NLA server takes such an account in CI. No Windows
  Server joined to a domain has been tried yet.
- A name no desktop can open with is refused when its account is put on one, and
  the page says why. Those are the names Windows itself does not take, and names
  with a letter such as `ß` or `ı`: the proof of the password is made with the
  name in capitals, and the proxy's sign-in library writes those capitals
  otherwise than Windows, so Windows would call the right password wrong.
- Two later decisions build on this one, each with its own ADR:
  - people signing in to Keybash with their directory account and groups,
    keeping Keybash's own second factor;
  - Keybash checking a domain account's password with the directory, and later
    changing it there itself.

### Not in this decision

- Changing passwords on the servers themselves (rotation).
- An SSH certificate authority, which would need no line per account at all.
- Approvals: ADR 0019, built since.
- The Servers list view, built since. Its rows and those of Accounts are the same
  design.

## Tests

Following `ENGINEERING.md`, with sabotage both ways:
- an account reaching exactly its servers: refused on a server it was taken
  off, between grant and redeem too;
- a password account put on another server only with its password typed
  again; wrong guesses limited and recorded, and nothing stored from them;
- a key account refused on a desktop, a name already on the server refused,
  and the limits;
- one key for every server, the waiting key, and **Switch** moving all of
  them;
- kind changes: key to password at once; password to key only through
  **Switch**; sessions left open; the old secret gone;
- taking off and removing, ending exactly the right sessions;
- removing a server, which removes only the accounts left on no server;
- the first-start conversion, keeping IDs, people, terms and secrets, and an
  earlier backup restoring through it;
- the largest record the rules allow reading back, and anything larger,
  malformed or listing a removed server refused on read;
- a user or an auditor refused every change, and a fresh factor needed for
  each;
- no secret in any response, page or journal line;
- the browser:
  - Accounts, New account and an account's page;
  - the server's page with both doors;
  - Your servers with one account on many servers.

## Limits

- An account on many servers makes one grant reach all of them. That is the
  point, so the sheets say how many, and Activity keeps it.
- One password on many servers is weaker than one per server. Keybash does
  not choose it for anyone: a new account starts on the server it was opened
  from, and a key is still the account kind marked safer.
- A compromised administrator account with its phone code can still put
  itself on any account and connect (ADR 0005). This decision adds no way for
  it to read a password it does not know. Moving a server to a different
  identity still is one (ADR 0005). The same proof, typing the password
  again, could close it; ADR 0019 took it up with a second administrator, which was
  not kept.
- A key account's line left on a server it was taken off still accepts that
  key until someone deletes it. Only Keybash holds the key, and replacing the
  key ends that too.

## Progress

- **Part 1, the store, the API and the conversion.**
  - Each account is one sealed record under its own ID, with a link for each
    server it is on. A link's ID is what a person opens and what a lease is
    bound to. The link on the server an account was made on, or converted
    on, has the account's ID, so the pages and sessions that named it still
    do.
  - The first start converts an earlier version's accounts, and so does a
    restore of an earlier backup.
  - The API:
    - `POST /api/accounts` makes an account on the servers named, the first
      being the server its page was opened from;
    - `POST /api/accounts/{id}/servers` puts one on more, with its password
      typed again for a password account;
    - `/api/accounts/{id}/{action}` changes it wherever it is, with the same
      actions as on a server's page;
    - `DELETE /api/accounts/{id}` removes it from every server.
  - On a server's page, the account API stays, for an account on that server.
    There, `DELETE /api/servers/{server}/accounts/{id}` takes it off that
    server, and removes it when that was its last.
  - Activity names the servers each change reaches. Putting an account on, taking
    it off and a wrong password are their own lines.
  - The pages are unchanged until part 2.
- **Part 2, the pages.**
  - **Accounts** in the rail, after Servers, with **New account**, and each
    account's own page. The rail's **Account** is **Your account**.
  - A server's page lists its accounts with where else each is. Its cards
    change nothing but their own step: **Edit** opens the account's page,
    where its key, password and people change, and a person's name opens
    **Access…** there only. **Take off**, or **Remove** for an account on
    that server alone, stays on the card.
  - **Add account** on a server's page offers **One you have** beside **A new
    account**. **Add servers** on an account's page does the same from the
    other side. Both take a password account only with its password typed
    again, and empty the field whatever the answer.
  - The servers are chosen in one list, grouped by folder, in which a server
    that cannot have the account says why. In **New account** the password
    follows the kind, before the servers, so the account is whole before
    where it goes.
  - A person's page lists one row per account: where it is, and the name
    they sign in as.
  - `GET /api/servers` lists each account once, beside the servers, and
    each server names its accounts by ID. Listed under every server, an
    account on many would make the list grow with servers times accounts,
    past what the page reads (512 KiB) at about a hundred servers. The page
    checks the list whole: every account named by exactly the servers it is
    on, and a key on terminals alone.
- **Part 3, changing the kind.**
  - **Use a password instead** on a key account's page sends the password
    to `POST /api/accounts/{id}/use-password`. It applies at once on every
    server: the key, and a key waiting, are destroyed and the generation
    grows, so a lease granted with the key is refused, while open sessions
    stay.
  - **Use a key instead** on a password account's page makes the waiting key
    of a key replacement. A password account may hold one only when every
    server it is on is SSH, and while it does it goes on no desktop. The
    password stays in use until **Switch to the key**, which forgets it;
    **Keep the password** destroys the key.
  - Activity says which way each change went: a key made, dropped or
    switched to in place of a password says so, and a key account becoming
    a password account is its own line.
