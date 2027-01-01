# Keybash — current status

28 December 2026. The features of the first version are built. Keybash has not been
released: keep only test data on it. The plan is `PRODUCT-PLAN.md`; what is
left before a release is at the end of this page and in `ROADMAP.md`.

## What exists

**Installing and running**
- A source installer for a fresh Linux x86-64 host with systemd and cgroup v2.
  It checks everything before its first change, never overwrites anything, and
  shows the bootstrap code and the instance key's recovery code once, on a
  terminal and nowhere else (`INSTALL.md`).
- An upgrader that keeps accounts, settings and data, copies the old version
  first, and puts it back if the new one does not start. There is also an
  uninstaller that keeps the data.
- Both check that a session can start on this host before they finish, and a
  session that Keybash itself cannot start says so instead of blaming the
  server (ADR 0031). Ubuntu 24.04 and Debian 13 and 12 are tried (`INSTALL.md`).
- Separate service identities for the gateway and the workers, with systemd
  units and checked cgroup v2 CPU, memory and task limits
  (`LINUX-SERVICE-LAB.md`).
- HTTPS only. By default it listens on loopback; it can open to named LAN or
  VPN networks only, with per-source limits (`LAN-INGRESS.md`). It needs nothing in
  front of it, and whoever reaches the port cannot fill the server's journal
  (ADR 0036); behind a reverse proxy or a gate, the administrator can name that
  one address, and people there keep their own limits and their own address in
  Activity (ADR 0029). A test certificate authority can sign for exactly one
  name.
- The organization's own certificate, or a public one, opens Keybash. A renewed
  one is taken from its files with no restart and no session closed, one that
  does not fit is refused in words, and administrators are told a month, a week
  and a day before it ends. They replace it on Installation too, by a request
  whose key never leaves the server or with a pair they have; one their browser
  does not take goes back by itself within a minute (ADR 0037).
- The gateway reaches only loopback, its listener's networks and the target
  networks root set at install. The kernel denies every other address to its
  unit, even if the gateway is compromised, and the gateway does not start on a
  host whose kernel does not (ADR 0041). By default those are exactly the
  catalog's server addresses (`INSTALL.md`, `adr/0005-web-managed-servers.md`).
  Of the host's own services it sees only Keybash's, and it looks up no name.

**Accounts and sign-in**
- A one-time bootstrap code for the first account; no default password.
- Argon2id passwords of at least 15 characters, checked against a blocklist.
- Mandatory TOTP on a phone and one-time recovery codes. Showing or deleting a
  secret, or changing the account's protection, needs a code from the last ten
  minutes.
- Passkeys (ADR 0022), once the phone is set up: a person adds their own, up
  to ten, and signs in or confirms a change with one, unlocked by their PIN,
  fingerprint or face. With two or more they may turn on Passkeys only, and
  then nothing phishable signs them in. Keybash's own sign-in is the only one
  in this edition: sign-in through an organisation's provider (OpenID
  Connect) is a Business candidate (ADR 0020; ADR 0025, withdrawn).
- A session needs two secrets of the browser's: its cookie, and a key only
  Keybash's own pages can read (ADR 0032). Another program at the same address,
  which receives the cookie, opens nothing with it.
- Limits on sign-in attempts for each address, name and browser. A browser
  someone signed in with in the last 30 days counts on its own (ADR 0028), so
  others behind the same VPN or gate cannot keep them out of it.
- Wrong authentication codes wait longer each time, up to a day (ADR 0033), and
  alert administrators from the fifth in a row. Whoever has a password and not
  the phone gets about one guess a day, and cannot keep the person out of a
  browser they use or stop a recovery code.
- Roles: user, approver, administrator and auditor. Administrators invite
  people with a one-time code from the People page, and change roles, block,
  reset access and delete accounts there. Every change ends that person's
  sessions at once, and the last administrator cannot be removed.
- Resets from the web, for what a person lost:
  - **Their phone:** a code they enter after signing in with their own
    password.
  - **Their password:** "Forgot password?" with an administrator's code and
    their own phone code.
  - **Both:** start over with a new invite, as a user on no server. An
    administrator gives the role and the servers again (ADR 0039).

  The first two codes open nothing without the person's own password or phone.
  The third opens an account that has nothing.
- `keybash account-recover --admin` on the server, for when no administrator
  can sign in.
- Just me or a team (ADR 0021), asked once after setup. Just me leaves
  People, Requests and Sessions out of the menu, and a new account is its
  administrator's; the server allows and records the same either way. The
  way back to just me waits until nobody else has an account, and anyone
  added at the console shows the team pages at once.

**Servers and their accounts** (ADR 0010)
- A person reaches a server only through an account on it that lists them, and
  signs in as that account: a key Keybash makes (Ed25519, SSH), whose private
  half nobody ever sees, or a password typed once by an administrator. Each is
  sealed under its own data key; the instance key is kept in a separate file.
- People never hold a server's key or password, so taking them off an account
  is their whole revocation. Their own keys, passwords and connections are
  gone: the first start of this version erases what earlier ones kept.
- What is removed or replaced (an account's key or password, a person's phone,
  a token) leaves the database file too, not only the pages; only copies made
  before still hold it (ADR 0035).
- An administrator blocks someone on one account, or sets when their access
  to it ends, up to a year ahead (ADR 0016).
  - Either holds at once: their sessions through it end in their own words,
    and nothing new opens.
  - An end that comes takes them off by itself, recorded, even when nothing
    else changes.
  - End and block on the Sessions page does both in one step.
  - Your servers and Files follow by themselves.
- One account can be on several servers (ADR 0018), with one key or one
  password and one list of people for all of them.
  - A change to it reaches each of them at once.
  - A password account goes on another server only with its password typed
    again, with five wrong tries an hour, each recorded.
  - Accounts from an earlier version become accounts on their one server at
    the first start.
  - The Accounts page lists each account once, wherever it is, and each has
    a page of its own: its key or password, its servers and its people.
    **New account** puts one on many servers at once; a server's page adds
    a new one or one you have.
  - A key account becomes a password account at once, and its key is
    destroyed; a password account on terminals alone becomes a key account
    through a key that waits until the switch. Open sessions stay either way.
- Access on request (ADR 0019). Each person on an account either connects
  directly or needs approval; an administrator names who answers its
  requests, and sets the longest time a request may ask for.
  - Asking gives nothing: the person's card says Waiting, and they reach the
    account only once an approver or administrator approves, for the time
    asked, counted from the approval. Then the time ends by itself, and they
    stay on the account to ask again.
  - The Requests page holds all of it: requests waiting for an answer, access
    running now with the time left, and each account's rule as one sentence
    ("carol needs approval for kbtest, for up to 1 day each time, approved by
    any approver"), changed word by word.
  - Approvers connect like users and answer requests on the Requests page;
    nobody answers their own. Each answer needs a fresh phone code and is
    recorded with the reason given.
  - A request nobody answers expires after 24 hours; one that no longer
    applies when answered closes.
- Folders arrange servers (ADR 0017).
  - Administrators make, rename and delete them, and move a server into one
    from its page.
  - The Servers page and Your servers group by them, and past six servers a
    field finds one as you type.
  - The Servers page shows its servers as cards or, for many, as a list
    with a line each; the choice is kept with the account.
  - Folders change only where servers show: never who reaches one.
- Administrators add SSH and Windows RDP servers on the Servers page, inside the
  target networks only. Keybash reads the host key or certificate, they check it
  on the server's own console, and it is read again and pinned when added. For a
  Windows desktop they may leave the check out; the server is then marked Not
  checked, for them and for the people who use it, until they check it. Nobody
  can use a new server until an administrator adds an account and puts people
  on it; taking someone off, removing the account or the server, or a new
  server identity ends open sessions at once.
- A server at an IP address that moved is edited, not added again (ADR 0005):
  it keeps its accounts and people. Keybash reads it at the new address first.
  The identity pinned now moves at once; a different one is compared on the
  console as when adding. Open sessions to it end.
- When Windows renews its RDP certificate, nothing accepts it by itself. Keybash
  reads each desktop's certificate hourly and before each session: the person
  connecting is told no password was sent, an administrator gets an alert and sees
  a mark and a line on every page, and a fingerprint from the server's own screen
  settles it. A certificate renewed with the same key is treated like any other:
  it has not been seen, and each one is checked.
- Auditors read the Servers page, and nothing is open to everyone. Servers in
  an older `targets.json` move into the page once at the first start, with no
  account.
  A new install needs no server file: it names only the networks servers are
  in. A changed identity blocks every account on the server until an
  administrator accepts it (`SERVER-TRUST-LAB.md`, `INSTALL.md`).
- Dials go to the pinned addresses only, with no name looked up, and
  metadata, loopback and protected networks refused.

**In the browser**
- An SSH terminal through an isolated worker process: its own namespaces, a
  syscall filter, the host key checked before authentication, and paste
  review (`SSH-MANAGER-LAB.md`, `SSH-PROCESS-LAB.md`).
- Windows desktops, when built with `--with-rdp`: IronRDP runs in the browser
  (WebAssembly, drawn on the GPU, H.264 through WebCodecs), and Keybash's RDP
  proxy, in Rust, runs in a sandboxed worker per desktop. The proxy pins the
  server's certificate before any credential leaves it and joins only the
  channels Keybash allows; the browser never sees the password. Text
  clipboard, resizing, full screen and a Smooth or Sharp picture on scaled
  screens (`BROWSER-RDP-PAGE.md`, `BROWSER-RDP-PROXY.md`, ADR 0008).
- Files on SSH servers whose administrator allows it: download only, or
  upload and download, through the same worker over SFTP (ADR 0011). Files
  has its own page in the menu, each server a folder that says what it
  allows, and each Files tab a Disconnect.
- A connection lost without a word is noticed within a minute, and the page says
  what ended a session and on which part of the way the trouble is.
- Total and per-owner session limits (`SESSION-CAPACITY.md`).
- The workspace in English, light or dark or following the system, laid out
  for phones too.
- A terminal under a finger: a row with Esc, Tab, Ctrl and the arrows, which a
  phone's keyboard does not have, in sight above it; a finger scrolls the
  terminal. Tested in Chromium with a phone's screen and touches, and tried on
  one Android phone; on an iPhone not yet.
- A desktop under a finger: the screen is a touchpad with a pointer of its own
  (tap, double tap, right click, drag, scroll), a pinch makes the picture larger,
  and the phone's keyboard types, with Esc, Tab, Ctrl, Alt, the Windows key and
  the arrows above it. Tested in Chromium with a phone's screen and touches
  against a stand-in for Windows, and tried on one Android phone against a real
  one; on an iPhone not yet.
- Access with an end shows it: on a server's card, and on an open terminal,
  desktop or Files bar, counted in Keybash's own time, with warnings ten
  minutes and one minute before.
- An Installation page with the running version and the upgrade commands,
  from a signed release or from the source checkout.
- Knowing of a newer release (ADR 0013): Check now, and a daily check an
  administrator may turn on, both through a separate checker that holds no
  Keybash data and may reach no private address. The gateway believes only a
  list signed with the release key it carries, and tells administrators
  alone.

**Activity** (ADR 0012)
- A record for administrators and auditors of sign-ins, every change,
  sessions, file transfers and the command lines typed in terminals, as the
  screen showed them at Enter. Each entry is written with its change, or
  before its session, line or file operation goes ahead; entries are chained
  one to the next and kept a year, a record that is not whole alerts, and neither one person nor strangers at the
  sign-in page can push out what others did. Tabs sort it: sign-ins, connections,
  requests, people, servers and Keybash itself.
- A Sessions page (ADR 0014): every terminal, desktop and Files session open
  now, for administrators and auditors. An administrator ends one with their
  phone confirmed in the last ten minutes; the ending is recorded first, and
  the person's page says an administrator ended it.

**Alerts** (ADR 0024)
- Short messages to administrators by e-mail or Telegram, read from Activity:
  security events (such as many refused sign-ins, a new administrator, a
  session ended by a changed server identity, a desktop whose certificate changed,
  a passkey that looks copied, a console recovery or a restore), requests that
  wait, and health (a failed backup, a newer signed release, a release list that
  does not verify, a certificate that ended).
- A change of the alerts asks for a code of its own once a channel is set up, is
  always told, and the channel that was turned off or changed says so last.
- A message names the kind of event, how many and when, never a person,
  server, address or command. At most one a minute; a kind that goes on is told
  five times, then every quarter of an hour, and holds back no other. A
  separate sender, handed one message and its channel's secret at a time,
  sends it, keeps nothing and may reach only public addresses.
- The saved mail password is kept only for its own mail server, port and
  username, at most twenty test messages go in 24 hours, and the sender stops
  reading from a service that never stops answering (ADR 0034).

**Backup**
- Offline encrypted backups, the instance key's recovery code, and restore to
  an empty directory. Restore resets every account's MFA
  (`BACKUP-RESTORE.md`).
- A Backups page (ADR 0015): the running gateway makes the same sealed copy
  every day by default (or every week, or never), and when an administrator
  presses Back up now. Each copy is read back and opened with this
  installation's key before it counts, only the newest few are kept, and every
  copy kept is in Activity. Administrators download one, with their phone
  confirmed in the last ten minutes, to keep it elsewhere.
- A failing disk costs as little as it can (ADR 0040): a write it refuses at
  the very end cannot lose the database in a power cut after it, a page of the
  file that does not read stops only what needs it and no session, and the
  journal says what to do.

**Engineering**
- Signed commits checked in CI, CodeQL, staticcheck, gosec and govulncheck.
- Every night the Go module and the crates of both Rust programs are scanned for
  advisories, on `main` and in the newest release, and a red CI run on `main`
  opens an issue; every week every pin is compared with its newest release. A
  finding has a time limit, and an exception a reason and an end (ADR 0027).
- Linux CI that installs, upgrades, rolls back and uninstalls on a real
  systemd runner.
- Browser tests in Chromium.
- Sabotage of security checks in both directions (`ENGINEERING.md`,
  `VERIFICATION.md`).

## Not ready yet

- **A first signed release.** The release tooling is in place (ADR 0013, ADR
  0030, `RELEASING.md`, `VERIFY.md`): a public build, the maintainer's rebuild
  of both archives, the signature, and a reproduction. A dry run of it passed on 25
  December; what it runs has changed since, so another one comes first. No release
  is published yet, so an upgrade from source still trusts the code GitHub serves
  over HTTPS (KB-10).
- **An independent security audit of an exact release candidate.** CI and the
  maintainer's own review do not count as one.
- **Adding RDP to an installation built without it:** `upgrade.sh` keeps the mode
  it finds, so this needs a reinstall.
- An SSH bastion or jump host, and an RDP domain field.
- **Copying backups off the server by itself**, restoring from the web pages,
  a passphrase on the backup file, and instance key rotation.
- **Public internet ingress**, measured server sizing, long-session and load
  results.
- **Real Windows acceptance**, and the full browser, keyboard and clipboard
  matrix.
- **A decision on KB-05:** detecting a database, or one record of it, put back
  by someone who can write the file. Until then nothing notices it
  (`BACKUP-RESTORE.md`, "Limits").

## Before a production release

Each step is accepted on evidence, not on a date:

1. Real Linux and Windows servers, Chrome, Edge, Firefox and Safari, and the
   operating systems' keyboard and clipboard behaviour. Support claims cover
   only the measured matrix.
   So far, in January 2027, the browser tests that CI runs in Chromium were run
   once by hand in Firefox 162 and in WebKit 27, the engine of Safari, on
   Windows. Sign-in, the administrator's pages, terminals, desktops and Files
   passed in both. Not covered there: passkeys, replacing the certificate, and
   the words a phone's keyboard has not finished. H.264 was drawn in Firefox
   alone, as that WebKit has no video decoder. Safari itself, a Mac and an
   iPhone are still to be tried.
2. Load, poor connections, upgrade and restore, and cross-account attack
   tests.
3. Signed tags, a separate reproducible build with published checksums, and
   `VERIFY.md`: the tooling exists (ADR 0013, ADR 0030); one more dry run and the
   first release remain.
4. An independent audit of the exact candidate commit, with material findings
   resolved before an authorized release.

## Name

The maintainer chose the name Keybash. No well-known product of the same name
turned up in a first search of the field, but legal clearance is not done.
Trademarks and similar names in the target markets must be checked before a
public release.
