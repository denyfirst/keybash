# 0024 — Alerts by e-mail and Telegram

Date: 2026-12-13. Status: accepted and built: part 1, the sender and its
installation, on 13 and 14 December; parts 2a, the settings, 2b, the
delivery, and 3, the page, on 14 December. It is item 5 of the roadmap
approved on 27 November ("alerts
outside Keybash, by e-mail and Telegram, following Rootwell's design"), in
the order approved on 10 December: after passkeys, before OIDC. The
maintainer asked for the safest choice in each case (7 December); the
choices below follow that rule, and so do the ones made while building,
which "Built so far" lists. ADR 0023 is kept for the Business edition's
owner (ADR 0020).

## Context

Activity (ADR 0012) records everything that matters, but only someone who
opens the page sees it. So today:

- **A request for access** (ADR 0019) waits up to 24 hours for an approver
  who does not know it is there.
- **Someone knows a password** that Passkeys only refused (ADR 0022), and
  nobody hears of it until they read Activity.
- **A backup failed** (ADR 0015), and the next one may fail too.
- **A server showed another identity** when someone connected, which is what
  a machine in the middle looks like.

Rootwell sends alerts by e-mail and Telegram (Rootwell ADR 0092): a bot the
person makes, or their own mail server, over verified TLS, with secrets that
the pages never show and settings changed only with a fresh code. Keybash
takes that design. Two things are different here:

- **The network lock.** The gateway's unit reaches only loopback, the
  networks people connect from and the networks servers are in, and only
  root changes that (ADR 0013). A stolen administrator account must never
  widen it, and an alert setting is an administrator's setting.
- **Many people.** Rootwell has one owner. Keybash has administrators,
  approvers, auditors and users, and names of people and servers that do not
  belong on a third party's computer.

## Decision

### What is sent

Three groups, each with its own switch. All three are on once a channel is
set up.

- **Security:**
  - the right password of a person who uses Passkeys only was refused;
  - a passkey's counter went back, which suggests a copy;
  - ten refused sign-ins or more in one ten-minute group, for one person from
    one address (Activity already groups them so);
  - a session ended because the server showed another identity;
  - someone became an administrator: invited as one, or made one (on the
    server's console that is a recovery, next);
  - an account was recovered on the console, or a backup restored.
- **Requests:** a request for access waits for an answer.
- **Health:**
  - a backup failed;
  - a release list that does not verify with the release key ("Do not
    update");
  - a newer signed release, when the daily check is on.

Nothing else is sent: not ordinary sign-ins, sessions, commands or file
transfers. A person who wants those reads Activity.

### What a message says

- **No names leave the server.** A message names the kind of event, how
  many, and when, in fixed sentences. It never carries a person's name, a
  server's or account's name, an address, a reason someone typed, or a
  command. Example:

  > Keybash (keybash.lan): a request for access waits for an answer. 2 since
  > 14:02. Open: https://keybash.lan/requests

- **Why:** a message passes through a mail server and, for Telegram, through
  Telegram's computers. Activity, behind sign-in, holds the details. Who
  asked for what is one click away for a person who may see it, and nowhere
  for anyone else.
- **The link** is the copy's own address (`--server-name`, or its address
  when it has none), to the page that shows the event: Requests, Activity
  or Backups. That name, and that Keybash runs there, are what a message
  reveals.

### When

- **From Activity, not beside it.** The gateway reads new Activity entries
  after a cursor kept with the alert settings, and moves the cursor as they
  are handled. One record says what happened, and an alert cannot exist
  for something Activity does not hold. A restart carries on from the
  cursor, so nothing is lost; only a stop between a send and the cursor's
  move sends that message twice. An entry more than 24 hours old is passed
  over: an alert that late helps nobody.
- **Gathered:** what arrives within a minute goes in one message, counted
  by kind. At most one message a minute.
- **Bounded, each kind by itself** (since 29 December, below; before, 30
  messages an hour for all kinds together): five messages a minute apart,
  then one every quarter of an hour. A flood of refused sign-ins cannot
  become a flood of messages, and cannot hold back another kind.
- **Delivered:** a message counts as sent when at least one channel took
  it. When none did, it is tried again after 1, 5, 15 and 60 minutes, then
  every hour, and dropped after 24 hours. The page lists the last 20 sends,
  tests included, with fixed words for what went wrong. A mail sent again
  carries the Message-ID of the first (since 30 December), which is made from
  what it tells and to whom: when only the answer was lost, mail servers and
  programs take the two for one.

### Channels

Either or both. Each is optional, and each has **Send a test**.

- **Telegram:** a bot the administrator makes with @BotFather, and one
  chat, group or channel.
  - Keybash connects only to `api.telegram.org:443`, over TLS 1.2 or newer
    verified against the system's authorities, with no proxy from the
    environment, no redirects and a 30-second limit.
  - The bot token goes in the URL path, as Telegram's API wants. So no
    error, record or page ever repeats the URL or Telegram's own words:
    fixed sentences say what went wrong.
- **E-mail:** a mail server the administrator names, for sending (SMTP
  submission).
  - Always TLS: TLS from the first byte (port 465) or STARTTLS (port 587).
    A server that does not offer STARTTLS is refused before anything is
    sent. No other port.
  - The server's certificate must verify for its name against the system's
    authorities.
  - Signing in uses PLAIN, over that TLS only, with a username and password.
  - **Public addresses only**, by the update checker's rule, judged on the
    address really dialled after the name is resolved. A mail server on a
    private network is not reachable: opening private networks to a setting
    an administrator makes would let that setting reach the servers'
    networks, which only root may open.
  - A sender address and up to ten recipients, bare addresses. Every line
    is checked and the subject encoded, so no header can be added through a
    setting. The mail server's text is never shown.

### The sender

- **The gateway stays locked.** Messages are sent by a separate sender,
  `keybash send-alert` in `keybash-alerts.service`, which systemd starts
  for each message on `keybash-alerts.socket`: the socket
  `/run/keybash-alerts/send.sock`, owned by root, group `keybash-gateway`,
  mode 0660. It is built like the update checker (ADR 0013):
  - a temporary user of its own (`DynamicUser`);
  - no access to Keybash's data, keys, settings, backups or managers'
    sockets;
  - no capabilities, a read-only system, `@system-service` system calls,
    IPv4 and IPv6 only;
  - at most 100 seconds, 64 MiB and 16 tasks, inside `keybash.slice`. A
    message has 25 seconds to be on its way. Then a mail server has 60 to say
    that it took it: some look at a message for a while first, and deliver it
    whether or not anybody still waits.
- **Its network:** the kernel denies it the update checker's list
  (`servicepolicy.CheckerDeny`): this machine, private, shared, link-local
  and the other special ranges. It cannot reach the servers or the gateway.
  In code it dials only public addresses, on 443 for Telegram and on 465 or
  587 for mail.
- **One message, then gone:** the gateway hands it one channel's settings,
  that channel's secret and what to say, all bounded. It checks them again,
  sends, answers with one status byte, and exits. It keeps nothing. Since ADR
  0034 it reads at most 256 KiB from the service.
- **The sender writes the words** (since 29 December). What the gateway hands
  over is which kinds, how many and since when: a kind the sender does not
  know, or anything beside, is refused. The sentences are the sender's own, and
  the copy's name and link come from its command line, which root's unit
  holds (`--origin=`). Until then the gateway wrote the text, and one that
  somebody took over could have written to the administrators in Keybash's name,
  with a link of its choosing.
- **Why a separate process:** the gateway itself connects to nothing outside
  its networks. A flaw in mail or TLS handling runs in a process that holds one
  message and one secret, and can reach only public addresses.
- **What a gateway taken over can still do here:** name a channel of its own.
  A mail server of somebody's sees the username, the password and the
  addresses it is given, up to a few kilobytes, and a bot of somebody's sees
  counts and times; the socket starts at most forty senders a minute. A
  channel is an administrator's to set on a page, so the gateway must be able
  to name one.

### Settings and secrets

- **Administrators only** set alerts, on a new **Alerts** page in the menu,
  beside Backups and Installation. In Personal mode that is the owner.
  Approvers, auditors and users see none of it.
- **Sealed like every record.** The settings are one record; the mail
  password and the bot token are another, opened only to send. A backup
  keeps both, sealed, as it keeps server passwords.
- **Never shown:** the page never gets a secret back. It shows that one is
  saved, and an empty field keeps it. Since ADR 0034 the mail password is kept
  only for the server, port and username it was given for.
- **Fresh proof:** saving a channel, turning one off, and changing the
  groups all need fresh proof, so a stolen session can neither send alerts
  elsewhere nor silence them. Turning a channel off forgets its secret. Since
  29 December, once a channel is set up, each change needs a proof of its own,
  and is told on the channels themselves (below).
- **Activity** records each change, with who made it and which channel or
  group, and never a secret, address or recipient.
- **A test message** needs a signed-in administrator only: one at a time,
  and at most one every ten seconds. Since ADR 0034 also at most twenty in
  any 24 hours.
- **A failed send:** a dot on Alerts in the menu until a send succeeds.

## Order of work

1. **Part 1, the sender:** `keybash send-alert`, its two units, the network
   rules at both ends, and the Telegram and mail clients. Tests use a fake
   Telegram and a fake mail server on loopback, reached through a test-only
   seam. CI's service lab checks the units on a real systemd. In two steps:
   1a, the sender and its units in the service plan; 1b, the installer,
   upgrade and removal scripts that put the units on a server, with the
   install lab and `INSTALL.md`. Both are built.
2. **Part 2, the gateway:** the two records, `/api/alerts`, the cursor over
   Activity, gathering, the limits and retries, and Activity's new kinds.
   In two steps: 2a, the settings: the two records, `/api/alerts` with
   its test message, and the Activity kinds for changes; 2b, the
   delivery: the cursor, which entries make which alert, gathering, the
   hourly bound and the retries. Both are built. Before 2b, a changed SSH
   identity got its own word in the record (below).
3. **Part 3, the page:** Alerts, with its browser test; GUIDE, INSTALL and
   the upgrade steps. Built (below).

## Consequences

- **Faster answers:** an approver hears of a request within a minute or
  two; an administrator hears when someone knows a password they should
  not.
- **Fixed sentences leave the server:** to the mail server named, and
  through Telegram, with the copy's name in the link. Nothing else does.
- **A live host compromise** reveals the mail password and the bot token,
  as it reveals server passwords. A stolen database or backup does not.
- **Up to a minute late,** more when a channel fails or a kind goes on and
  on, and nothing while the gateway is stopped.

## Limits

- **Keybash cannot say it is down:** a stopped gateway sends nothing. An
  outside monitor is needed for that.
- **One set of channels for the installation:** an approver hears of a
  request only through the shared chat or the shared list of addresses.
  Alerts to each person's own address would be their own decision.
- **A last word may not arrive:** one that no try of four delivers in 21
  minutes is dropped, and so is one that waits as Keybash stops. Activity
  holds the change either way.
- **No private mail server:** a company mail server on a private network
  is not reachable. Opening one would be root's choice at installation, and
  its own change.
- **No webhooks** (Slack, Teams), no SMS, no plain SMTP without TLS.

## Built so far

Part 1a, the sender, is in `internal/alerts` and `keybash send-alert`; its
two units are in the service plan (`servicepolicy.senderUnits`). Part 1b
puts them on a server: `install.sh`, `upgrade.sh` and `uninstall.sh`
handle them as they handle the update checker's. Part 2a, the settings,
is in `internal/identity` (`alerts.go`, `alerts_store.go`): an
administrator can save channels, choose groups and send a test message.
Part 2b, the delivery, is in `alerts_delivery.go`: what Activity records
becomes alerts. Part 3, the Alerts page, is in `web/custody.mjs` and
`custody-workspace.html`, with `GUIDE.md` ("Alerts") and `INSTALL.md`
("Sending alerts").

### What crosses the socket

- **The request:** a fixed first line, the channel, the number of fields,
  then each field after its length. Telegram: the token, the chat and the
  message. Mail: the server, its port, the username, the password, the sender
  address, the message and one to ten recipients. The gateway
  then closes its side; the sender reads at most 16 KiB, and nothing may
  follow the last field.
- **The message** (`alerts.Message`): what it is about (events, a test, a
  channel turned off, a channel changed), when, and until when more may wait;
  for events, a line for each kind with its word, a count of at most 999,999
  and since when. The kinds stand in one order, each at most once, and every
  number is written in one way, so a message has exactly one text. Until 29
  December this was a subject and a text.
- **Checked on both sides** (`Request.Check`): the gateway checks before it
  connects, the sender again before it sends. A request that fails is
  answered "invalid" and never sent.
- **The answer:** a fixed first line and one status byte. Nothing Telegram
  or a mail server said comes back.

| Status | Meaning |
| --- | --- |
| Sent | the channel took the message |
| Sent to some | the mail server took it for some recipients and refused the others; it counts as delivered |
| Invalid | the request failed the sender's checks |
| No name | the server's name was not found |
| Not public | the name led only to private, local or reserved addresses |
| Unreachable | no connection, no answer in time, or an answer unlike the service's |
| Untrusted | the certificate did not verify for the name |
| No TLS | the mail server did not offer STARTTLS |
| No password sign-in | the mail server does not take a username and password (PLAIN) |
| Sign-in refused | the bot token, or the username and password, were refused |
| Sender refused | the mail server refused the sender address |
| Recipient refused | the chat, or every recipient, was refused |
| Refused | the message itself was refused |
| Busy | the service asked to wait: a temporary refusal, Telegram's "too many" or its server errors |

### Choices made while building

- **A mail server by name only:** lower case, two labels or more, never an
  address. A certificate verifies for a name, and an address could name a
  private host by another route.
- **Bare addresses only,** in ASCII: `local@domain`, no display name,
  quotes, comments, routes or address literals; the domain lower case. The
  gateway lowers it before it saves.
- **Text:** the sender's own sentences, checked once more as they leave: valid
  UTF-8 without control characters, line breaks only in the text. At most 4096
  bytes (4000 before 29 December), as many as Telegram takes characters, so a
  message is never cut. Subjects at most 200 bytes, encoded; usernames and
  passwords at most 256.
- **Telegram:** a chat by number (negative for groups and channels) or a
  public channel's `@name`. The token's characters are limited to those
  Telegram issues, so nothing in it can change the address. Plain text, and
  link previews off, so Telegram does not fetch the page the link names. No
  redirect is followed.
- **Mail:** the sender introduces itself as `localhost`, so the mail server
  learns nothing of the installation. `To:` lists the recipients, one per
  folded line. A message carries `Auto-Submitted: auto-generated`. When some
  recipients are refused, the others still get it, and the status says so.
- **Within the unit's limits:** the sender sets two processors and a
  48 MiB memory goal itself, so its unit passes nothing in and stays the
  checker's line for line but for its limits.
- **The socket starts at most 40 senders a minute,** the checker's 20 being
  too few for two channels plus tests. The gateway's own limits keep under
  half of it, since each send may need a second start (next).
- **A sender that cannot start leaves its socket open** (30 December 2026; the
  checker too). Until then a sender that failed with a message waiting was
  started again at once, five times in a moment. systemd then closed the socket
  for good, and no alert went out until root started it: measured with systemd
  255. Higher limits only put that off.
  - `FlushPending=yes`: when a sender ends, systemd closes what still waits,
    so one message is one start, however it goes.
  - What waits may then be closed although the sender before it did its work.
    So the gateway sends one message after another on each socket
    (`updates.Line`), and when a connection ends at once without a word it
    connects once more, a second later. A sender that has read the message
    answers, however it went. Only one that is killed in between does not, and
    a mail sent again then carries the same Message-ID.
  - `StartLimitBurst=` as high as `TriggerLimitBurst=`, so that starts in a
    row that worked do not count as a fault.
- **Standard library only:** `net/smtp` and `net/http`.

### Tests

- `TestRequestsAreCheckedBeforeAnything`, `TestRequestsAreReadOnlyInTheirShape`
  and `TestAnswersAreReadOnlyInTheirShape`: every field in its shape and
  bounds, no field a channel does not take, nothing after the last field.
- `TestNoWordsOfTheGatewaysReachAChannel`, `TestAMessageIsOnlyWhatIsKnown`,
  `TestAMessageHasOneText` and `FuzzReadRequest`: words in place of a message,
  after one, as a kind or as one field more are answered "invalid" and nothing
  is sent; a number written another way is refused; whatever is read, writes
  the same bytes again. `TestTheLongestRequestCrosses`: every setting at its
  bound with every kind at once still crosses.
- `TestTheSenderWritesTheWords`, `TestEveryKindIsWhole` and
  `TestTheSenderNeedsItsOwnAddress`: every text to the letter, and nothing sent
  without an address root gave.
- `TestNoSettingAddsAHeader`: exactly nine headers, all ASCII, the subject
  encoded and the recipients folded, the text quoted-printable.
- `TestTelegramSendsOneMessageToTheChat`, `TestTelegramSaysHowItFailed` and
  `TestTelegramGoesOnlyOverVerifiedTLS`: one `sendMessage` to
  `api.telegram.org:443`, previews off, a status for each refusal, no
  redirect, nothing sent past a certificate that does not verify.
- `TestMailGoesOnlyOverVerifiedTLS`, `TestMailRefusesWhatIsNotVerifiedTLS`
  and `TestMailSaysHowItFailed`: the whole conversation on 465 and 587; a
  server without STARTTLS, with another authority's certificate or one for
  another name gets no password and no message; a status for each refusal.
- `TestTheSenderReachesOnlyPublicAddresses`: a name that leads to loopback
  is refused before a connection; ports other than 443, 465 and 587 too.
- `TestTheGatewayAndTheSenderSpeakOverTheSocket`,
  `TestTheGatewayReadsOnlyAStatus` and `TestTheTokenGoesOnlyToTelegram`:
  the request whole, a bad one never sent, a missing or silent sender an
  error, and the token in no log, error or answer.
- `TestTheSenderIsBoundedLikeTheChecker`: the units are the checker's line
  for line but for their names, command and limits.
- `TestTheCheckerRunsOnlyFromItsSocket`: `keybash send-alert` refuses to
  run by hand, without its address or with another option.
- On a real systemd, `TestKeybashSystemdServiceBoundary`: the socket is
  root's and the gateway group's, mode 0660; the worker's account is
  refused; a token Telegram never issued comes back "sign-in refused",
  through the sandbox, the stub resolver and verified TLS; the sender's two
  network lines refuse the private ranges.
- **Sabotage, both directions,** each case failing its test: controls in a
  setting, a slash in a token, an address for a host, eleven recipients,
  port 25, a recipient twice, a private address or another port dialled,
  certificates unverified, STARTTLS skipped, PLAIN assumed, a redirect
  followed, previews on, the token logged, a raw subject, bytes after a
  request, the gateway's check skipped, and the unit's boundary, mode, user
  or environment changed; and the other way, a public mail server refused,
  a partial send called a refusal, named chats, the longest text, secret
  or port 465 refused, hyphens or `+` refused, non-ASCII text refused,
  fewer tasks, and a sent message or a busy service misread.
- The three socket tests skip on Windows, whose AF_UNIX lost the
  gateway's half-close 4 times in 2000 tries in a plain Go program; the
  sender runs only on Linux, and CI runs them there.

### Installation (part 1b)

- **Install:** the units are among those a fresh host must not have, with
  `/run/keybash-alerts`; the plan must give the sender the stub resolver's
  line and a user of its own, or nothing is installed; its socket is
  enabled with the checker's, and its service verified with
  `systemd-analyze verify`.
- **Upgrade:** the checker and the sender are each a pair, socket and
  service. An install with a pair keeps it, compared byte for byte with
  its plan like every unit; one without it gets it, and a failed upgrade
  takes it back off; one with half a pair is refused, naming which. The
  new plan's sender must have its boundary, as on install.
- **Uninstall:** both units go, and `/run/keybash-alerts`.
- `TestEveryPlannedUnitIsInstalledUpgradedAndRemoved`: the units the plan
  renders are exactly those `install.sh` installs, `upgrade.sh` carries
  over and `uninstall.sh` removes, on any system. Sabotage: a name left
  out of any of the three, or a stray one added, fails it.
- **The install lab**, on CI's real systemd, in both modes: the units
  root's, 0644; the socket enabled, root's and the gateway group's, 0660;
  the gateway's request for a token Telegram never issued comes back
  "sign-in refused", and the worker is refused the socket. An upgrade
  adds the sender alone and with the checker; a failed one leaves it
  absent; half a sender is refused by its own message; uninstall leaves
  neither units nor `/run/keybash-alerts`. Upgrader mutations, each
  failing its check: a sender added but not switched on, and a new plan
  without the sender's boundary, which the upgrade refuses with that
  check and passes without it.

### Settings (part 2a)

- **The API,** for administrators only; approvers, auditors and users get
  403 for every request:

  | Request | Does |
  | --- | --- |
  | `GET /api/alerts` | the channels set up, the groups, the last 20 sends, whether a test runs; never a secret |
  | `POST /api/alerts/telegram` | the chat and the bot token; an empty token keeps the one saved |
  | `POST /api/alerts/mail` | the server, port, username, password, sender and recipients; an empty password keeps the one saved, since ADR 0034 only for the same server, port and username (else 409) |
  | `POST /api/alerts/off` | turns a channel off and forgets its secret |
  | `POST /api/alerts/groups` | each group on or off |
  | `POST /api/alerts/test` | a test message on a channel set up: 202, then the page asks again |

- **Fresh proof and the limit:** every request but a test needs a factor
  proved within ten minutes (one proved for it alone since 29 December, below)
  and counts against the administrator's twenty
  changes a minute, like the backup schedule. Inside its transaction a
  change is refused unless its author is still an active administrator.
- **Without the sender,** on a host `install.sh` did not set up or in a
  lab, nothing is saved and no test runs (503), as with the daily check.

Choices made while building:

- **Two records, two names:** the settings and the secrets are sealed
  under names of their own (`alerts`, `alert-secrets`), not the
  installation's, so neither opens in the other's place. Strict reading
  already refuses a swapped record; the names make that hold whatever the
  fields.
- **They must agree:** a channel set up has its secret, no secret is kept
  without its channel, and the secrets record exists only while it holds
  one. A pair that does not agree is refused, so a backup with one cannot
  be restored, and nothing is sent or overwritten on a guess.
- **Checked before saving with the sender's own checks** (`Request.Check`),
  so a channel saved is always one the sender takes. The gateway takes
  what people type: spaces around a value go (never around the password),
  the server's name and the domains of addresses are lowered, and
  recipients may be separated by commas, semicolons, spaces or lines.
- **A test goes only to a channel saved,** never to what a form holds
  unsaved: a test needs no fresh proof, so a stolen session must not be
  able to send to a place of its choosing. It is recorded (`alerts-test`)
  in the transaction that reads the settings, before it leaves, as a
  download is. It runs after the answer, which the server cuts after ten
  seconds while a send may take almost two minutes.
- **The test message** names the copy and links to its Alerts page:

  > Keybash (keybash.lan): a test message from the Alerts page. Alerts
  > will come here. Open: https://keybash.lan/alerts

- **What was sent lives in memory,** as what the update check found and
  how the last backup ended do: the last 20 sends, with fixed words for
  each status, and the dot. A restart forgets them.
- **The dot is per channel:** a channel whose last send was not delivered
  keeps it until a send on that channel is delivered or the channel is
  turned off. Mail working does not hide Telegram failing. "Sent to some"
  counts as delivered.
- **Activity's kinds:** `alerts-channel-set` and `alerts-channel-off` with
  the channel, `alerts-groups` with each group's word, and `alerts-test`
  with the channel; a group of their own, Alerts, on the Activity page.

Tests:

- `TestOnlyAnAdministratorSetsAlerts`: an approver, an auditor and a user
  get 403 for every request and no dot; nothing is saved or sent.
- `TestAlertSettingsNeedFreshProofAndAreRecorded`: each change without
  fresh proof is 428 and leaves nothing; with it, saved and recorded with
  the channel or groups alone, no chat, server, address or secret in any
  entry; the same change twice writes once; a restart reads the settings
  and writes nothing.
- `TestASecretIsNeverShownAndAnEmptyFieldKeepsIt`: no page answer holds the
  token or password; an empty field keeps it, a new one replaces it, off
  forgets it, and then an empty field is refused.
- `TestAlertSettingsAreCheckedBeforeSaving`: 29 bodies refused (chats,
  tokens with `/` or `?`, a host that is an address or has a port, port
  25, a display name, line breaks in an address, eleven recipients, one
  twice, unknown groups and fields), and spaces, capitals and separators
  taken.
- `TestATestAlertGoesToTheChannelSetUp`: 409 before a channel is set up;
  recorded while the sender still holds it; one at a time; one every ten
  seconds; the exact request for each channel.
- `TestAFailedSendShowsUntilOneIsDelivered`: the dot for administrators
  only, cleared by a delivered send or by turning the channel off; twenty
  sends kept; every status its own word.
- `TestALateAnswerIsWaitedFor` and `TestAMailSentAgainHasTheSameID`: a mail
  server that takes its time, and one whose answer never came.
- `TestAlertSettingsThatDoNotReadAreShownAsThat`, `TestNoSenderNoAlerts`,
  `TestTheAlertRecordsAreCheckedLikeEveryRecord`
  (swapped, missing, tampered, disagreeing or unknown records refused)
  and `TestOnlyAnActiveAdministratorsChangeIsSaved`.
- On Linux, `TestTheGatewayHandsTheSenderItsRequest`: `SendAlerts` hands
  the request to a socket and reads its status.
- **Sabotage, both directions,** each case failing its test: a secret in
  the answer, no fresh proof, off keeping the token, an auditor let in,
  the sender's checks skipped, no ten seconds, two tests at once, a test
  not recorded, the backup's check skipping the records, records that do
  not agree taken, the dot told to everyone or kept after its channel, any
  person's change saved, the chat in Activity, a name in the text; and the
  other way, an empty token refused, capitals refused, a test needing
  fresh proof, "sent to some" called a failure, port 465 refused, a
  restart forgetting the settings, the backup's check refusing them, ten
  recipients refused, semicolons not separating, spaces around a token
  refused.

### A changed SSH identity (before part 2b)

A session ended "because the server showed another identity" is one of the
security alerts, but only desktops said so. The SSH worker reported a host
key other than the pin as a plain failure, so a terminal or Files session
was recorded as `unreachable`, and an alert built on the record would have
missed it. Now the worker says it by its own empty frame (17), before any
credential is offered; the launcher and the manager pass it on; the page
is told `identity-changed`, as for a refused key, and the record ends the
session with that word. A server that ends the connection before any key
stays `unreachable`.

- **Older peers:** an older gateway reads frame 17 as a failure, and an
  older worker sends its failure frame, so a mixed pair during an upgrade
  falls back to today's `unreachable`; the worker's hello stays v3.
- **Tests:** `TestSSHWorkerCoreChangedPinRefusesBeforeAuth`,
  `TestSSHWorkerCoreOtherFailureIsNoChangedIdentity`,
  `TestProcessSetupTellsRefusalApart`, the changed-pin and closed-connection
  checks of `TestSSHProcessChangedPinNeverAuthenticates` and
  `TestSSHManagerUnprivilegedGateway`,
  `TestAChangedServerIdentityIsToldAndRecorded` (terminal and Files),
  `TestServerAccountKeyReachesTheWorkerAndIsMarkedUsed` and the page's
  sentence in `TestBrowserServersPage`.
- **Sabotage, both directions:** the worker sending its failure frame, the
  frame's limit lost, the gateway not reading the frame, the page or the
  record not told, the terminal's or Files' word dropped; and the other
  way, every failure named a changed identity by the worker, by the
  gateway's frame reading or in the record, and every refusal told to the
  page. The launcher and the manager dropping it, or the launcher naming
  every failure so, are mutations the SSH process lab runs in CI, since
  only a Linux sandbox runs them. Accepting a padded frame is caught only
  together with a raised frame limit: the frame reader refuses any payload
  first.

### Delivery (part 2b)

Once a minute the gateway reads the Activity entries after the cursor,
counts the few kinds that alert, and sends what it gathered as one message
on every channel set up.

- **Which entries alert,** and nothing else does:

  | Alert | Group | Entry | Page |
  | --- | --- | --- | --- |
  | the right password of someone who uses passkeys only was refused | Security | `sign-in-refused` at step `passkeys-only`, each refusal counted | Activity |
  | five wrong codes or more in a row followed a right password (since ADR 0033) | Security | `sign-in-refused` at step `code-wait`, each counted | Activity |
  | a passkey's counter went back | Security | `passkey-counter` | Activity |
  | ten sign-ins or more were refused within ten minutes | Security | `sign-in-refused` with a count of 9 or more | Activity |
  | a session ended because a server showed another identity | Security | `session-ended` with why `identity-changed` | Activity |
  | someone became an administrator | Security | `person-invited` or `role-changed` with role `admin` | Activity |
  | an account was recovered on the server's console | Security | `console-account-recovered` | Activity |
  | a backup was restored | Security | `restored` | Activity |
  | one person did more than Activity keeps of one person (since 29 December, ADR 0012) | Security | `record-limit` | Activity |
  | Activity is full, and entries less than 30 days old are leaving it (since 29 December, ADR 0012) | Security | `record-trimmed` with `young` | Activity |
  | entries left Activity before they were read for alerts (since 29 December) | Security | none: seen from the first entry's number | Activity |
  | Activity is not whole: entries were taken out or changed outside Keybash, or do not read (since 29 December, ADR 0012) | Security | `record-broken` | Activity |
  | where alerts go, or which are sent, was changed (since 29 December, below) | none: always sent | `alerts-channel-set`, `alerts-channel-off`, `alerts-groups` | Activity |
  | a request for access waits for an answer | Requests | `access-requested` | Requests |
  | a backup failed | Health | `backup-failed` | Backups |
  | a release list did not verify with the release key | Health | `release-unverified` | Installation |
  | a newer signed release is out | Health | `release-newer` | Installation |
  | a session did not start because of a fault in Keybash itself (since ADR 0031) | Health | `session-ended` with why `not-started` | Activity |
  | Keybash's own certificate ends soon, has ended, or a new one was not taken (since ADR 0037) | Health | `web-certificate-ends`, `web-certificate-ended`, `web-certificate-refused` | Installation |
  | a server shows a different certificate (since 28 December, below) | Security | `server-certificate-changed` | Servers |
  | a server's certificate has ended (since 28 December, below) | Health | `server-certificate-ended` | Servers |

  Activity writes a group's first refused sign-in alone, with count 1, and
  the rest of its ten minutes in one entry when they end: a later entry of
  9 or more is a group of ten or more. An account added on the console is a
  user, so it is no alert; made an administrator there, it is a console
  recovery. The first administrator is never an alert: no channel exists
  yet.
- **A newer release** gets an entry of its own, `release-newer` with its
  name, written by the daily check when it finds a signed release later than
  this copy's: once per release while the gateway runs, and again after a
  restart, as the check says it again (ADR 0013). Check now writes none: the
  administrator who pressed it sees it.
- **The cursor** is a third record beside the settings and secrets,
  `alert-cursor`, sealed under its own name: the last entry handled. It
  exists exactly while a channel is set up, or the records do not agree and
  are refused. Setting up the first channel starts it at that change's own
  entry, so nothing from before alerts; turning off the last forgets it, and
  nothing recorded while none was set up ever alerts. Only delivery moves
  it, forward only, never past the newest entry, and only once nothing it
  read waits to be sent. A restart reads again from it, so nothing is lost;
  a stop between a send and the cursor's move sends that message twice.
  The first pass comes a minute after a channel is set up, and at once
  after a start.
- **Gathered:** each pass makes at most one message, so at most one a
  minute. What waits from earlier passes joins it. Each kind says how many
  and since when, in the host's zone, with the date only on another day:
  "2 since 14:02 UTC", or "At 14:02 UTC" for one.
- **The text:** one kind is one sentence and its link:

  > Keybash (keybash.lan): a request for access waits for an answer. 2
  > since 14:02 UTC.
  > Open: https://keybash.lan/requests

  Several kinds are a count, then a line each, with one link per page,
  kinds of one page together. Every kind at once, with the longest name a
  host can have, stay under the sender's bound. A mail subject that
  the copy's name would make longer than 200 bytes says "Keybash:" alone;
  so does the test message's.
- **Bounded:** each kind has its own pace (since 29 December, below).
- **Delivered:** a message counts as sent when one channel took it. When
  none did, it is tried again after 1, 5, 15 and 60 minutes, then every
  hour; what arrives meanwhile joins it. A kind whose newest entry is a day
  old is dropped from it, and an entry a day old when read is passed over.
- **Groups:** a kind whose group is off is passed over, and dropped from a
  message waiting when its group is turned off.
- **Reading:** a part of 512 entries at a time, the block holding the first
  found by halving, since blocks are numbered one after another. A block
  that does not read is passed over, as the Activity page passes it.

Tests:

- `TestEachKindMakesItsAlertAndNoOtherEntryDoes`: every row above, the
  details that do not alert (a group of nine, another role or ending, a
  console account), and every other kind with any detail.
- `TestAlertsAreGatheredAndNameNothing`: one message on both channels for
  four kinds, word for word; no name, address, reason, command or setting
  in the text or subject; nothing new, no message; one kind, its sentence;
  both channels off and one set up again, nothing from between.
- `TestAtMostOneMessageAMinute` (mail alone),
  `TestAMessageIsTriedAgainThenDropped` (tries at minutes 1, 2, 7, 22, 82
  and 142; mail taking it while Telegram fails ends the tries; dropped
  after a day), `TestARestartCarriesOnFromTheCursor` (a real restart on the
  same store), `TestLateEntriesAndGroupsTurnedOffMakeNoAlert`,
  `TestTheLongestMessageFits`, `TestTheCursorAndTheReading` (every entry
  found by its number across blocks; a broken block passed over) and
  `TestADailyCheckRecordsANewerReleaseOnce`.
- `TestTheAlertRecordsAreCheckedLikeEveryRecord` covers the cursor too:
  missing, alone, swapped, tampered or malformed; and
  `TestBackupRestoresEveryRecordAndResetsMFA` carries the three records
  through a backup.
- **Sabotage, both directions,** each case failing its test: a name in a
  sentence, the cursor moved before delivery, a late entry counted, a group
  turned off ignored, no wait between tries, a message never dropped, the cursor started at zero,
  kept with no channel, made by delivery, moved back or past the newest
  entry, the records not required to agree, an entry skipped or the wrong
  block read, the wrong size of group, passkeys-only counted once, any role
  or ending alerting, a console account alerting, no reset when channels
  come and go, a newer release recorded on Check now or every time, no
  subject fallback, a link per kind, the date never shown, and a restart
  reading from the start; and the other way, every channel needed, Telegram
  alone counting, "sent to some" not counting, mail alone never delivered,
  the cursor moved only after a send, a group turned off dropping the
  others, a new administrator by role change lost, and the backup refusing
  the cursor.

### The page (part 3)

The Alerts page sits in the menu between Backups and Installation, for
administrators only; the address `/alerts` serves the workspace like every
page, and a role without it lands on its own first page.

- **Cards, then sheets:** a card for each channel says where alerts go and
  carries a mark: **Off**, **On**, or **Last send failed** in the amber of a
  warning. **Set up** (then **Change**) opens a sheet with the channel's
  fields; **Send a test** and **Turn off** appear once it is set up. Under
  them, **What is sent** holds the three switches side by side, and **Last
  sends** lists the newest 20 with fixed words for what went wrong, then
  what a message says, with an example built from this copy's own address.
- **Settings that do not read** (30 December 2026) are no settings that are
  off. Then no alert is sent, both cards say **Not read** and offer nothing,
  the menu carries the dot, and a note above them says that a copy from the
  Backups page brings them back.
- **One mark per channel:** `GET /api/alerts` now names each channel set up
  whose last send was not delivered (`failing`), so the card of the channel
  that failed is marked, not both. The menu's dot comes from
  `alerts_failed` in the session, as before.
- **Secrets:** a token or password leaves its field as it is sent, whether
  the answer is a save or a refusal, and when the sheet closes. A saved one
  is shown only as saved; its field is then optional, and empty keeps it.
- **Words, not codes:** each status has a sentence per channel ("Telegram
  refused the bot token", "the mail server refused the username or
  password"). A refused save says what each field must be, in the sheet.
- **A test follows itself:** the button says **Sending…** while the sender
  holds it, then **Test again in N s** for the ten seconds, and the notice
  says how it went. Polling stops when nothing waits.
- **Turning off asks first,** on the sheet every removal uses, and says the
  token or password is forgotten.
- **Just me** has nobody to ask for access, so the Requests switch is left
  out; its value is sent as it is.

Tests:

- `TestBrowserAlertsPage` drives the page against a gateway whose sender is
  a fake in the test file, held and answered by authenticated fixture
  controls: the menu's order; both cards off; a refused token in words and
  nothing saved; Telegram saved, changed with an empty token; a test held
  (**Sending…**, a second test refused), then delivered; a test refused, the
  mark on the card and the menu across a reload; mail refused as an address,
  then saved with recipients as typed; mail failing and then delivering
  while Telegram stays marked; Health turned off after ten minutes with a
  code; Telegram turned off, its mark gone and its token asked for again;
  Just me; and a phone's width. Every answer the page reads and every
  address it asks for is searched for the token and the password. Then the
  test reads what the sender received and what the store and Activity hold.
- `TestAFailedSendShowsUntilOneIsDelivered` checks `failing`: empty at
  first, the channel that failed alone, mail failing beside Telegram
  delivering, and cleared by a delivered send.
- **Sabotage, both directions,** 20 cases, each failing its test: a token
  or a mail password kept in its field after a refusal, the token in an
  address, `failing` naming every channel set up, every card marked when one
  channel fails, the menu's mark not following the page, the session's
  mark ignored, Alerts out of the menu, no `/alerts` address, a test's
  result never said, the wrong channel's words, a test button that never
  waits, Turn off without the sheet, the Requests switch in Just me; and
  the other way, a saved token required again, `failing` empty after a
  refusal, a view with a test badge refused, port 465 or a group's chat
  number refused by the page, and the Requests switch hidden from a team.

### A desktop's certificate (28 December)

Windows renews its RDP certificate about every six months, and nobody can
connect until an administrator has checked the new one on the server's own
screen (ADR 0003, ADR 0005). The gateway finds this within the hour, but only
the pages said so: an administrator who did not sign in heard of it from the
first person who could not work. Now Activity says it, and an alert comes
from that, as from everything else.

- **When:** a read, hourly or as a desktop opens, finds that the server shows
  another certificate than the one accepted, or still shows the accepted one
  after its end. A server that does not answer makes no entry: nobody could
  check it.
- **Once** for each accepted certificate, and once more when one that ended is
  followed by a new one, since then there is something to check. A server that
  goes back to the accepted certificate and changes again is told again, at
  most once in 24 hours, so one that alternates does not fill Activity.
- **After a restart** a server that still waits is told once more: what was
  told lives in memory, as what was read does. An entry the store did not take
  is written at the next read.
- **Never the fingerprint.** Neither the entry nor the alert holds the one that
  was read. An administrator brings it from the server's own screen, and must
  not find it on a page to copy.
- **Security** for a different certificate: a renewal is the usual reason, and a
  machine in the middle looks the same. **Health** for one that ended.
- **Not told:** that a certificate ends soon. Windows makes the next one by
  itself, and there is nothing to do before it has.

`TestARenewedCertificateIsToldOnce`, `TestAnEndedCertificateIsToldOnce`,
`TestADesktopStopsBeforeTheServerWhenItsCertificateChanged` and
`TestBrowserServersPage` check it.

### What silences the alerts (29 December)

Somebody who took an administrator's session, or an administrator who means
harm, has a reason to silence the alerts first. Three ways to do it quietly
are closed:

- **A code for each change.** A factor proved within ten minutes let the
  whole session change the alerts, so for ten minutes after any sign-in one
  could be turned off without a code. Once a channel is set up, each change
  needs a factor proved for it alone: `POST /api/reauth/once`, or
  `/api/reauth/passkey/once` with a passkey, allows the next change, once,
  within the ten minutes. A proof given for anything else allows none. A
  change that is refused or changes nothing uses none up. The first channel
  needs only a fresh proof: before it nothing can be silenced. New recovery
  codes, another phone and a passkey need the same (ADR 0022): made with a
  sign-in's proof, they would give the proof asked for here.
- **A change is always told.** Each is an alert of its own, in no group, so
  no switch turns it off. And the channel that was turned off, or whose
  settings were changed, gets a **last word** with the settings and the
  secret it had: that alerts were turned off here, or that where they go was
  changed, when, and that what was not sent yet is only in Activity.
  - It goes at once, and again after 1, 5 and 15 minutes while the service
    cannot be reached or is busy. A refusal ends it.
  - The secret it needs stays in memory until then, 21 minutes at most, and
    nowhere else. A restart forgets it.
  - At most three wait for each channel, the first ones, since those go where
    people were reading; one leaves every ten seconds. They are not among
    the last sends, which speak of the channels as they are.
- **A pace for each kind.** Thirty messages an hour for all kinds together
  let one kind use them up: refused sign-ins, which anybody can cause, could
  keep a new administrator quiet for an hour. Now each kind has five messages
  a minute apart, then one every quarter of an hour. A message goes when a kind
  is due, and carries what else waits with it. When more of a kind may wait,
  the message says until when.

A channel that failed is also not waited for once it is mended: when settings
are saved, or a test or any other send is delivered, what waits is sent at
the next pass, not up to an hour later. And a clock that was set back holds no
message longer than its wait.

**What this does not stop:** for the ten minutes after a sign-in, whoever has an
administrator's session can still do what needs a fresh proof, such as inviting
another administrator, who then has factors of their own. Those are among the
changes these alerts tell about, and nothing in that session silences them.

`TestAChangeOfTheAlertsNeedsItsOwnCode`,
`TestAPasskeyConfirmsAChangeOfTheAlerts`, `TestASilencedChannelHearsOfIt`,
`TestALastWordIsTriedAgainThenForgotten`, `TestEachKindHasItsOwnPace`,
`TestAMendedChannelSendsAtOnce`, `TestASessionAloneCannotSilenceTheAlerts`,
`TestASetClockHoldsNoAlert` and `TestBrowserAlertsPage` check it.
Sabotage, 52 cases in both directions, each failing its test: among them any
fresh proof taken, a proof used twice, a code for alerts that proves nothing
else, the first channel asking too, the change put in a group, the last word
with the new settings, tried for ever or after a refusal, a kind carried along
that pays for it, one pace for all, and a pass writing its old wait back.

## Tests, when built

- **The sender:**
  - Telegram sends one message to the chat, refuses with fixed sentences
    that never hold the token, and connects to nothing else;
  - mail goes only over verified TLS, refuses a server without STARTTLS or
    with a certificate that does not verify, and reaches only public
    addresses on 465 or 587;
  - settings and text are checked before connecting: no header through a
    setting, at most ten recipients, bounded sizes;
  - it runs only from its socket and keeps nothing.
- **The gateway:**
  - each kind above makes exactly its alert, and no other entry makes one;
  - no name, address or typed reason reaches the text;
  - gathering, each kind's pace, retries, the 24 hours, and a restart that
    carries on from the cursor;
  - settings need fresh proof and an administrator; secrets are never
    returned; turning off forgets the secret; Activity records each change.
- **The units, on a real systemd:** the socket's owner and mode, the
  sandbox, and the denied addresses.
- **Browser:** set up each channel, send a test, see a failed send, turn a
  channel off.
- **Sabotage, in both directions:**
  - **Weakening:** a name in the text, a private address dialled, STARTTLS
    skipped, a certificate not verified, a secret returned, a change without
    fresh proof, a token in an error.
  - **Over-tightening:** an alert dropped while one channel still works, a
    public mail server refused, a test refused to an administrator.
