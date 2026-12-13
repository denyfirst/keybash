# 0024 — Alerts by e-mail and Telegram

Date: 2026-12-13. Status: proposed. It is item 5 of the roadmap approved on
27 November ("alerts outside Keybash, by e-mail and Telegram, following
Rootwell's design"), in the order approved on 10 December: after passkeys,
before OIDC. The maintainer asked for the safest choice in each case
(7 December); the choices below follow that rule. ADR 0023 is kept for the
Business edition's owner (ADR 0020).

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
  - ten refused sign-ins or more in one ten-minute group, for one person or
    from one address (Activity already groups them so);
  - a session ended because the server showed another identity;
  - someone became an administrator: invited as one, made one, or added on
    the server's console;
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
  cursor, so nothing is lost or sent twice. An entry more than 24 hours old
  is passed over: an alert that late helps nobody.
- **Gathered:** what arrives within a minute goes in one message, counted
  by kind. At most one message a minute.
- **Bounded:** at most 30 messages an hour. Past that, one message says
  "More alerts this hour: open Activity", and nothing more goes until the
  hour ends. A flood of refused sign-ins cannot become a flood of messages.
- **Delivered:** a message counts as sent when at least one channel took
  it. When none did, it is tried again after 1, 5, 15 and 60 minutes, then
  every hour, and dropped after 24 hours. The page lists the last 20 sends,
  tests included, with fixed words for what went wrong.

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
  - at most 30 seconds, 64 MiB and 16 tasks, inside `keybash.slice`.
- **Its network:** the kernel denies it the update checker's list
  (`servicepolicy.CheckerDeny`): this machine, private, shared, link-local
  and the other special ranges. It cannot reach the servers or the gateway.
  In code it dials only public addresses, on 443 for Telegram and on 465 or
  587 for mail.
- **One message, then gone:** the gateway hands it one channel's settings,
  that channel's secret and the text, all bounded. It checks them again,
  sends, answers with one status byte, and exits. It keeps nothing.
- **Why a separate process:** the gateway gains no way out. A flaw in mail
  or TLS handling runs in a process that holds one message and one secret,
  and can reach only public addresses.

### Settings and secrets

- **Administrators only** set alerts, on a new **Alerts** page in the menu,
  beside Backups and Installation. In Personal mode that is the owner.
  Approvers, auditors and users see none of it.
- **Sealed like every record.** The settings are one record; the mail
  password and the bot token are another, opened only to send. A backup
  keeps both, sealed, as it keeps server passwords.
- **Never shown:** the page never gets a secret back. It shows that one is
  saved, and an empty field keeps it.
- **Fresh proof:** saving a channel, turning one off, and changing the
  groups all need fresh proof, so a stolen session can neither send alerts
  elsewhere nor silence them. Turning a channel off forgets its secret.
- **Activity** records each change, with who made it and which channel or
  group, and never a secret, address or recipient.
- **A test message** needs a signed-in administrator only: one at a time,
  and at most one every ten seconds.
- **A failed send:** a dot on Alerts in the menu until a send succeeds.

## Order of work

1. **Part 1, the sender:** `keybash send-alert`, its two units, the network
   rules at both ends, and the Telegram and mail clients. Tests use a fake
   Telegram and a fake mail server on loopback, reached through a test-only
   seam. CI's service lab checks the units on a real systemd.
2. **Part 2, the gateway:** the two records, `/api/alerts`, the cursor over
   Activity, gathering, the limits and retries, and Activity's new kinds.
3. **Part 3, the page:** Alerts, with its browser test; GUIDE, INSTALL and
   the upgrade steps.

## Consequences

- **Faster answers:** an approver hears of a request within a minute or
  two; an administrator hears when someone knows a password they should
  not.
- **Fixed sentences leave the server:** to the mail server named, and
  through Telegram, with the copy's name in the link. Nothing else does.
- **A live host compromise** reveals the mail password and the bot token,
  as it reveals server passwords. A stolen database or backup does not.
- **Up to a minute late,** more when a channel fails, and nothing while the
  gateway is stopped.

## Limits

- **Keybash cannot say it is down:** a stopped gateway sends nothing. An
  outside monitor is needed for that.
- **One set of channels for the installation:** an approver hears of a
  request only through the shared chat or the shared list of addresses.
  Alerts to each person's own address would be their own decision.
- **No private mail server:** a company mail server on a private network
  is not reachable. Opening one would be root's choice at installation, and
  its own change.
- **No webhooks** (Slack, Teams), no SMS, no plain SMTP without TLS.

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
  - gathering, the hourly bound, retries, the 24 hours, and a restart that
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
