# 0034 — The mail password stays with its server, and tests and answers have an end

Date: 2026-12-27. Status: accepted and built. It amends ADR 0024.

## Context

Alerts by e-mail need the password of a mail account. The page never gets that
password back, so when an administrator changes something else on the form, an
empty password field tells Keybash to keep the one it has. Three things around
this fell short:

- **It was kept whatever else changed.** With another mail server typed and the
  password left empty, the next message signed in at the new server with the old
  one's password. A slip of the hand could do it. So could somebody with an
  administrator's session and one fresh code: they never see the password on
  the page, but they could have it sent to a server of their own.
- **Test messages had no end.** They were ten seconds apart, over eight thousand
  in a day. A test asks for no code, so a stolen session alone could bury the
  inbox that alerts go to.
- **Neither had a mail server's answer.** The sender has 25 seconds for a
  message, and took in whatever the server sent in that time. A single endless
  line could use up the sender's memory.

## Decision

**A saved mail password is kept only for the server, port and username it was
given for.** With another one of these and no password, the gateway refuses the
change, says so with an answer of its own (409) and changes nothing: alerts go
on through the server set up before. The page knows it first: as soon as one of
the three differs from what is saved, the password field is required and the
line under it says why. Typing the old values back keeps the password again,
and so does changing only the sender or the recipients.

The bot token needs no such rule. It only ever goes to `api.telegram.org`,
whichever chat the messages are for.

**At most twenty test messages go in any 24 hours**, for all administrators and
both channels together, besides the ten seconds between two. The next one waits
until the first of the twenty is a day old; the answer and the page say how
long that is. A refused test is not counted. Alerts are not tests, and go on.

**One delivery reads at most 256 KiB from the service**, its TLS handshake
included. The count is on the connection itself, so it holds before TLS, during
the handshake and after it, on both ports and for Telegram. Past it the
delivery ends at once and the page says that the server gave no answer Keybash
could use. An ordinary delivery reads a few kilobytes.

## Consequences

- Moving alerts to another mail server, port or username always needs the
  password typed, even when it is the same one.
- Somebody with a stolen session can use up the day's tests, so that an
  administrator cannot send one. Every test is in Activity with who sent it.
- The count of tests is in memory, like the list of the last sends. A restart
  begins it again; only root can restart Keybash.
- A change made by somebody else while the form is open can lead to the
  refusal too. The form then asks for the password.

## Rejected alternatives

- **Forgetting the password with any change:** a new recipient would mean
  typing it again for nothing, and people would keep it somewhere handy.
- **Keeping it for the same server whatever the port or username:** another
  port can be another service, and the password belongs to one username.
- **A code for every test:** a test goes only to a channel already saved, so
  there is little to protect but the inbox, and the limit does that.
- **Counting tests in the database:** it would write a record for each to stop
  only somebody who is already root.
- **A bound on each line or reply:** a server can send short lines for ever.
