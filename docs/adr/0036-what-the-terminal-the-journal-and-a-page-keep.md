# 0036 — What the terminal, the journal and a page keep

Date: 2026-12-27. Status: accepted and built. It amends ADR 0003 (the size of
an RSA key a server may have).

## Context

Four small things were found while Keybash was read through before its first
release:

- The installer shows the bootstrap code and the instance key's recovery code
  "once, to the terminal only", as its header and `INSTALL.md` said. Nothing
  held it to that: with its output sent to a file, both codes stayed there.
  The recovery code opens every backup.
- Go's HTTPS server has a line of its own for every connection that fails its
  TLS handshake. Whoever reached the port could write to the server's journal
  as fast as they could connect, and push older lines out of it.
- A page emptied its password and code fields the moment it went out of view.
  Somebody who fetched the password from another tab, or looked at another
  app on the same phone, came back to empty fields.
- A server's certificate had to have an RSA key of 2048 bits or more, with no
  upper end but the certificate's own 32 KiB.

## Decision

**The installer needs a terminal for its codes.** When its output is not one,
it refuses as its last check before the first change, and says why. The other
checks come first, so somebody without a terminal still learns what else is
wrong. There is no option to go on without one.

**The HTTPS server writes ten messages a minute.** Each is one line of at most
4 KiB, with everything that does not print written as an escape, so no part
of it can pass for a line of its own. The rest are counted, and the count goes
out with the next message that is let through. The message of a failure in
Keybash's own code has ten a minute of its own, so strangers cannot use up the
room for the one that matters.

**A page keeps what is typed for five minutes out of view.** After that it
empties the fields, by a timer, and by the clock when it comes back, since a
browser may run no timer in a hidden tab and none runs while a computer
sleeps. A clock that went back counts as too long. Sending a form, leaving the
page and signing out empty them at once, as before. The authenticator's key
and its QR code still go the moment the page is out of view: they are shown,
not typed, and one press shows them again.

**A server's RSA key has 2048 to 8192 bits.** Go's own TLS takes none above
that, so such a server could be approved and never reached. The keys Keybash
signs in with over SSH have the same two ends already.

## Why this is safe

- A password typed and left shows as dots, and a script on the page could
  read it while the page was in view just as well. What five minutes add is
  somebody at the unlocked computer who sends the form; they could already use
  the session beside it.
- What the server leaves out is only what Go says of connections. Sign-ins,
  refusals and changes are in Activity, which this does not touch, and refused
  desktops have a line of their own.

## Evidence

- `scripts/install-lab.sh` runs the installer on a terminal, as a person does,
  and reads the codes from it. The same install with its output in a file is
  refused by name, with nothing changed and nothing written; an installer
  without that check fails the lab.
- Forty connections without TLS leave ten lines, a visitor is served, and a
  failure of a page is still written (`TestTheServersOwnMessagesAreBounded`).
  The rules one by one: `TestStrangersWriteTenLinesAMinute`,
  `TestAPanicHasRoomOfItsOwn`, `TestAMessageIsOneBoundedLine`,
  `FuzzAMessageIsOneBoundedLine`.
- `web/away.test.mjs` for the five minutes; in a browser, on the sign-in and
  password pages, `TestBrowserDurableCustody` and `TestBrowserPasswordLogin`.
- Keys of 2047, 2048, 8192 and 8193 bits
  (`TestCheckTakesWindowsOwnCertificateAndNothingWeaker`).

## Considered

- **Writing the codes to a private file when there is no terminal:** a file
  that opens every backup, on the server the backups are for, which somebody
  has to remember to delete.
- **An option to print them anyway:** it would end up in the script it was
  meant to be kept out of.
- **Writing no message of the server's at all:** a certificate that browsers
  refuse, and a failure in Keybash, would leave nothing to look at.
- **Keeping what is typed for as long as the page is open:** a tab forgotten
  on a shared computer would hold a password for days.
