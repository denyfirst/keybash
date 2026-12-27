# 0037 — Keybash's own certificate

Date: 2026-12-27. Status: accepted; part 1 is built, part 2 is not.

## Context

Keybash is opened with a certificate the server's administrator brings: their
organization's own, or a public one. It is copied to `/etc/keybash/tls` at the
install, and until now that was the last anyone heard of it:

- Keybash read it when it started and never again. A renewed one needed a
  restart, which closes every open session, and a renewal that ran by itself
  changed nothing until somebody restarted Keybash.
- No page said until when it is valid, and nothing warned. Keybash tells
  browsers to come back over HTTPS only (HSTS), so on a DNS name, once the
  certificate has ended, a browser offers no way on. The first sign would have
  been that nobody can open Keybash.
- A Keybash whose certificate had ended did not start, and an upgrade of it
  was refused.

Servers, and the sessions on them, never use this certificate: it is only for
the browser's way to Keybash.

## Decision

**Keybash looks at the two files once a minute and takes a new pair while it
runs.** A connection that begins after that is shown the new certificate. One
that is open goes on under the certificate it began with, so no session
closes.

**A pair that would lock people out is not taken.** The certificate must load
with its key, be for a website and for the address people open, have a kind of
key browsers take (ECDSA P-256 or P-384, RSA of 2048 to 8192 bits), and be
valid now. Otherwise the pair in use stays. The page, Activity and the journal
say which of ten reasons it is, and an alert says that it happened. Files are
copied one after the other, so a pair is refused only at the second look that
finds the same contents. One that is not valid yet is taken on its first day.

**Installation shows it to administrators:** from when until when, drawn as a
line with today's mark, who signed it, its fingerprint, why new files were not
taken, and how to replace it.

**The end is told of in good time.** Activity and a Health alert say it a month
ahead, a week ahead, a day ahead and when it comes, and administrators see it
above Your servers from the first of these on. The month is a quarter of the
certificate's life where that is shorter, so a certificate of 47 days that is
renewed with a third of its life left is never told of. Each is told once. The
step reached is told once more after a restart, since only memory holds it.

**A Keybash whose certificate has ended starts, and is upgraded.** So does one
whose certificate is not valid yet, as after a server's clock went wrong.
Browsers judge the certificate by their own clocks, and a Keybash that does not
run could tell nobody why, or send an alert. The installer still refuses such
a certificate: there is nobody yet whom that would keep out.

**No TLS session is resumed.** A browser that resumed one would go on by the
certificate it knew before, whatever took its place. Every new connection does
a whole handshake.

**Part 2, not built:** an administrator replaces the certificate on
Installation, with a fresh code: by a request whose private key is made on the
server and never leaves it, or with a pair they have.

## Why this is safe

- Keybash only reads the files. The gateway's unit may write in its data
  folder alone, so a gateway somebody broke into cannot put another
  certificate there.
- Who can write the files could restart Keybash with them before, and has
  Keybash's private key already. Now the change is in Activity and names no
  person, because a file does not say who wrote it.
- The private key is read into memory once a minute, where Keybash holds it
  anyway, and the text is wiped after each look. Files of more than 64 KiB are
  not read.
- Everything the card shows is in the certificate, which Keybash shows every
  browser before anybody signs in. The words about it are for administrators
  only, and an answer with a word the page does not know is not drawn.
- The issuer's name is somebody else's text: it is one line of at most 120
  characters that print.

## What it costs

A whole handshake for a connection that would have resumed one. Measured on
one PC over loopback, it was no slower with an ECDSA key, and one to two
milliseconds slower with a 2048-bit RSA key. A session is one connection, so
nothing inside a terminal, a desktop or a file transfer changes.

## Evidence

- Each reason, the ends of every rule, a swap in two halves, a refusal told
  once, a certificate that waits for its day, and the steps for lives of 397,
  47, 6 and 2 days: `TestEveryProblemIsNamed`, `TestTheEndsOfAnRSAKey`,
  `TestANewPairIsTakenOnceBothFilesAreThere`,
  `TestARefusalIsToldOnceAndTheOldPairStays`,
  `TestACertificateNotValidYetIsTakenWhenItIs`, `TestWhatKeybashStartsWith`,
  `TestHowNearItsEndIs`, `FuzzAPairIsWholeOrRefused`.
- Over the gateway's own HTTPS server, an open connection goes on, a new one
  is shown the new certificate, and none is resumed
  (`TestANewCertificateIsShownWithoutARestart`).
- What Activity, the alerts and the pages say, and to whom:
  `TestANewCertificateIsTakenWhileKeybashRuns`,
  `TestARefusedCertificateIsToldOf`, `TestTheEndIsToldOfInGoodTime`,
  `TestAStartNearTheEndSaysSo`, `TestWhatCouldNotBeRecordedWaits`,
  `TestTheCertificateIsForAdministrators`,
  `TestThePageKnowsEveryReasonACertificateIsRefused`; in a browser,
  `TestBrowserOwnCertificate`.
- On an installed host, `scripts/install-lab.sh` puts files there that the
  gateway's account may not read, then lets it: the first are refused in
  words, the second are served by the same process.

## Considered

- **Reading the files for each new connection:** a file half copied, or gone,
  would be what a visitor meets.
- **A signal, or `systemctl reload`:** one more step to forget, and it says
  nothing to whoever sent it when the pair is wrong.
- **Watching the folder for changes:** faster by less than a minute, with
  another way to fail that nobody would see.
- **Taking a certificate that has ended when the one in use has ended too:**
  it would help nobody.
- **Getting a certificate from a public authority by itself (ACME):** Keybash
  would need a way out to the internet, and the authority a way in, or a hand
  on the organization's DNS. A tool on the server does it already, and Keybash
  now takes what it renews.
