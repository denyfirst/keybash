# 0037 — Keybash's own certificate

Date: 2026-12-27. Status: accepted and built, in two parts: the files on the
server, then the page.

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

### Part 2: replacing it on the page

An administrator replaces the certificate on Installation, with a fresh code
(a second factor proved within ten minutes), in one of two ways.

**A request.** Keybash makes the private key and a certificate request for the
address people open. The administrator sends the request to their authority and
puts its answer in place on the same card. The key is never shown and never
leaves the server. This is the way the page recommends. The key is RSA of 3072
bits unless they choose ECDSA P-256: an authority can set a smallest key size
in bits, and may then refuse the shorter ECDSA key. One request waits at a
time, and deleting it deletes its key.

**A certificate and its private key** made elsewhere, as files or pasted, in
any order. Keybash finds which certificate the key belongs to, puts the ones
between it and the authority in their order, and leaves out any other. A
`.pfx` or `.p7b` file is not read: `INSTALL.md` says how to turn it into PEM.

**A new certificate is on trial for one minute.** What the files are refused
for is refused here at once, in words. But whether a browser trusts the
authority behind a certificate, only a browser can say, and a mistake there
would lock everybody out, the administrator too. So Keybash shows the new one
to every connection that begins from then on, and keeps it only when the
browser that gave it has come back, in the same sign-in, over a connection
that began with the new certificate. If none does within a minute, the one
from before is back by itself. Where the browser takes it, this is over in
less than a second.

**The last one put there is used,** on the page or in the files. Keybash keeps
the pair from the page in its database, with a digest of what the files held
at that moment and of when each was last written. Files that hold something
else later, or were written again as they are, are newer: they are taken, and
the pair from the page is forgotten with its key. So are files that are right
once the pair from the page has ended. At a start, one
that is right goes before one that is not, so files that are wrong or gone do
not stop a Keybash that has a pair from the page. Nor do they stop its
upgrade: the certificate, without its key, stands beside the database, where
`upgrade.sh` sees it.

Activity says who made or deleted a request, who gave a certificate and in
which way, and that one did not stay.

## Why this is safe

- Keybash only reads the files. The gateway's unit may write in its data
  folder alone, so a gateway somebody broke into cannot change what root put
  there, and a newer pair there is always taken.
- The private key of a pair from the page, or of a request, is in the database
  under the instance key, like every server's key and password. No answer of
  the gateway holds it, and once it is deleted or replaced it leaves the file
  (ADR 0035). Backups hold it as they hold the others.
- Replacing the certificate gives an administrator nothing to stand between
  people and Keybash with. Whoever has a certificate for its address that
  browsers take could do that without giving it to Keybash.
- An administrator whose own browser knows an authority that other devices do
  not can still put a certificate in place that those refuse. The page says to
  look from another device. The same can come from a certificate given without
  the ones between it and its authority: a browser that met them elsewhere
  takes it, and another does not. So the card says it when Keybash has only the
  certificate itself. It is no refusal, since an authority may sign directly.
  Root undoes it by copying the right files, or with
  `touch` when they are there already: they are newer, and are taken within
  two minutes.
- Only the sign-in that gave the certificate can keep it, and only over a
  connection that was shown it. Another administrator's page cannot, nor can a
  connection from before.
- The entry in Activity is written before any browser is shown the new
  certificate. If it cannot be written, nothing changes.
- A gateway that stops during the minute starts with the one from before.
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
- The way back from a certificate that locks others out, and what is shown once
  the page's has ended: `TestTheServersOwnFilesWrittenAgainAreNewer`,
  `TestAnEndedPairFromAPageGivesWayToTheFiles`,
  `TestTheServersOwnFilesAreTheWayBack`.
- A request and its answer, a pair in any order, a trial kept and undone, and
  what Keybash starts with beside every state of the files:
  `TestARequestIsForWhatPeopleOpen`, `TestWhatAPersonGivesBecomesAPair`,
  `TestATriedPairIsKeptOrUndone`, `TestWhatKeybashStartsWithBesideAKeptPair`,
  `TestWhichPairAConnectionWasShown`, `FuzzWhatIsGivenIsWholeOrRefused`.
- Who may, what is refused, what is recorded and when, a restart in the middle
  of a trial, and newer files:
  `TestACertificateIsAskedForAndPutInPlace`,
  `TestACertificateNoBrowserTakesIsUndone`,
  `TestWhoMayReplaceTheCertificate`, `TestWhyAPairFromThePageIsNotTried`,
  `TestNewerFilesTakeThePagesPlace`, `TestAnOlderPairsEndTakesNoNewerOne`,
  `TestARequestIsDeletedWithItsKey`,
  `TestTheCertificatesRecordIsCheckedLikeEveryRecord`,
  `TestTheLongestCertificateRecordReadsBack`; over the gateway's own
  HTTPS server, `TestTheServerKnowsWhichCertificateAConnectionWasShown`.
- `TestBrowserReplaceCertificate` drives a browser that checks certificates as
  a person's does. It refuses an answer given without the certificate between
  it and the authority, and the one from before comes back; it takes the same
  answer given with it.
- `TestOperatorCatalogCLIUnprivilegedTLS` does it with the installed program
  under its own account, then breaks both files: the upgrade's check and the
  next start go by the certificate from the page. It writes both again as they
  were, and the start after shows the server's own.
- On an installed host, `scripts/install-lab.sh` puts files there that the
  gateway's account may not read, then lets it: the first are refused in
  words, the second are served by the same process.

## Considered

- **A command that forgets the pair from the page:** one more thing to know in
  the hour when nobody gets in. Writing the files again is what people try.
- **Going by when the files' place was last changed, not their contents:** some
  backup programs change that every night, and would take the page's pair away.
- **Reading the files for each new connection:** a file half copied, or gone,
  would be what a visitor meets.
- **A signal, or `systemctl reload`:** one more step to forget, and it says
  nothing to whoever sent it when the pair is wrong.
- **Watching the folder for changes:** faster by less than a minute, with
  another way to fail that nobody would see.
- **Taking a certificate that has ended when the one in use has ended too:**
  it would help nobody.
- **Writing the page's pair into `/etc/keybash/tls`:** the gateway would need
  to write where root's settings are.
- **Asking "do you still see this page?" instead of the trial:** the page that
  is open goes on over its old connection, so the answer would prove nothing.
- **Letting an administrator keep one their browser refused:** it is how
  everybody is locked out. Root can still put any fitting pair in the files.
- **Reading `.pfx` on the page:** its passphrase would be one more secret to
  send, and the format one more thing to parse beside the instance key.
- **A second administrator's yes (ADR 0019):** a new certificate gives nobody
  access, and one that has ended keeps everybody out until it is replaced.
- **Getting a certificate from a public authority by itself (ACME):** Keybash
  would need a way out to the internet, and the authority a way in, or a hand
  on the organization's DNS. A tool on the server does it already, and Keybash
  now takes what it renews.
