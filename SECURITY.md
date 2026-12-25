# Reporting a security problem

Keybash holds the keys and passwords to other people's servers. If you think
you have found a weakness in it, please do not open a public issue.

- **Preferred:** GitHub's private vulnerability reporting.
  [Report a vulnerability](https://github.com/denyfirst/keybash/security/advisories/new),
  or open this repository's *Security* tab and choose it there. Only you and
  Denyfirst see the report, the discussion and the fix until it is disclosed.
- **Alternative:** email `security@denyfirst.dev`. You may encrypt it with the
  key at [`https://denyfirst.dev/pgp-key.txt`](https://denyfirst.dev/pgp-key.txt).
- **The key's fingerprint:**

      75B7 A18A 8971 5E37 75DB  CA2E A8D9 94D1 221A A045

  Check the key against this fingerprint, not against the site alone.
- **Leave out real secrets.** No real passwords, keys or server addresses: a
  synthetic one shows the problem just as well.
- **Try it on an installation of your own,** never on somebody else's.

## What helps

The version (the Installation page shows it), what you did, what Keybash
should have refused, and what it did instead. A few steps that show it are
worth more than a long description.

## What counts

Anything that breaks a line of
[`docs/SECURITY-INVARIANTS.md`](docs/SECURITY-INVARIANTS.md), for example:

- signing in, or opening a server, without the password, the second factor or
  the approval it needs;
- access that goes on after it was blocked, removed or ran out;
- a saved key or password that shows in a page, a log, an error or a backup;
- a connection outside the networks the installation names, or to a server
  whose identity has changed;
- something done that Activity does not say, or says of another person;
- somebody who has not signed in stopping Keybash for everyone else;
- a release or an update that passes its checks and is not Denyfirst's.

What Keybash is known not to do yet is in
[`docs/STATUS.md`](docs/STATUS.md). A limit that turns out worse than it is
written there is worth a report too.

## Which version is fixed

The newest release. An older one is not fixed on its own: update to the newest.
No release is published yet, and until then it is `main`.

## What happens then

Denyfirst tries to reproduce it, tells you what came of it, and agrees with you
when it is made public, once a fix is out. No fixed time is promised before it
is clear how serious it is.
