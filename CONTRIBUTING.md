# Contributing to Keybash

Thank you for looking. Keybash is a Denyfirst product: a self-hosted gateway
that holds the keys and passwords to other people's servers, so security
comes before convenience in everything here. How the project is built and
checked is in [`docs/ENGINEERING.md`](docs/ENGINEERING.md), and what must
always hold is in [`docs/SECURITY-INVARIANTS.md`](docs/SECURITY-INVARIANTS.md).

## Security problems

Please do not open a public issue.

- **Preferred:** GitHub's private vulnerability reporting. Open this
  repository's *Security* tab, then *Report a vulnerability*. Only you and
  Denyfirst see the report, the discussion and the fix until it is
  disclosed.
- **Alternative:** email `security@denyfirst.dev`. You may encrypt it with the
  key at [`https://denyfirst.dev/pgp-key.txt`](https://denyfirst.dev/pgp-key.txt).
- **The key's fingerprint:**

      75B7 A18A 8971 5E37 75DB  CA2E A8D9 94D1 221A A045

  Check the key against this fingerprint, not against the site alone.
- **Leave out real secrets.** No real passwords, keys or server addresses: a
  synthetic one shows the problem just as well.

## What is welcome

- **Bug reports:** what you did, what you expected, what happened, and the
  version. Leave out secrets, host names and addresses.
- **Ideas and questions:** an issue is fine. Say what you are trying to do;
  the answer may already be on a page.
- **Documentation fixes** you point out: Denyfirst writes them in.

## Keybash's code is written by Denyfirst

Pull requests with code from outside Denyfirst are closed unmerged, with
thanks. Describe the bug or the idea in an issue instead; if it fits, it is
written here. There are two reasons:

- **Security.** Keybash holds the keys and passwords to other people's
  servers. Every line it ships is written and reviewed by the people who
  answer for it. A change from outside can hide a weakness that review
  misses.
- **Rights.** Keybash has a free edition, this repository, and a Business
  edition built on top of it in a private repository
  ([ADR 0020](docs/adr/0020-free-and-business-editions.md)). Denyfirst can
  ship Keybash's own code in both only because Denyfirst wrote all of it.

Third-party libraries come in as dependencies under their own licences,
listed in [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md).

Everything in this repository stays free. No feature ever moves from it to
the Business edition (ADR 0020).

## The names

The code is AGPL-3.0; the names "Keybash" and "Denyfirst" belong to Denyfirst
and are not part of that licence. See [`TRADEMARKS.md`](TRADEMARKS.md).
