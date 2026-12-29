# 0028 — A browser you signed in with counts on its own

Date: 2026-12-24. Status: accepted and built. It answers the second point of
the lab try behind a VPN gate, of the same day. The
maintainer asked for the safest choice in each case (7 December).

## Context

Sign-in attempts are limited so that passwords cannot be guessed: on an
exposed gateway 30 a minute from one address, five a minute at one name from
one address, and 30 a minute at one name from all of them
(`LAN-INGRESS.md`). The address is the connection's own.

Behind a gate, or a VPN that hides its clients, that address is one for
everybody. Then the limits protect the wrong way round:

- **One device keeps everyone out.** After 30 wrong sign-ins in a minute from
  any device behind the gate, the next person is told to wait, whoever they
  are, and again the next minute for as long as it goes on. Passkeys, invites
  and password resets were in the same count.
- **Passkeys had a second such place.** Eight challenges may wait for one
  address, so one device that asks for eight keeps every other from asking.
- **A name can be spent from anywhere.** 30 attempts a minute at one name from
  several addresses keep that person out, gate or no gate.

Raising the limits would help the guesser as much as the people.

## Decision

**A browser that signed a person in completely is known for that person for 30
days, and its attempts to sign in as them count on their own:** five a minute
for that browser, in place of the address's and the name's counts. Complete
means with the second factor or a passkey; the password alone makes no known
browser. Every other browser counts as before.

**The mark opens nothing.** It is a cookie, `__Host-keybash-browser`: Secure,
HttpOnly, SameSite=Strict. The password and the code, or the passkey, are
asked for as always. Whoever stole it gets five guesses a minute at one
person's password, no more than any browser has from an address of its own.

**The mark is signed, not stored.** It holds the account's ID, when it ends, a
random number, a keyed digest of the account's password hash and phone, and an
HMAC over all of it, under a key of its own derived from the instance key. So
there is nothing to keep, to fill or to clean up, and it lives through a
restart and an update. A new password, a reset one, and a new or removed phone
make every earlier mark an unknown browser's, and so do a block and a deleted
account. The browser that just set a new password gets a new mark, since it
showed the old one and a factor.

Since ADR 0032 the HMAC also covers the browser's page key, which other programs
on the same host never see: the cookie alone is an unknown browser's.

**It tells nobody whether a name exists.** The signature is checked before
anything is looked up, so a made-up mark takes the same work whatever it names.
A real one tells its own person's browser only what it knows.

**It is for one person.** With another name, or another person's passkey, the
browser counts like any other. When someone else signs in completely on it, it
is theirs.

**A known browser has a waiting passkey challenge of its own**, one at a time,
beside the eight of its address. The 256 in all stay, for everybody else's.

**What strangers fill is theirs alone.** Names and addresses that people who
have not signed in choose are counted in a table of their own, and no more than
32 of their requests wait for a password to be checked. So however many of them
come, a known browser waits a few seconds at most, and whoever is signed in
confirms and changes things as before. (Added on 2026-12-29: until then one full table, and
one long queue, kept everybody waiting.)

**Codes count apart from sign-ins.** Invites and resets have 30 attempts a
minute for each address of their own. The codes have 256 random bits, so this
limit is there for the work each attempt costs, not against guessing. Since ADR
0033 only wrong ones count, and the wrong phone codes of a sign-in count for a
known browser apart too.

## Consequences

- Behind one shared address, people sign in on browsers they used before,
  whatever another device there does. The same holds against guesses at their
  name from many addresses, and on a gateway only this computer reaches.
- **A browser nobody signed in with yet still waits** while someone floods the
  shared address: a new laptop, a private window, cleared cookies, or the first
  sign-in after 30 days. Only telling the people behind the gate apart ends
  that; reading their addresses from a gate the administrator names is a
  change of its own (ADR 0029).
- Signing out leaves the mark. It holds no name, but on a shared computer it
  shows the next person that someone with a certain account ID signed in here.
- The session itself is as before: a mark is never read once a person is
  signed in, and ends no session and starts none.

## Rejected alternatives

- **Higher limits, or none for a gate's address:** as good for the guesser.
- **`X-Forwarded-For` from anyone:** whoever writes it chooses their own count.
- **Marks kept in the account's record,** as Rootwell does for its one owner:
  each sign-in would write the record, and everybody's browsers would need
  room, an order and forgetting. A signature says the same with nothing kept.
- **Tying the mark to the account's revision:** a new role or new recovery codes
  would then forget every browser for no reason.
- **Letting a browser that spent its five attempts go on to the common ones:**
  whoever stole a mark would have both.
- **Letting right passwords go uncounted:** someone who has only the password
  could then start sign-ins without end.
