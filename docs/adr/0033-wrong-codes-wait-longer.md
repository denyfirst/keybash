# 0033 — Wrong codes wait longer, and the person does not wait for them

Date: 2026-12-27. Status: accepted and built. It amends ADR 0022 (what follows
a change to a person's factors), ADR 0024 (one more alert) and ADR 0028 (what a
known browser counts on its own).

## Context

The second step of a sign-in is there for the day a password is stolen. It has
to hold against someone who has the password and not the phone, and it must not
give that person a way to keep the owner out. Four things fell short:

- **Guessing went on for ever.** Five codes a minute were read for each person,
  every minute. A phone's code has six digits, and three of them are right at
  any moment, so whoever kept at it for a day had a chance of about one in
  fifty, and for a month about one in two.
- **The owner paid for the guesses.** The five were the person's, not the
  browser's. While somebody else used them up, the right code was refused, in
  every browser.
- **A password alone took places.** A sign-in that still owed its code counted
  as one of the person's eight sessions for five minutes. Eight of them kept
  the person out, and so on for as long as somebody began new ones.
- **A wrong setup code kept the right one waiting.** Codes for a new Keybash,
  an invite, a password reset and a first phone have 256 random bits, and yet
  five wrong ones a minute from anybody made the right one wait.

And one thing ran the other way: new recovery codes, a new phone, a removed
passkey or Passkeys only gave the browser another session, whose eight hours
began again.

## Decision

**After the fifth wrong code in a row, the next one waits, and each one after
that twice as long:** one minute, two, four, up to a day. A code that comes too
soon is not read, whether it is right or wrong; it is refused with how long is
left, counts for nothing and is not recorded. Only a whole day without a wrong
code takes one off the count. So whoever has the password gets 15 guesses on
the first day and then about one a day: in a year, about one chance in nine
hundred.

**The count is kept in the person's record.** A restart gives nobody new
tries, and neither does another sign-in, another browser or another address.

**A browser the person signed in with counts on its own.** It is the one of ADR
0028, known by its mark and its page key for 30 days after a complete sign-in.
Somebody else's wrong codes are not its wait, nor are its own the wait of
another. Eight such browsers can have a count at once; one more shares the
count of every other browser.

**A right recovery code never waits.** It has 128 random bits, so nobody
guesses it, and it is the way in from a new computer while somebody else is
guessing. A wrong one counts like any wrong code.

**What a sign-in got wrong itself is taken back when it succeeds.** Someone who
mistypes twice and then gets it right is where they were. The wrong codes of
anybody else stay.

**A new password begins the counts again**, however it is set. Whoever guessed
knew the old one, so their guesses are worth nothing now.

**The fifth wrong code and each later one say so.** Activity names them apart
from an ordinary wrong code, and they alert administrators (ADR 0024): the
password beside them was right, so someone may know it. The page tells the
person the same, with how long the next code waits and what to do.

**Confirming a change counts nowhere else.** It happens inside a complete
sign-in, five wrong codes end that sign-in, and only one with every factor
begins another. So it needs no count that a sign-in would wait for.

**Sign-ins that owe a code take no session's place.** They never keep one more
out: past eight, the person's oldest gives way. The ones for which more
than the password speaks, a known browser or a proved setup code, are counted
apart and give way only to one another. When every place for a complete session
is taken, the code is not used up. The same holds for an invite, a reset code, a
first phone and a passkey: the place is asked for before anything changes.

**Codes with 256 random bits are read first, and the right one never waits.**
A wrong invite or reset code still counts for its address and its name, because
each costs a slow password hash. A wrong code for a new Keybash or a first
phone costs nothing worth counting.

**A password reset code dies after five wrong phone or recovery codes beside
it.** Whoever got hold of it and has not the phone gets those few guesses, and
the administrator gives a new code. They count nowhere else.

**A change never makes a sign-in longer.** The session that follows new
recovery codes, a new phone, a removed passkey or Passkeys only ends eight
hours after the sign-in it goes on with, and its cookie says no more than that.

## Consequences

- **Someone who knows a person's password can still keep them from using phone
  codes in a new browser**, for as long as they go on guessing. Nothing that
  only asks for a password and a code can tell the two apart. The person signs
  in where they did before, with a recovery code or with a passkey, and changes
  the password; or an administrator gives them a password reset code. The
  administrators have been told by then. With none of these left, the server's
  console recovers an account (`INSTALL.md`).
- A person who gets the code wrong five times, usually because a clock is
  wrong, waits a minute; after ten, about half an hour. The page says when the
  clocks differ.
- The wait depends on the server's clock. One set back does not make a wait
  longer than it was; one set forward ends it, as it ends sessions.
- An older copy of the database put back has the counts of its day.
- Records from before read as they are: what they held was a count of the last
  minute's codes under the same names. An older Keybash may not read a record
  this one wrote, so going back needs the copy the update made.

## Rejected alternatives

- **Locking the account after a number of wrong codes:** whoever has the
  password could lock the person out for good, and an administrator would have
  to open it each time.
- **A wait for each address:** guesses come from as many addresses as somebody
  cares to use.
- **One count for every browser, with the wait alone:** the owner would wait a
  day because of somebody else.
- **Counting known browsers in memory:** simpler, but a restart would give new
  tries to whoever took a person's browser and password.
- **Taking every wrong code back after a complete sign-in:** each sign-in of
  the owner's would give the guesser five more.
- **Refusing a new sign-in when eight owe a code:** that is what kept the
  person out.
- **Eight digits instead of six:** a hundred times harder to guess, but several
  authenticator apps show six whatever they are told, and each person would
  have to set up the phone again.
