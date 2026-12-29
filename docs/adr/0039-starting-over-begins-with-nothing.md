# 0039 — Starting over begins with nothing

Date: 2026-12-29. Status: accepted and built. It changes what **Reset access → Both**
leaves of an account.

## Context

Someone who lost both their password and their phone starts over: an
administrator presses **Reset access → Both**, gets a one-time code and gives it
to them. Nothing else of theirs is left to prove who they are, so the code alone
opens the account. Whoever holds it, the administrator first of all, can take
the invite in another browser and be that person.

The account kept its role and its servers. So an administrator could reach a
server in somebody else's name, answer a request as an approver, or change
things as another administrator, and Activity would say that the other person
did it. The documents said that no administrator can become someone else.

## Decision

**An account that starts over has nothing.** In the same transaction it comes off
every server account, approves for none, and its role becomes User. Its name and
its history in Activity stay, and a blocked account stays blocked.

**What it had is given again, by name.** The page shows the administrator what
the person had, once, beside the code. Each role and each server given back is
an entry of its own, with the name of whoever gave it.

**The other two resets stay as they are.** A new phone needs the person's own
password, and a new password needs their own phone. No code of an administrator's
opens those accounts.

## What this does not do

An administrator can still invite an account under any free name, or start
somebody over, take the code themselves and give that account a server. Every
step of it is in Activity under their own name, with the address the invite was
taken from. The person finds out when they next sign in. More than that needs a
second administrator's agreement, which Keybash does not ask for (ADR 0019).

## Alternatives

- **Mark everything the account does until another administrator confirms it:**
  nothing is lost for the person, but a copy with one administrator could never
  confirm, and a mark is read afterwards, when the server has been reached.
- **Only take the servers away and leave the role:** then an approver's answers
  and an administrator's changes could still be made in their name.
- **Remove starting over:** Delete and a new invite do nearly the same, but the
  person's name would stand twice in Activity as two people.
