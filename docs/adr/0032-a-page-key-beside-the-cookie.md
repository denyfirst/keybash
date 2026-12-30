# 0032 — A page key beside the cookie

Date: 2026-12-27. Status: accepted and built. It amends ADR 0022 (what a
passkey sign-in is tied to), ADR 0028 (what makes a known browser) and what
counts as use of a session.

## Context

A session was one cookie: `__Host-`, Secure, HttpOnly, SameSite=Strict. Those
keep it from scripts, from other sites and from connections without TLS. They
do not keep it from other programs on the same server, because **a browser
sorts cookies by host and not by port.** Someone who opens
`https://192.168.1.10:8443` for Keybash and `https://192.168.1.10:3000` for
another program sends that program Keybash's cookie with every request. The
same goes for a name with several services behind it.

So any other web program at Keybash's address, or whoever breaks into one,
received the sessions of everyone who opened both. With the cookie alone it
could ask Keybash for the CSRF token and then do what the person can, for as
long as the session lived.

A server of its own is the right place for Keybash, and `INSTALL.md` says so
now. But a rule in a document is no boundary, and people do put a second
program on such a server.

What a page keeps in `localStorage` is kept apart by scheme, host **and
port**. No page of another program can read it, and a browser never sends it
by itself.

## Decision

**A session needs two secrets: the cookie and a page key.** The browser makes
the page key: 32 random bytes, once, at its first request, kept in the storage
of Keybash's exact address. Every request a page makes carries it in
`X-Keybash-Page-Key`. A session belongs to the page key its sign-in came with,
for its whole life, through every new cookie. The server keeps only the key's
SHA-256, in memory with the session.

**Without the page key, the cookie is nobody's.** Everything under `/api/` and
everything that changes something asks for both, but for two things: whether
Keybash is set up at all, which anyone may ask, and the sockets below. A
missing key, another one,
two of them, or one not written exactly as a key gets the answer of someone
who is not signed in. It ends nothing, uses no code up, counts as no wrong try
of the person's, and does not keep the session going. Signing in from there
does not end the person's session either.

**Pages and their files still open with the cookie.** A browser asks for a
page without any header, so it cannot be otherwise. They hold nothing of the
person's: no name, no server, no token. Whoever has the cookie can learn from
them that it is a live session, which page a live session is sent to, the
colours it is shown in, and, for an account's ID they already know, whether it
opens.

**Loading a page is no longer use of the session.** The cookie alone could
have kept a forgotten session alive to its eight hours. The page says so
itself, with both secrets, when the person opens it or moves to another
(`POST /api/session/use`). The questions pages ask on their own still count
for nothing.

**The three sockets open only while a lease waits.** A browser cannot add a
header to a WebSocket. Their first message already had to bring the CSRF token
and a one-use lease, and the server gives either only to a request with both
secrets. Now a socket is not even opened, and takes none of the person's
places, unless that session was just given a lease it has not used.

**A sign-in without a page key is refused before anything is looked at.** It
would start a session nobody could use. A browser that keeps no site data for
Keybash is told so on the sign-in page, before a password is typed.

**The other two cookies follow.** The mark of a known browser (ADR 0028) is
also signed over the page key, so on its own it is an unknown browser's and
spends none of the person's attempts. A passkey's sign-in challenge (ADR 0022)
is used up only by the page that asked for it.

**A page is answered only in the session it was opened in** (since 30 December
2026). The page key is the browser's, so it does not tell two people who use
one browser apart. When somebody else signed in in another tab, a page the
first person left open went on: it still showed their name, and filled up with
what the second person may see. Now every question a page asks also names its
session, by the CSRF token it was given, and the server answers a question of
another session as if nobody were signed in. The page then clears itself and
opens again for whoever is signed in now. It also asks by itself who that is,
when it comes back into view and every half minute. A question without the
token is answered as before, so a script that only reads needs none.

## Consequences

- Nothing changes in how people sign in. After the update everyone signs in
  once more, as after any restart, and every browser counts as new once.
- Someone who clears the site data signs in again, as with cookies. If a
  browser clears only the storage, the page leads to the sign-in page.
- The key stays in the browser after signing out. It says nothing about the
  person, and opens nothing without a session's cookie.
- A script or tool that signs in over HTTP sends a key of its own: 32 random
  bytes in unpadded base64url, the same in each request.
- **What this does not do.** Another program on the same address can still
  delete or replace Keybash's cookies in a browser that opens it, which signs
  people out and lets nobody in. It can still show a page that looks like
  Keybash's under almost the same address. And a program that reads the
  browser's own files or memory has both secrets. A server of its own, or a
  name of its own behind a gate, is still the right place for Keybash.

## Rejected alternatives

- **Only say it in the documents.** It would hold only where people read it
  and could follow it.
- **A cookie name or path of its own.** Neither is a boundary: another program
  on the host receives the cookie whatever it is called, and can ask for any
  path.
- **No cookie, the session's token in storage alone.** A page load could then
  not be told from a stranger's, and any script that got into a page could
  take the whole session away. The cookie stays out of scripts' reach.
- **`sessionStorage`.** It is a tab's own: each new tab, and each session page
  Keybash opens in one, would have to sign in again.
- **A key made by the server at sign-in.** Two tabs signing in together would
  overwrite each other's; one key the browser made serves all of them, and no
  answer ever carries it.
- **Binding a session to its address or TLS connection.** Behind a gate all
  people share one address, phones change theirs, and browsers open many
  connections.
