# 0022 — Passkeys

Date: 2026-12-09. Status: accepted; part 1 built: the check and the store on
10 December 2026, the gateway's requests on 11 December; part 2, the pages,
built on 11 December; part 3, Passkeys only, on 13 December. Amended by ADR 0032
(a page key beside the cookie) and ADR 0033 (what follows a change to a person's
factors). It is item 6 of the roadmap approved on 27 November ("passkeys"), and it answers the open
decision in `PRODUCT-PLAN.md`, "When passkeys come", with the relying-party,
name and backup questions left there.
The maintainer asked for the safest choice in each case (7 December); the
choices below follow that rule, and so do the ones made while building, which
"Built so far" lists.

## Context

Today a person signs in with a password and the 6-digit code from their
phone, and one-time recovery codes stand in for a lost phone. Asking for that
code again within ten minutes also confirms each change that needs it.

A code can be phished. A fake page that looks like Keybash asks for the
password and the code, and uses both at once on the real one. Nothing in the
code says which page it was typed into.

A passkey closes that. The browser gives it only to the name it was made for,
so a fake page under another name gets nothing to replay. The passkey sits on
the person's device or in their password manager, and unlocks only with
their PIN, fingerprint or face.

Keybash needs no outside library for this. The Go standard library has every
algorithm a passkey uses, and current browsers hand a new passkey's public
key over in the standard form (SPKI), so the server never reads the
authenticator's binary CBOR encoding.

## Decision

### Only under a name

- **The name is the relying party:** a passkey belongs to a name, never to an
  address. Browsers refuse passkeys on `https://192.168.1.10:8443`. Keybash
  offers them only when browsers reach it by a DNS name with at least one
  dot (`--server-name=keybash.lan`), and uses that exact name as the relying
  party ID.
  - Not a parent domain: a passkey made for `keybash.example.lan` is useless
    to any other host under `example.lan`.
  - The browser has the last word: it may refuse a name it counts as a
    public suffix, and then Keybash says so.
- **Reached by an address:** Your account shows a card in place of the list.
  "Passkeys need Keybash to have a name, such as keybash.lan. This copy is
  reached by its address." `INSTALL.md` says how to give it one.
- **A later change of name** makes every passkey useless. People sign in with
  their password and phone and add new ones. `INSTALL.md` says so where it
  gives the name.

### What a passkey does here

- **Unlocked by the person:** Keybash asks the browser to check the person's
  PIN, fingerprint or face, and refuses a passkey that did not
  (`userVerification` required). The device and that unlock are two factors
  in one.
- **Sign in with a passkey:**
  - The sign-in page offers it under the name and password.
  - The browser's own list of passkeys also opens from the name field.
  - It gives a ready session, with a fresh proof, as the password and code
    together do. A blocked person, a person not yet set up, and an unknown
    passkey are refused, with the same answer as a wrong password.
- **Confirm with a passkey:** wherever Keybash asks for the code again within
  ten minutes, **Use a passkey** does the same. A passkey sign-in counts as a
  fresh proof from that moment.
- **Password and phone stay** for everyone. A person adds passkeys once their
  phone is set up; setting up an account still starts with the phone.
- **Synced or on one device:** both are accepted, and the list says which.
  - **Synced** (from the passkey's backup flags): kept by a password manager
    across the person's devices. It resists phishing just the same, but its
    safety also rests on that password manager's account.
  - **This device only:** a security key, or a passkey that never leaves its
    device.

### Adding and removing

- **Adding:** Your account → **Passkeys** → **Add a passkey**.
  - It needs a factor proved for it alone, since 30 December. A proof within
    ten minutes was enough before, and a sign-in is one: whoever used a session
    just signed in could add a passkey of their own, confirm with it whatever
    they liked, and stay after the session. The same now holds for new recovery
    codes and for another phone. Only somebody who signed in with their last
    recovery code has nothing left to prove it with, so for them that sign-in
    counts for its ten minutes.
  - The person names it ("Work laptop"), up to 40 characters. The list
    shows each name, Synced or This device only, when it was added, and
    when it was last used.
  - Up to ten per person. The same authenticator cannot be added twice
    (`excludeCredentials`).
- **Only the person adds their own.** An administrator cannot add one for
  anyone. People shows how many passkeys each person has, and whether they
  use Passkeys only, which Reset access needs to know, and nothing else
  about them.
- **Removing:** a person removes their own at once, with a fresh proof.
  Removing one is how a lost device is shut out, so it also ends every
  session of theirs, as a new password does. Adding one ends none.
- **Reset access:** **Their phone** and **Both** also remove every passkey
  the person has, since a reset is for a lost factor. The sheet says so.
  **Their password** keeps them.
- **The console's** `account-recover --lost-mfa` removes them too, and turns
  Passkeys only off (below).
- **Deleting a person** deletes their passkeys. **Blocking** stops passkey
  sign-in like every other.
- **A restore removes every passkey**, and Passkeys only with them, as it
  already resets every phone (ADR 0015). An older backup would otherwise
  bring back a passkey that was removed because its device was lost.
- **Only one's own:** a person's own passkeys and Passkeys only, like
  replacing one's phone, change only one's own factors, behind a fresh
  proof.
- **Activity** records each addition and removal with the passkey's name,
  and each sign-in and confirmation says it was a passkey and which one.

### Passkeys only (part 3)

Phishing resistance holds only while nothing phishable still signs the
person in. So a person may give up the rest:

- **Turning it on:** on Your account, with at least two passkeys, and
  confirmed with one of them.
- **What it stops:** their password with the phone code, and their password
  with a recovery code. Only a passkey signs them in and confirms changes.
  Both stay stored, unused, for when it is turned off.
- **Lost every passkey:** an administrator's **Reset access → Their phone**
  removes the passkeys and turns Passkeys only off; the person then sets up
  a new phone with the code handed over. The last administrator recovers on
  the server's console. The sheet says this before it is turned on.
- **Removing passkeys:** while it is on, a person keeps at least two. The
  page says to add another or turn Passkeys only off first.
- **Turning it off** needs a passkey, like any other change it confirms.
- **Recorded:** Activity records both moves.

An installation-wide rule ("everyone signs in with passkeys only") is not
part of this decision; it would be its own ADR.

### How Keybash checks a passkey

- **No new dependency:** SHA-256, P-256 ECDSA (`-7`), Ed25519 (`-8`), RSA of
  2048 to 4096 bits (`-257`) and JSON, all from the Go standard library. Any
  other algorithm is refused, and so is a larger RSA key, which only slows
  each check.
- **No attestation:** Keybash asks for `none`. It trusts no claim about the
  device's maker or model. A new passkey proves only that it was added in
  that person's session, with a fresh proof.
- **The person's handle:** each person gets a random 32-byte handle when
  they add their first passkey. The passkey carries that handle, never a
  database ID.
- **Adding, checked by the server:**
  - The type is `webauthn.create`, and the challenge is Keybash's: 32
    random bytes, for that session only, used once, for five minutes.
  - The origin is exactly Keybash's, not cross-origin and with no top
    origin.
  - The relying party hash matches the name, the person was present and
    verified, and the credential ID inside the authenticator data equals
    the one sent.
  - The key parses, its algorithm is one of the three, and its credential ID
    (at most 1023 bytes) belongs to nobody else.
- **Signing in, checked by the server:**
  - The type is `webauthn.get`, and the challenge was given to this browser
    (a short sign-in cookie) less than two minutes ago and is used once.
  - The origin is exact, the relying party hash matches, and the person was
    present and verified.
  - A passkey is synced only if it is eligible to be, and stays as eligible
    as it was when it was made.
  - The signature over the authenticator data and the hash of the client
    data verifies with the stored key, and the user handle matches.
  - **The counter:** when the passkey or the record has a non-zero counter,
    the new one must be larger. Otherwise sign-in is refused and Activity
    records that the passkey's counter went back, which suggests a copy.
    Synced passkeys keep 0, and are not judged by it.
- **Limits:** passkey sign-ins count with password sign-ins, per address and
  per person. Waiting challenges are bounded, and refused past the bound.
- **Requests:** every passkey request is a POST with the same exact Origin,
  `Sec-Fetch-Site` and request-header checks as sign-in today.

### Storage

- **Where:** each passkey lives in the person's sealed account record:
  - its credential ID and public key, with the algorithm;
  - its name, Synced or This device only, and its counter;
  - when it was added and last used.
- **Public keys only:** a public key opens nothing by itself. Keybash never
  holds a passkey's private key.
- **Older records:** the new fields are left out when empty, so a record
  without passkeys keeps the earlier schema.
- **No separate index:** a copy holds at most 256 accounts, so finding a
  handle or a credential ID reads them, and nothing else has to be kept in
  step with the records.
- **After the phone:** a record holding passkeys without a phone, or without
  a handle, is refused like any other inconsistent record. Everything that
  clears a phone clears the passkeys in the same step.
- **The handle stays** after the passkeys go. A passkey added again then
  replaces the old one in a password manager, and an old one finds no
  passkey to match.
- **Size:** an account record may now take 64 KiB, so ten passkeys with the
  longest IDs and RSA keys fit.

## Order of work

1. **Part 1, the check and the store:** Go only. A software authenticator in
   the tests makes real passkeys, and sabotage breaks each check in turn. It
   comes in two steps:
   - the check, and the passkeys in the account record, with everything that
     clears them (built);
   - the gateway's requests: challenges, adding and removing, signing in,
     confirming, the limits and Activity (built).
2. **Part 2, the pages (built):**
   - Your account's Passkeys;
   - Sign in with a passkey, and the browser's list;
   - Use a passkey wherever a code is asked;
   - the count on People, and Activity.

   Browser tests use Chromium's virtual authenticator.
3. **Part 3, Passkeys only (built).**

**The live check** needs the test VM reached by a name: a hosts entry on the
test PC, and a test certificate for that name.

## Consequences

- **Faster sign-in:** a person with a passkey signs in with one touch and
  their PIN or fingerprint, and confirms changes the same way.
- **Unchanged without a name:** a copy reached by its address works exactly
  as today.
- **More for Activity:** it shows which passkey signed in. A lost laptop then
  shows up in the record, and Reset access ends it.

## Limits

- **Without Passkeys only,** a fake page can still ask for the password and
  the phone code. The pages say a passkey resists phishing only with
  Passkeys only, and claim nothing more.
- **The device's lock:** a passkey is as safe as the device or password
  manager that keeps it.
- **No particular authenticators:** with no attestation, Keybash cannot
  require a particular make of security key. That would be its own decision.

## Built so far

The check and the store (part 1's first step) are in `passkey.go` and
`passkey_store.go`. The requests that use them are below. Their tests:

- `TestPasskeysBelongToTheExactName`: the relying party, and none under an
  address, a name without a dot, or a malformed origin.
- `TestPasskeysAreAddedAndSignWithEachAlgorithm`: real passkeys of all three
  algorithms, on one device or synced.
- `TestEachCheckRefusesANewPasskey` and `TestEachCheckRefusesASignature`:
  each check alone, with everything else right and signed.
- `TestACounterThatGoesBackSuggestsACopy`.
- `TestPasskeysAreKeptInTheAccountRecord`, `TestAPasskeyUseMovesItsCounterOnce`
  and `TestRemovingAPasskeyEndsThePersonsSessions`: names, ten each, IDs and
  handles nobody else's, the counter checked again as a use commits.
- `TestEverythingThatResetsAPhoneRemovesPasskeys`: Reset access, starting
  over, the console's lost-factor recovery and a restore clear them; a
  password reset and the console's password recovery keep them; deleting a
  person leaves nothing to find.
- `TestAccountRecordsHoldPasskeysOnlyAfterThePhone`: the record's form and
  limits.

The gateway's requests (part 1's second step) are in `passkey_http.go`. A
copy reached by its address refuses every one of them, and `/api/setup` and
`/api/session` say whether passkeys are offered.

| Request | Needs |
| --- | --- |
| `POST /api/passkey/sign-in/options` | nothing: a challenge in a cookie of its own |
| `POST /api/passkey/sign-in` | that challenge |
| `GET /api/passkeys` | a ready session |
| `POST /api/reauth/passkey/options`, `POST /api/reauth/passkey`, and since 30 December `POST /api/reauth/passkey/once` for what needs a proof of its own: a change of the alerts (ADR 0024), and another way to sign in | a ready session |
| `POST /api/passkeys/options` | a factor proved for it alone |
| `POST /api/passkeys` | the challenge those options gave, and a factor proved within ten minutes |
| `POST /api/passkeys/remove` | a factor proved within ten minutes |

Choices made while building them:

- **The sign-in challenge** lives in a `__Host-` cookie for two minutes. It is
  used once, and only from the address it was given to and by the page that
  asked for it (ADR 0032). A browser asking again replaces its own. At most
  eight wait from one address and 256 in all, and past either bound the answer
  is to wait.
- **Without a challenge in time,** a sign-in is refused before anything is
  counted or looked up.
- **The limits:** a passkey sign-in counts against its address first, then
  against the person, on the same counters as a password. A passkey nobody
  has is recorded without a name, like a name that is no account.
- **A blocked person** is refused as the use commits, in the same
  transaction that moves the counter.
- **Confirming** takes a challenge given to the session for five minutes.
  It has the same limit per person and the same count of refusals that ends
  the session as a code.
- **Adding:** the options carry the person's handle (a new one with their
  first passkey), the passkeys they have, for the browser to leave out, and
  the three algorithms. Asking for options and adding or removing count 20 a
  minute per person.
- **Removing** issues the current session again, with the fresh proof it
  had. Every other session of the person's ends.
- **People** shows how many passkeys each person has.
- **Activity:**
  - `passkey-added`, `passkey-removed` and `passkey-counter` name the
    passkey;
  - `signed-in` and `confirmed` carry the factor `passkey` and its name;
  - refusals carry the step or factor `passkey`.

Their tests:

- `TestAPasskeyIsAddedAndSignsIn`: all three algorithms added and signing in
  on a new browser; the options; the list; the count on People.
- `TestAPasskeySignInIsRefusedLikeAWrongPassword`: each refusal, the
  entries, both limits shared with the password, and the bounds on waiting
  challenges.
- `TestPasskeysNeedANameAndAFreshProof`: nothing under an address; adding
  and removing behind a fresh proof.
- `TestAPasskeyConfirmsAChange`: the ten minutes start again, and the
  refusals end the session as wrong codes do.
- `TestRemovingAPasskeyKeepsOnlyThisSession`.
- `TestEachAdditionRefusesWhatItShould`: each refusal of a new passkey, ten
  in all, and the limit per person.

The pages (part 2) are in `custody.mjs`, `custody-login.html` and
`custody-workspace.html`:

- **Your account** lists the passkeys under the three settings, with **Add a
  passkey**. Under an address, a card says why there are none, as decided
  above. A browser without passkeys is told so, and offered no button.
- **Sign in with a passkey** comes under the password, after "or". Where the
  browser can, its own list also waits in the username field
  (`autocomplete="username webauthn"`, conditional mediation).
- **Confirm it's you** offers **Use a passkey** above the code to a person
  who has one. A passkey refused there counts like a wrong code.
- **People** says "2 passkeys" beside the role; a person's page says so too.
- **Reset access** says that **Their authenticator** and **Both** remove the
  passkeys and **Their password** keeps them, only where passkeys are
  offered.

Choices made while building them:

- **The name first:** the page checks a passkey's name as the server does
  (1 to 40 characters, no control or format characters, no space at either
  end) before the browser makes anything. A passkey is never made on a
  device for a name the server would refuse.
- **The list in the username field** asks for a new challenge every 100
  seconds, before its two minutes end. It stops while another form shows,
  and while the button asks.
- **Discoverable only:** every passkey is made with a resident key and
  verification required, so the browser can offer it with no name typed,
  and a sign-in names its person by the passkey's handle.
- **Values from the server** are checked before use: the relying party must
  be the page's own host, each value base64url of the right size, each
  algorithm one of the three.
- **Confirm it's you** asks whether the person has a passkey when it opens,
  and shows the code alone until it knows.
- **Removing** reads the session again afterwards, since the server issued
  it again.

Their test, `TestBrowserPasskeys` (`web/passkey-browser-test.mjs`), runs
Chromium with its virtual authenticator against a copy reached as
`keybash.test`, a name the browser maps to the test's own loopback server.
It sets up an administrator, then:

- adds a passkey, and refuses a blank name and the same device twice before
  the browser makes anything;
- refuses, on the page, a passkey that does not say whose it is, and sends
  it nowhere;
- signs in with the button and from the username field, each without a code;
- confirms a change with the passkey;
- adds a synced passkey on a second device, then checks the count on People
  and the sentences on Activity;
- removes it, which ends the second device's session; this page stays
  signed in, and a change from it goes through;
- refuses the removed passkey when the second device tries to sign in;
- shows what Reset access says;
- reads what the page asked each browser for: every passkey discoverable
  with verification required, the three algorithms and no attestation, and
  every signature with verification, all for `keybash.test` alone.

The virtual authenticator answers the browser's list in the username field
at once, where a person would pick from it. A device the test marks "button
only" therefore stands for a browser without that list. A browser that has
no such list at all signs in with the button there instead, and says so in
the test's log. The Go side then checks the store and the record.
`TestBrowserDurableCustody` checks the card under an address, and that
Confirm it's you offers no passkey there.

Passkeys only (part 3) is in `passkey_store.go`, `factor.go`, `lab.go`,
`passkey_http.go` and the same pages:

- **Your account** shows a Passkeys only card under the passkeys, with
  **Turn on** or **Turn off**. Its sheet says what turning it on does
  before anything happens: the other sessions end, two passkeys stay, and
  the way back is Reset access → Their authenticator, or the console for
  the last administrator.
- **Confirm it's you** shows **Use a passkey** alone to a person who uses
  it.
- **People** says "Passkeys only" beside the count, and a person's page
  says their password and authenticator do not sign them in.
- **Reset access** for such a person says that Their authenticator turns
  Passkeys only off, and does not offer Their password.

Choices made while building it:

- **The right password, refused like a wrong one:** a person who uses
  Passkeys only gets the same answer for their right password as for a
  wrong one, with no cookie. A phished password is never confirmed to
  whoever holds it. Activity records it apart, as a sign-in refused at the
  step "passkeys-only", so administrators and auditors see that someone
  knows that password.
- **One check for every code:** the store's one place that spends a phone
  or recovery code refuses every code while Passkeys only is on, and spends
  nothing. Signing in, Confirm it's you and redeeming a password reset code
  all go through it.
- **The switch** is one request that carries a signature from one of the
  person's passkeys and "on" or "off". A fresh code from minutes before
  does not count: the passkey must sign this request.
- **Turning it on** ends every session of the person's, since one may have
  begun with the password it stops. The session that turned it on is
  issued again, fresh from the signature. It also cancels a waiting
  password reset code.
- **Turning it off** ends nothing: every session the person has began with
  a passkey.
- **A new password code** is refused for a person who uses Passkeys only
  (409). Their password would sign nothing in; they change it on Your
  account. Reset access → Their authenticator is the way back.
- **The record** refuses Passkeys only with fewer than two passkeys, so a
  damaged or edited record cannot leave a person with one device and
  nothing else.
- **A copy moved to an address** offers no passkey, and Passkeys only still
  refuses the password. Such a person signs in again after Reset access →
  Their authenticator, or the console's `--lost-mfa` for the last
  administrator, as after losing every passkey.
- **What the pages claim:** the Passkeys only card is the one place that
  says a fake sign-in page cannot use a passkey, as decided above.

Its Go tests:

- `TestPasskeysOnlyNeedsTwoPasskeysAndOneOfThem`: refused with one passkey,
  malformed requests and a wrong signature; turned on with a passkey, which
  ends the other session and issues this one again; the session, People and
  Activity say so; twice is refused.
- `TestPasskeysOnlyStopsThePasswordAndTheCodes`: a waiting reset code is
  cancelled; the right password gets a wrong one's answer and is recorded
  apart; the phone and a recovery code confirm nothing, and the recovery
  code is not spent; a passkey signs in and confirms; turned off, the
  password and code work again and the old reset code does not.
- `TestPasskeysOnlyKeepsTwoPasskeys`: removal refused at two; a third added
  and removed; turning off needs a signature and ends no session.
- `TestPasskeysOnlyIsTheirsAndResetAccessEndsIt`: an administrator's new
  password code is refused; Reset access → Their authenticator turns it
  off; under an address, nothing is offered.
- `TestPasskeysOnlyGoesWithThePhone`: every way that resets a phone turns
  it off (Reset access, Both, the console's `--lost-mfa`, a restore); a new
  password code and the console's password recovery keep it.
- `TestAccountRecordsHoldPasskeysOnlyAfterThePhone`: Passkeys only with one
  passkey or none is a damaged record.

`TestBrowserPasskeys` goes on, after the steps above:

- with one passkey, the card says two are needed and the button says so;
- a second device adds another, and Passkeys only is turned on through the
  sheet with a passkey; the second device's session ends;
- Confirm it's you shows the passkey alone;
- the right password is refused on the second device, whose page says to
  sign in with a passkey, and a passkey signs it in;
- removing at two is refused before anything is asked;
- People shows Passkeys only for two people, and Reset access for one of
  them offers no Their password and turns it off;
- turning it off with a passkey keeps the second device signed in;
- Activity says each step. The Go side then checks the store.

## Tests, when built

- **The check:**
  - a real passkey added and used;
  - each refusal (type, challenge reused, expired or from another session,
    origin, relying party hash, not present, not verified, wrong signature,
    unknown algorithm, short RSA key, credential ID taken or too long,
    counter gone back, wrong user handle).
- **Store:**
  - ten per person;
  - removal;
  - Reset access, the console and restore clear them;
  - a record without passkeys keeps its earlier form.
- **API:**
  - adding needs a fresh proof;
  - sign-in rules match the password's (blocked, not set up, limits, same
    answer when unknown);
  - a passkey proof renews the ten minutes;
  - with an address origin, nothing is offered and every passkey request is
    refused.
- **Browser:** add, sign in, confirm a change, remove; the card under an
  address; Passkeys only on and off, and the way back after Reset access.
- **Sabotage, in both directions:**
  - **Weakening:** a check skipped, verification not required, a reused
    challenge accepted, a restore that keeps passkeys.
  - **Over-tightening:** a synced passkey's zero counter refused, a valid
    Ed25519 passkey refused.
