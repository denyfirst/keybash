# 0025 — Signing in through an organisation's provider (OpenID Connect)

Date: 2026-12-15. Status: **withdrawn from the free edition on 18 December
2026**, before any release; see "Withdrawn" below. It was accepted, and
part 1, the helper and its units, and part 2a, the checks, were built on
15 December; part 2b, the settings, part 2c-1, the people, and part 2c-2a,
the invite's round trip, on 16 December, when the checks were also compared
with go-oidc (below); and part 2c-2b, signing in, and parts 2d-1, the key,
and 2d-2, a new key beside it, on 17 December. It was the last feature in
the order approved on 10 December (passkeys, alerts, then OIDC), and it was
the "simple OIDC sign-in" that ADR 0020 kept free. The maintainer asked for
the safest choice in each case (7 December). On 15 December they agreed to
build it on these conditions:

- off until an administrator sets it up;
- only the person's ID kept from the provider;
- the gateway's network unchanged;
- Keybash's own second factor kept.

A review of the first draft found that an ID alone cannot show that the
right person was linked. So the one round trip that makes a link also asks
for the account's name, compares it with the name the administrator typed,
and keeps nothing of it (below). Every other sign-in asks for the ID alone.

## Withdrawn

On 18 December 2026, after seeing the pages drawn for part 3, the maintainer
decided that the free edition signs people in only with Keybash's own ways:
a password with an authenticator app's code, and passkeys (ADR 0022). Signing
in through an organisation's provider moves to the Business edition (ADR
0020), beside directory sign-in, SAML and SIEM export. The reasons:

- **Little gain for a small team.** Keybash asks its own second factor after
  the provider, so the provider replaces only the password, and a passkey is
  already stronger than one.
- **Less to trust and to audit.** A provider is outside trust: whoever takes
  over the provider account or the provider passes the first step. The free
  edition also loses a helper that reaches the internet, its units, and
  about 11,000 lines of code and tests.
- **The real gain is an organisation's.** Turning one account off at the
  provider ends access everywhere. That is what an organisation with an IT
  department and a directory needs, which is who Business is for.
- **Plain pages.** The words a provider needs (client, secret, key,
  issuer) confused the maintainer on the mock-up; the free edition's pages
  stay without them.

Nothing was released with it, so no promise in ADR 0020 is broken, and no
installation has a provider set up: one needs a DNS name and a team, and the
only installation that ran this code, the maintainer's test machine, is
reached by address. The code, merged in pull requests 176 to 185, was
removed in one change; Git history keeps it, with this record, as the
starting point for Business.

An install upgraded from that code keeps the helper's two units: the
gateway no longer asks the helper, and the program they start no longer
answers. Root removes them with

```sh
systemctl disable --now keybash-provider.socket keybash-provider.service
rm -f /etc/systemd/system/keybash-provider.socket /etc/systemd/system/keybash-provider.service
systemctl daemon-reload
```

The rest of this record is kept as it was written.

## Context

Today a person signs in with a Keybash password and the code from their
phone, or with a passkey where Keybash has a name (ADR 0022).

A team often already has an account for each person at its organisation's
sign-in provider. That may be Microsoft Entra ID, Google Workspace or Okta,
or one the organisation runs itself, such as Keycloak or Authentik. Such a
team then keeps a second password per person in Keybash. When someone
leaves, IT turns off their account at the provider, and an administrator
must also remember to block them in Keybash.

OpenID Connect lets Keybash ask the provider who someone is:

1. The browser goes to the provider, and the person signs in there.
2. The provider sends the browser back with a code.
3. Keybash exchanges the code for a signed statement naming the person,
   the ID token.

Keybash never sees the person's password at the provider.

Three things stand in the way here:

- **The network lock:** the gateway reaches only loopback, the networks
  people connect from and the networks servers are in, and only root
  changes that (ADR 0013, ADR 0024). A provider is somewhere else, and an
  administrator's setting must never widen what the gateway reaches.
- **The promise:** no cloud account and no outside identity provider is
  needed for daily work (`README.md`, `PRODUCT-PLAN.md`). That must stay
  true.
- **The provider joins sign-in:** a provider that is broken into, or down,
  must neither hand out Keybash nor lock it.

ADR 0020 fixes the rest:

- it is free;
- an administrator invites the person and links their identity;
- nobody gets an account by signing in;
- Keybash's own second factor stays required;
- there are no groups and no provisioning.

## Decision

### Off until set up

- **Nothing changes** until an administrator sets up a provider.
  - The sign-in page then offers **Sign in with Name** under the password
    fields, where Name is what the administrator called the provider.
  - Without a provider, nothing about one appears anywhere.
- **A team only:** in Just me (ADR 0021) the card is hidden. Only
  administrators sign in there, and administrators never use the provider
  (below).
- **Only under a name,** as passkeys are: browsers must reach Keybash by a
  DNS name (`--server-name`).
  - The provider sends the browser back to one exact HTTPS address, and
    several providers refuse a bare IP address.
  - Google also refuses a name outside the public suffix list, such as
    `keybash.lan`. It needs a name under a real domain, which may still
    resolve only inside the network.
  - Under an address, the card says why there is no provider.
  - A later change of name or port changes the address the provider sends
    people back to, and the card says to update it at the provider.
- **One provider** for the installation.

### Who signs in with it

- **One way per person:** each person signs in either with a Keybash
  password or with the provider, not both.
  - A person turned off at the provider is then turned off here too.
  - People and the person's own page say which way they use.
- **Not administrators:** users, approvers and auditors may use the
  provider. An administrator always signs in with Keybash's own password or
  passkeys.
  - A provider that is broken into then cannot hand anyone the keys to
    Keybash.
  - A provider that is down cannot lock the administrators out.
- **The store holds that rule, not only the pages.** A record that is both
  an administrator and a provider person is refused like any other
  inconsistent record. So the store refuses:
  - an invite as an administrator through the provider;
  - Reset access → Both that would move an administrator to the provider;
  - making a provider person an administrator, until they move to a
    Keybash password (below).

  On the console, `account-recover --admin` on a provider person moves them
  to a Keybash password and drops their link.
- **The second factor stays:** after the provider, Keybash asks for the
  person's code, a recovery code or a passkey, exactly as it asks after a
  password.
  - With Passkeys only, it asks for a passkey alone.
  - The provider takes the place of the password and of nothing else.
- **A passkey alone does not sign them in.** For a provider person, **Sign
  in with a passkey** says to sign in with the provider first. Otherwise
  the provider would have no say over someone who still holds a passkey.
- **Confirming a change** within ten minutes asks for the code or a
  passkey, as now. The provider is not asked again.

### How a person is linked

- **Only through an invite:** nobody gets an account by signing in at the
  provider, and nobody gets into one that way either.
- **The administrator names the account.** An invite through the provider
  takes a role and the person's account name at the provider, as IT knows
  it, for example `aysel@example.com`.
- **The invite makes the link:**
  1. The person chooses **I have an invite** and enters their username and
     the one-time code.
  2. Keybash sends them to the provider with `prompt=login`, so the
     provider asks them to sign in again and shows which account they use.
     It asks for the scopes `openid profile email`, this once only.
  3. When they come back, Keybash compares the account name the
     administrator typed, ignoring case, with:
     - `preferred_username`; or
     - `email`, only when `email_verified` is true.

     With Google, `hd` must also equal the domain of that name, so a
     personal Google account under the same address does not pass.
  4. When the names match, Keybash stores the provider's issuer and that
     person's ID there (`sub`) on their account, and drops every other
     claim.
  5. They set up their phone. They choose no password.
- **Another account comes back** (a colleague's, signed in on the same
  computer): nothing is linked, and the invite still waits. The page says
  that this is not the account the invite is for, and to sign out at the
  provider and try again. Activity records the refusal.
- **No unverified e-mail:** an `email` without `email_verified` true is
  never compared. Entra ID sends none, so the comparison uses its
  `preferred_username`. Trusting an unverified address is a known way to
  take over accounts.
- **How ADR 0020's "links their identity" is done:**
  - The administrator decides who signs in with the provider, and as which
    account.
  - The provider confirms that account once.
  - From then on, only the ID is used.

  The account name stays on the person's page, as the administrator typed
  it, so IT can check it.
- **One ID, one person:** an ID already linked to another account is
  refused.
- **Moving an existing person** either way is **Reset access → Both**,
  with the new way chosen.
  - Their password or link stops at once, and so does their phone.
  - They accept a new invite, and their servers stay.
  - As Both does today, their passkeys are removed.
- **Reset access → Their authenticator** works for a provider person as for
  anyone else. **Their password** is not offered, since they have none.
- **The code's holder:** as with every invite today, the administrator who
  makes the code could accept it themselves. Here, they would also need to
  sign in as the named account at the provider. Activity records who
  invited, and when and from where the invite was accepted.

### Setting it up

- **Where:** People, on a **Sign-in provider** card, for administrators
  only.
- **The fields:**
  - **The name on the button:** up to 32 letters, digits, spaces, `.`, `-`
    and `&`.
  - **The issuer,** copied from the provider's own discovery document:
    an HTTPS address with a DNS name, with no query or fragment.
    - Keybash compares it exactly, so a trailing `/` counts, as Authentik
      writes it.
    - Entra ID's names the tenant by its ID, not its domain:
      `https://login.microsoftonline.com/<tenant ID>/v2.0`.
  - **The client ID.**
  - **How Keybash proves itself to the provider:**
    - **A key** (`private_key_jwt`), offered first whenever the provider's
      document lists it. Entra ID, Okta and Keycloak take one.
    - **A secret,** otherwise. Google takes only a secret.
  - **The secret's end date** (optional): Entra ID's secrets end after at
    most two years. Thirty days before that date, the card is marked and
    a Health alert is sent (ADR 0024), before anyone is locked out.
- **The key:** Keybash makes an RSA key of 3072 bits and a certificate for
  it, valid for two years.
  - The card offers the certificate to download and give to the provider.
    The private key never leaves the sealed store.
  - The gateway signs each client assertion: RS256, a life of 60 seconds,
    a unique `jti`, and the token endpoint as its audience. It hands the
    helper only the signed assertion, never the key.
  - Thirty days before the certificate ends, the card and a Health alert
    say so. **Make a new key** keeps the old one working until the new one
    first succeeds.
- **The address to give the provider:** the card shows the exact address,
  port included, with **Copy**. Providers call it the redirect URI. For
  example: `https://keybash.example.com:8443/signin/provider/back`.
- **Saving checks the provider first.** Keybash fetches the provider's
  discovery document and its keys. It saves only when:
  - the document names exactly the issuer typed;
  - every endpoint in it is HTTPS, and the three Keybash uses are
    addresses the helper reaches;
  - `id_token_signing_alg_values_supported` names an algorithm Keybash
    accepts (below);
  - the provider takes a way of proving the client that Keybash has;
  - the keys hold at least one usable signing key for it.

  Keys of other kinds are ignored, not refused. Authentik with no signing
  key signs with its client secret (HS256), which Keybash refuses; the
  card says to give the provider a signing key.
- **Kept from the save:** the endpoints, and whether the provider says it
  sends `iss` back. They stay until the next save. Only the keys are
  fetched again later.
- **Fresh proof:** setting a provider up, changing it and turning it off
  each need a factor proved within ten minutes. Activity records each
  change, and never the secret or the key.
- **The secret and the key are sealed** in a record of their own, like the
  alert secrets. The page never gets either back, and an empty secret field
  keeps the saved one.
- **Turning it off** is the quick answer to a provider that is broken into.
  - It stops every provider sign-in at once.
  - It ends every session that began through the provider.
  - The links stay stored, unused. Turning it on again with the same
    issuer and client ID brings them back.
  - The sheet says how many people cannot sign in until then.
- **A different issuer or client ID drops every link.**
  - An ID means something only at its own issuer.
  - Entra ID gives each application its own IDs, so a new application
    registration means new IDs.
  - The sheet says how many people will need Reset access → Both.
  - Changing the secret or making a new key keeps the links.
- **Any change** also drops every sign-in still waiting at the provider:
  each one is bound to the settings it started with.
- **A refused client:** an exchange the provider refuses for Keybash's own
  client, such as an expired secret, is recorded and marks the card. It is
  a Health alert.

### What leaves the server, and what comes back

- **Asked for:** the scope `openid` at every sign-in. Making a link also
  asks for `profile` and `email`, this once only, to compare the name
  (above).
- **Kept:** the issuer and the `sub` on the person's account.
  - From the ID token Keybash reads `iss`, `sub`, `aud`, `azp`, `exp`,
    `iat` and `nonce`, and while linking also `preferred_username`,
    `email`, `email_verified` and `hd`. It keeps none of the last four.
  - It never stores the token.
  - It uses no access token and asks for no refresh token.
- **What the provider sees:**
  - that this person signs in to this Keybash, at its address, and when;
  - the address of the person's browser;
  - the Keybash server's address, when Keybash fetches keys and exchanges
    a code.

  Nothing about servers, sessions, Activity, passwords or keys reaches it.
- **A provider of one's own:** with a provider the organisation runs
  itself, even that stays inside the organisation. The guide says so.
- **The card says it:** it lists what the provider sees, as Installation
  lists what is sent.

### The provider's helper

- **The gateway stays locked.** A separate helper talks to the provider:
  `keybash ask-provider` in `keybash-provider.service`.
  - systemd starts it for each request on `keybash-provider.socket`:
    `/run/keybash-provider/ask.sock`, owned by root, group
    `keybash-gateway`, mode 0660.
  - It is built like the alert sender: a temporary user of its own
    (`DynamicUser`), no access to Keybash's data, no capabilities, and a
    read-only system.
  - It gets at most 15 seconds, 64 MiB and 16 tasks, inside `keybash.slice`.
- **Its network:**
  - The kernel denies it the update checker's list
    (`servicepolicy.CheckerDeny`).
  - In code it dials only public addresses, on the port each address
    names, or 443 when it names none.
  - It uses TLS 1.2 or later, and checks the name against the system's
    certificate authorities.
  - It follows no redirect. Go's client would send a POST's body again to
    wherever a 307 points, secret included.
- **Three questions, nothing more:**
  - the discovery document;
  - the keys at its `jwks_uri`;
  - the code exchange at its `token_endpoint`, carrying the code, the PKCE
    verifier, the address it came back to, the client ID, and either the
    secret or the gateway's signed assertion.

  Each answer is bounded to 64 KiB. The exchange hands back only the
  `id_token`. The helper keeps nothing and exits.
- **The gateway's budget:** the socket starts at most 20 helpers a minute
  before systemd stops it, so the gateway asks far less.
  - The helper's service may start as often. By systemd's default, a
    sixth start within ten seconds fails and stops the socket, so six
    sign-ins at once would turn sign-in off until root starts it again.
  - At most 2 requests at a time and 10 a minute, for everyone together.
    Past that, the page says to try again in a minute.
  - Keys are kept in memory, so a sign-in costs one exchange.
  - **Sign in with Name** starts nothing while nobody signs in with the
    provider and no provider invite waits. Strangers cannot use up the
    budget of an installation that has no provider people.
  - The service lab will show the budget holds under the socket's limit.
- **The gateway decides:** the helper only fetches. The gateway parses the
  document and the keys, and checks the ID token itself.
  - A helper taken over through a flaw in its TLS or HTTP handling could
    hand the gateway false keys, and so a false ID.
  - That is one reason the second factor stays. The helper holds no
    Keybash data to take, and never the client key.
- **Names:** like the update checker, it resolves names through
  systemd-resolved or a public DNS server. A DNS server on a private
  network is out of its reach, and `INSTALL.md` will say so.

### How Keybash checks a sign-in

- **The flow:** the authorization code flow.
  - It always uses PKCE (`S256`), `state` and `nonce`.
  - The request is `response_type=code` and `response_mode=query`.
  - The client proves itself with the key, or with `client_secret_basic`,
    or with `client_secret_post` when the document offers only that.
- **Starting:** a POST, with the same Origin, `Sec-Fetch-Site` and
  request-header checks as sign-in today.
  - Keybash makes the state, the nonce and the PKCE verifier, 32 random
    bytes each, and keeps them in memory for five minutes, with the
    settings they started under.
  - They are bound to a short sign-in cookie: `__Host-` prefixed, HttpOnly,
    Secure and SameSite=Lax, so it comes back on the provider's redirect.
  - Keybash then sends the browser to the authorization endpoint.
  - Waiting starts are bounded, and refused past the bound, as passkey
    challenges are.
- **Coming back:** `GET /signin/provider/back` is the only GET that signs
  anyone in.
  - It needs the cookie and the matching state, and each is used once.
  - A link someone else sends arrives without the cookie, so it cannot sign
    a browser in as them.
  - `iss` in the answer (RFC 9207) must equal the issuer. When the provider
    said it sends `iss`, an answer without it is refused.
  - An `error` from the provider becomes a fixed sentence.
- **The ID token:**
  - It is a compact JWS of at most 16 KiB.
  - Only RS256, PS256 (RSA of 2048 to 4096 bits), ES256 and EdDSA
    (Ed25519) are accepted. `none` and every HMAC algorithm are refused.
  - The key must be a signing key (`use` absent or `sig`), of the right
    type, with no other `alg`. It is the key its `kid` names, or the only
    such key.
  - `iss` equals the issuer exactly. Google writes it two ways, so for
    `https://accounts.google.com` alone `accounts.google.com` also passes,
    as Google documents.
  - `aud` holds the client ID. When `azp` is present, or `aud` holds more
    than one value, `azp` equals the client ID.
  - `exp` is in the future, and `iat` is not, nor `nbf` when the token has
    one. One minute of clock difference is allowed, and `iat` is at most
    ten minutes old.
  - `nonce` equals the one sent.
  - `sub` is present: 1 to 255 bytes of printable ASCII.
- **Keys:** kept in memory, and fetched again once a day, or when a token
  names an unknown `kid`, at most once a minute. Sign-ins that arrive
  while the keys are fetched wait for that one fetch, and never start
  another.
- **Then:**
  - The issuer and `sub` must name an account.
  - The account must not be blocked, and must use the provider.
  - The second step then follows, as after a password.

  Anything else is refused with one sentence: "Name signed you in, but
  this Keybash does not let that account in."
- **Limits:** provider sign-ins count with password sign-ins, per address
  and per person.

### Activity

- **The provider:** setting it up, changing it and turning it off, with
  who did it and what changed: the name, the issuer, the client ID, and
  whether a secret or a key is used. Never the secret or the key.
- **An invite** says which way the person signs in, and through the
  provider, which account name. Accepting it records the link, and an
  account that did not match is recorded as refused.
- **A sign-in** records that it was through the provider, and which second
  factor followed. Turning the provider off records the sessions it ended.
- **Refused provider sign-ins** are grouped with other refused sign-ins,
  every ten minutes per address, with the reason in one word: not linked,
  token refused, or provider said no.
  - An ID that matches nobody is not stored, as unknown names are not.
  - They count in the same groups, so ten or more still make a Security
    alert.

### Storage

- **The account record:**
  - holds the way the person signs in (`password` or `provider`), and for
    a provider person the account name typed, the issuer and the `sub`;
  - leaves them out when empty, so older records keep their schema;
  - is refused when it is an administrator and a provider person at once.
- **The settings,** and the secret or key, are two sealed records in
  `installation-v1`, like the alerts' records.
- **One ID, one account:** a copy holds at most 256 accounts, so the check
  reads them.
- **Backups and restores:**
  - A backup keeps the settings and the links.
  - **A restore drops every link,** as it removes every passkey (ADR 0022).
    An older backup would otherwise bring back a link removed for a
    reason. Provider people then need Reset access → Both, as everyone
    already needs a new phone after a restore (ADR 0015).

## Order of work

1. **Part 1, the helper,** in two steps:
   - 1a, `keybash ask-provider` itself, with the network rule in its code.
     Tests use a fake provider on loopback, reached through a test-only
     seam. Built (below).
   - 1b, its two units with the kernel's network rule, and the installer,
     upgrade and removal scripts. CI's service lab checks the units on a
     real systemd, and the budget against the socket's limit. The units
     come with the scripts, since a test requires every planned unit to be
     installed, upgraded and removed. Built (below).
2. **Part 2, the gateway,** in four steps. The first was planned as one
   with the settings; it was split on 15 December, so that the checks
   could be reviewed alone, with nothing else in the change:
   - 2a, the checks: the issuer, the discovery document, the keys and
     the ID token, in a package of their own that knows nothing of the
     network. Tests use tokens they sign themselves, and sabotage breaks
     each check in turn. Built (below).
   - 2b, the settings: the two records, `/api/provider`, saving that
     fetches the document and keys through the helper and checks them,
     and the secret's end date. Built (below).
   - 2c, signing in, split on 16 December in two:
     - 2c-1, the people: one way per person in the account record,
       administrators refused in the store, invites and Reset access →
       Both with the way chosen, links dropped by a restore or another
       issuer or client ID, and Activity. Built (below).
     - 2c-2, the round trip, split on 16 December in two as well:
       - 2c-2a, the invite: start and back, the exchange, the keys fetched
         again once for every sign-in that waits on them, and linking with
         the name compared. Built (below).
       - 2c-2b, signing in: **Sign in with Name**, the second step, the
         budget kept for installations with provider people, and turning
         off, which ends the sessions the provider began. Built (below).
   - 2d, the key, split on 17 December in two:
     - 2d-1, the key itself: making it and its certificate, saving the
       provider with it, and the assertions it signs. Built (below).
     - 2d-2, a new key beside the old one, the warning before the
       certificate ends, and a client the provider refuses recorded, as
       "Setting it up" says. Built (below).
3. **Part 3, the pages:**
   - People's card and its sheet, the choice and account name in Invite,
     the button on the sign-in page, Your account and the person's page;
   - `GUIDE.md` and `INSTALL.md`, a line in `PRODUCT-PLAN.md`, and
     `CUSTODY-LAB.md`'s "no external authentication";
   - a browser test against a fake provider.
4. **Part 4, a provider on a private network:**
   - a root option at installation that names the provider's address and
     port, and its certificate authority when it has its own;
   - the helper dials that one private address, and no other private one.

   The gateway's own lock is unchanged.

**The live check:** Keycloak on a test VM through part 4, and one public
provider with a test account the maintainer chooses.

## Consequences

- **Leaving takes one step:** a person turned off at the provider cannot
  start a new Keybash sign-in.
- **One password fewer** for each person who uses it.
- **An outside dependency** for those people: while the provider is down,
  they cannot sign in. Administrators still can, and can move them to a
  password.
- **The provider knows** when each of them signs in.

## Limits

- **The provider's step is the provider's policy:** a browser already
  signed in there passes it without a password, for as long as the
  provider keeps that session. Keybash's own second factor is asked every
  time.
- **Checked at sign-in only:** a person turned off at the provider keeps an
  open Keybash session until its limits end it (15 minutes idle, 8 hours at
  most).
  - **End and block** on Sessions ends it at once.
  - There is no logout from the provider's side, and no refresh token.
- **Someone who administers both** Keybash and the provider can become a
  provider person: reset their password at the provider, then use Reset
  access → Their authenticator here. Activity records the reset. Where that
  matters, keep the two roles with different people.
- **IDs that come back:** Keybash trusts the provider never to give a
  person's ID to someone else. Authentik must keep its default, an ID made
  from a hash of the user's ID. Its username and e-mail modes let a new
  user inherit an old user's ID, and the guide will say so.
- **Administrators never use it.**
- **One provider,** with no groups, no roles from the provider, no
  automatic accounts and no SCIM. SAML and LDAP are Business candidates
  (ADR 0020).
- **Needs a name,** as passkeys do. Google needs one under a real domain.
- **Public providers only** until part 4. Names resolve as they do for the
  update checker.
- **A provider broken into** can pass its own step for a person. The second
  factor is what then stands in the way.

## Built so far

Part 1a, the helper, is in `internal/provider` and `keybash ask-provider`.
Part 1b, its units, is in the service plan and the installer, upgrade and
removal scripts. Part 2a, the checks, is in `internal/oidc`. Nothing asks
the helper or uses the checks yet: the gateway does from part 2b.

### What crosses the socket

- **Two questions:** **Fetch**, a GET of one address that must answer
  with one JSON object; and **Exchange**, a POST of one code to the token
  endpoint. The helper knows nothing of discovery: the gateway names every
  address, so the same Fetch reads the discovery document and the keys.
- **Every address** is HTTPS, a lower-case DNS name of two labels or more
  and never an address, the port it names or 443, with no user, no
  fragment, and only printable ASCII, at most 2048 bytes. Go's parser
  already refuses a percent-coded host.
- **An exchange** also carries the way the client proves itself (Basic,
  Post or Assertion), the client ID and the secret (printable ASCII, 255
  and 512 bytes at most), or the signed assertion (a compact JWS of 8 KiB
  at most), the code (printable, no space, 4096 bytes at most), the PKCE
  verifier (43 to 128 unreserved characters) and the address back, checked
  like any address.
- **Checked on both sides:** the gateway checks a request before it asks,
  and the helper again after it reads it. Every field goes with its length,
  and nothing may follow the last.
- **The answer:** one status, and with OK only, the body after its
  length: a JSON object of 64 KiB at most, or the ID token alone, of 16 KiB
  at most.
- **The statuses:** OK; Invalid; No name; Not public; Unreachable;
  Untrusted; Too large; Refused, for another status or a redirect; Client
  refused, for `invalid_client`, `unauthorized_client` or a 401; Grant
  refused, for `invalid_grant`; Busy, for a 429 or a failure on the
  provider's side. None repeats what the provider said.

### Choices made while building

- **No redirect, and one host per request:** the client's dial refuses
  any host:port but the one asked, and it follows no redirect, which Go
  would follow with a POST's body after a 307.
- **One way to prove the client:** with Basic, the ID and secret go only
  in the header, each form-encoded first as RFC 6749 2.3.1 says, and the
  body has no `client_id`. With Post or Assertion, nothing goes in the
  header.
- **Only the ID token comes back** from an exchange, and only in JWS
  form. The access and refresh tokens are read and dropped. Keybash asks
  for no refresh token, but some providers send one anyway.
- **Times:** 12 seconds inside the helper, under the unit's 15; 20
  seconds for the gateway's whole call.

### Tests

- **Shape:** `TestProviderRequestsAreCheckedBeforeAnything`,
  `TestProviderRequestsAreReadOnlyInTheirShape` and
  `TestProviderAnswersAreReadOnlyInTheirShape`.
- **Fetch and exchange:** `TestAFetchGetsOneDocument` and
  `TestAnExchangeReturnsOnlyTheIDToken`.
- **Network:** `TestTheHelperGoesOnlyOverVerifiedTLS` and
  `TestTheHelperDialsOnlyPublicAddresses`.
- **The socket:** `TestTheGatewayAndTheHelperSpeakOverTheSocket` and
  `TestTheGatewayReadsOnlyAnAnswer`. They run on Linux only, as the
  sender's do, since Windows' AF_UNIX loses a half-close now and then.
- **The command:** `TestTheCheckerRunsOnlyFromItsSocket` refuses
  `keybash ask-provider` run by hand, with an option or an address, or
  from another process's socket.
- **Sabotage, both directions,** 30 cases, each failing its test.
  - The checks loosened: plain HTTP, an address taken as a name, a user
    in the address, a short verifier, a secret too long, a line break in a
    client ID, a fetch carrying a client, a byte after the last field, an
    ID token over its bound, a way of two bytes.
  - The network loosened: a redirect followed, the client reaching
    another host, a private address dialled, another port dialled, TLS
    not verified.
  - What comes back: the whole token answer handed back, the secret sent
    two ways, a page taken as a document, the Basic pair not form-encoded.
  - Failures blurred: a refused code, a refused client, and an answer too
    large not told apart.
  - The other way: a named port, an address with a query, a secret with
    spaces, a verifier with a tilde, an ID token in bounds, a document in
    bounds, a public IPv6 address, and a document of the full bound, each
    refused.

### Its units (part 1b)

- **`keybash-provider.socket` and `keybash-provider.service`** are the
  alert sender's line for line, but for their names, the command, and
  `RuntimeMaxSec=15s`, over the 12 seconds the helper gives a question.
  The socket is `/run/keybash-provider/ask.sock`, root and the gateway's
  group, 0660, 20 starts a minute; the service runs as a user systemd
  makes for the run, within 64 MiB and 16 tasks, with the checker's two
  network lines.
- **One line more than the sender:** `StartLimitIntervalSec=60s` and
  `StartLimitBurst=20`, so the service may start as often as its socket
  triggers it. Found while building the service lab's burst: systemd's
  default of five starts in ten seconds fails the socket with
  `service-start-limit-hit`, and the gateway's budget of ten a minute
  would have tripped it. The sender and the checker start too seldom to
  need it. (That held for starts that work. Both have such lines since
  30 December 2026, for starts that fail: ADR 0024.)
- **The scripts:** `install.sh` checks the helper's boundary in the plan
  before its first change and starts its socket with the others.
  `upgrade.sh` carries the helper as a third pair, added to an install
  without it, taken back off by a failed upgrade, refused by name when
  half there. `uninstall.sh` removes both units and
  `/run/keybash-provider`.

### Tests of the units

- **The plan:** `TestTheProviderHelperIsBoundedLikeTheSender` compares the
  units with the sender's, line for line, for SSH and RDP installs, and
  finds the two start-limit lines in the helper alone.
  `TestEveryPlannedUnitIsInstalledUpgradedAndRemoved` finds the units in
  each script.
- **The service lab** (`TestKeybashSystemdServiceBoundary`, on a real
  systemd):
  - As the gateway, ten asks for Google's discovery document, two at a
    time, each come back with a document whose issuer is Google's, and
    the socket still listens after.
  - The control: with systemd's default limit set in a drop-in, the same
    burst leaves the socket failed with `service-start-limit-hit`.
  - Another account is refused the socket, and the helper's two network
    lines refuse a probe every private address but the stub resolver.
- **The install lab:**
  - The installed helper answers the gateway with Google's document and
    refuses the worker.
  - An upgrade adds it, alone and with the checker and the sender; a
    failed one leaves it out; half a helper is refused by its message.
  - Uninstall removes it.
  - Mutations: a plan whose helper lacks the stub resolver's line is
    refused by the installer's check and by the upgrader's, by their
    messages, and without the upgrader's check the same upgrade goes
    through.
- **Sabotage, both directions,** 23 one-line cases on the plan and the
  scripts, each failing its test.
  - Loosened: the default start limit kept, the start interval dropped,
    more time, the stub resolver's line dropped, the kernel boundary
    emptied, the socket open to everyone, the gateway's own account, Keybash's
    data readable, the socket's limit raised, another command, the
    sender's socket taken or required, a capability given, a private
    resolver let through, the units left out of the plan, and each script
    without the helper.
  - Tightened: a stricter start interval, less memory, the gateway shut
    out, less time than the helper's 12 seconds, and fewer tasks.

### The checks (part 2a)

`internal/oidc` reads what the provider publishes and checks what it
signs. It uses the standard library alone, like the passkey code, and
never touches the network: the helper fetches, and the gateway decides
with what the package says.

- **The issuer** (`ValidIssuer`): an address the helper reaches, as the
  helper's own check says, with no query or fragment.
  `DiscoveryURL` trims one final `/` and adds
  `/.well-known/openid-configuration`.
- **The discovery document** (`ReadDiscovery`), 64 KiB at most:
  - its `issuer` is exactly the one typed;
  - the authorization endpoint, the token endpoint and `jwks_uri`
    are addresses the helper reaches;
  - every other field named `*_endpoint` is an HTTPS address with a host;
  - each list holds 32 entries at most;
  - Keybash keeps its own algorithms among those listed, and its own ways
    of proving the client among those listed, each in its own order.
- **The keys** (`ReadKeys`), 64 at most. A key is used only when it is a
  signing key of a kind Keybash accepts, for an algorithm the provider
  listed:
  - RSA: a modulus of 2048 to 4096 bits, and an odd exponent of at least
    65537 that fits in 31 bits, each with no leading zero byte;
  - EC: P-256, the point on the curve;
  - OKP: Ed25519, 32 bytes, with no `y`.

  Every other key, and every key that does not read, is passed over, not
  refused.
- **The ID token** (`CheckIDToken`) is checked as "How Keybash checks a
  sign-in" says. Every refusal is the same error. A `kid` the keys lack is
  a second error, so that 2c can fetch the keys again.
- **What a token gives:** the `sub`, and for linking only, the account's
  `preferred_username`, `email`, `email_verified` and Google's `hd`. A name
  that is not a short line of text is dropped, and never refuses the
  token.

### Choices made while building the checks

- **Endpoints Keybash never calls** need only HTTPS: the userinfo and
  logout endpoints are never asked. Requiring the helper's rules there
  too would refuse providers for an address they never reach.
- **A way of proving the client** is now part of the save check. A
  document that lists none of Keybash's three ways would fail every
  sign-in. When the document lists none at all, `client_secret_basic` is
  assumed, as OpenID Connect Discovery says.
- **Members by their exact names:** the document, the keys, the token's
  header and its claims are each read as one JSON object, member by
  member. A name given twice, or anything after the object, refuses it.
  Go's own decoding into a struct would take the last of two names, and
  match a name in any case, so that a claim spelled `Nonce` or `EMAIL`
  could stand in for the one the provider meant.
- **Strict encodings:** every base64url value, in keys and tokens, is
  read strictly, so the same bytes cannot be written two ways. An ES256
  signature is the 64 bytes RFC 7518 gives, never DER, and a PS256 salt
  is the hash's length.
- **The header:** `crit` is refused, and `typ` must be absent or `JWT`, in
  any case, so an access token in JWT form is not taken as an ID token.
- **The key:** when two keys fit the token, it is refused. Each key
  verifies only its own algorithm, even when called directly. An
  algorithm Keybash does not accept is refused before the key is looked
  for, so a `none` token naming an unknown `kid` cannot ask for the keys
  again.
- **Times** are JSON numbers, fractions allowed, from 1970 to the year
  5000. A time written as text is refused.
- **`sub`** is printable ASCII. OpenID Connect allows only ASCII there,
  and a control character could break a line of Activity.
- **The nonce** is compared in constant time. An empty issuer, client ID
  or nonce expected refuses every token.
- **`email_verified`** is true, or the text `true`, as some providers send
  it.

### Tests of the checks

The tests make an RSA, a P-256 and an Ed25519 key, and sign each token
themselves.

- **Accepted:** a token for each of the four algorithms, and Google's
  issuer written both ways.
- **Each claim in turn,** refused when wrong and accepted at its bound:
  - the issuer;
  - the audience, one or many, with and without `azp`;
  - `exp`, `iat`, `nbf` when present, and the minute of clock difference;
  - the nonce, and `sub` of 255 and 256 bytes.
- **Algorithm confusion:**
  - `none`;
  - HS256 keyed with the RSA key's bytes, and with the key as written;
  - RS256 and EdDSA naming the P-256 key, and ES256 naming the RSA key.
- **Shapes:** padding, a non-canonical character, four parts, a DER
  signature, a longer salt, a token over 16 KiB, a long header, a `crit`
  header, an access token's `typ`, and claims changed after signing.
- **Members:** a name given twice, data after the object, an object cut
  short, claims as a list or as text, and names in another case, which
  neither stand in nor refuse.
- **Documents:** shaped as Google, Entra ID and Keycloak write theirs,
  plus 20 refused ones.
- **Keys:** 24 kinds that must be passed over, beside the three usable
  ones.
- **Sabotage, both directions:** 71 one-line cases, each failing its
  test.
  - Loosened, in each check: issuer and audience, `azp`, times, nonce,
    `sub`, `crit` and `typ`, the key choice, signature lengths and salts,
    lax base64, weak RSA keys, other curves, encryption keys, names given
    twice, data after an object, something other than an object, and
    every bound.
  - Tightened: no clock difference, five minutes of age, Google's short
    issuer refused, RSA of 4096 bits refused, `azp` always required, no
    default way of proving the client, a token naming no key refused,
    `typ` required in upper case, keys that name their algorithm dropped,
    exponents other than 65537 refused, an absent member refused, and
    `"true"` as text refused.

### Compared with go-oidc (16 December)

The maintainer asked whether a well-known library would be safer than
code of Keybash's own. The answer decides how every sign-in is checked,
so the source of `github.com/coreos/go-oidc/v3` v3.22.0, and of
`github.com/go-jose/go-jose/v4` v4.1.8 that it uses, was read check by
check against `internal/oidc`.

- **Checks go-oidc leaves to the caller:** the nonce, `azp` and the age
  of `iat`. Keybash makes all three.
- **Reading:** go-oidc decodes into Go structs, so a member named in
  another case, or given twice, is taken. go-jose reads base64url
  loosely, takes a PSS salt of any length, and sets no lower bound on an
  RSA key. Keybash refuses each of these.
- **Fetching:** go-oidc uses `http.DefaultClient` unless the caller gives
  another: no time limit, redirects followed, any address dialled, and
  the whole answer read. Endpoints in the document are not checked for
  HTTPS. A token that names no key is tried with every key. Keybash
  fetches only through the helper (HTTPS, public addresses, no redirects,
  bounded sizes, its own sandbox), and refuses a token that two keys fit.
- **Switches:** go-oidc has options that skip the issuer or the signature
  check. Keybash has none, so a later change cannot turn one on.
- **Advisories:** none for go-oidc itself. go-jose had six from 2024 to
  2026, most set off by crafted input: panics, and memory or CPU used
  without bound.

**Decision:** keep `internal/oidc`, standard library only. A library
would add two parties to trust and to follow for updates. And Keybash's
stricter checks could not be laid over it: they are in how each member
is read, which the library does before the caller sees anything.

**What go-oidc had that Keybash lacked, now taken:**

- `nbf` is honoured when a token has one, with the same minute of clock
  difference as `iat`. go-oidc allows five minutes.
- Key fetches started by an unknown `kid` are shared by every sign-in
  that waits (part 2c).
- Crafted input is what fuzzing finds, so the three readers are now
  fuzzed (below).

**Still owed:** before the final audit, the OpenID Foundation's
conformance suite for relying parties runs against Keybash on a test
machine. It needs Docker there, so it waits for the maintainer's word.

### Fuzz tests

`FuzzCheckIDToken`, `FuzzReadKeys` and `FuzzReadDiscovery` feed each
reader what a provider, or someone in its place, could send. Their seeds
run with every `go test`, and `go test -fuzz` searches further. The seeds
hold good input and input that must be refused: tokens signed by the
right key but wrong in one claim, a token changed after signing, `none`
and HS256, keys that must be passed over, and documents with an endpoint
the helper does not reach. So the checks below hold even without a
search. Whatever arrives:

- the reader does not panic, and answers only with its own errors;
- a token is taken only when its signed part is one of the good tokens
  the tests signed, and then only for their claims;
- keys are only of the kinds and sizes Keybash accepts, for the
  algorithms asked for, within their bounds;
- a document is read only for its own issuer, with the endpoints Keybash
  uses reachable by the helper, and what it keeps in Keybash's order.

Each ran for three minutes before this was merged, and found nothing:
8.6 million tokens, 6.0 million key sets and 6.8 million documents.

Sabotage, both directions: 33 one-line cases, each failing its test.

- Ten on `nbf`: ignored, read under another name, required, an
  unreadable or null one taken, no clock difference, two or ten minutes,
  one second stricter, and compared the wrong way.
- 23 caught by the fuzz tests' seeds alone:
  - a short token that panics;
  - errors not the reader's own;
  - no signature check;
  - each claim loosened;
  - `email_verified` read the wrong way;
  - Ed25519 keys for ES256;
  - weak, large or even RSA keys, and Ed25519 keys of 31 bytes;
  - each of the three endpoints unchecked;
  - another issuer;
  - the document's own algorithms kept.

### The settings (part 2b)

The gateway keeps the provider's settings, and asks the provider only
through the helper, within its own budget.

- **Two records** in `installation-v1`, each sealed under a name of its
  own:
  - `provider`, the settings:
    - the name on the button, the issuer, the client ID, and the way
      Keybash proves itself (a secret, until part 2d);
    - whether it is on, the secret's end date, and the end date already
      warned of;
    - the address back as it was when saved;
    - what saving found: the three endpoints, the algorithms and ways of
      proving the client Keybash has among those listed, and whether the
      provider sends `iss` back;
    - when it was checked.
  - `provider-secret`, the secret, written only while the provider is on.
  - The two are read together. Records that do not read, or do not agree,
    are refused, so nobody signs in through a provider on a guess:
    - on without a secret, or a secret while off;
    - an end date or a warning while off;
    - a warning of another date.
- **`/api/provider`,** administrators only (403 for anyone else):
  - `GET` tells the card:
    - whether this copy has the helper, is a team, and is reached by a
      name, and the address back;
    - the provider as saved, never the secret: whether its secret ends
      within thirty days or has ended, and whether the address back moved
      since it was saved.
  - `POST` `{"name", "issuer", "client_id", "secret", "secret_ends"}` sets
    the provider up, or changes it, and turns it on.
  - `POST /off` `{}` turns it off.
- **A save is checked in this order:**
  1. a factor proved within ten minutes (428), and the administrator's
     twenty changes a minute;
  2. the fields (400);
  3. a name and a team (409);
  4. a secret to keep, when none is typed (400);
  5. the provider, through the helper (below);
  6. again in the transaction that saves:
     - the proof still fresh (428);
     - an active administrator (403);
     - a team (409);
     - the same issuer and client ID for a kept secret (400).
- **The provider is checked** as "Setting it up" says:
  - the discovery document, then the keys, each read by `internal/oidc`;
  - a provider that takes no client secret waits for part 2d.
  - A provider that fails is named to the card in one word, with 422:
    - `no-name`, `not-public`, `unreachable`, `untrusted`, `too-large`,
      `refused` or `busy`, as the helper said;
    - `invalid`, when the helper refused the request itself;
    - `other-issuer`, `endpoint`, `no-algorithm`, `no-client-proof`,
      `no-key` or `unreadable`, as `internal/oidc` said;
    - `no-secret-way`.
  - Without the helper, nothing is saved (503).
- **The budget:** at most two asks at once and ten a minute, for everyone
  together, counted in the gateway. The socket allows twenty starts a
  minute. Past the budget, 429 says to try again in a minute
  (`Retry-After: 60`).
- **The secret's end date** is optional: a day after today, at most ten
  years ahead.
  - From thirty days before it, the card marks it.
  - Activity records it once, for a Health alert.
  - A record that cannot be written is tried again a minute later.
- **Activity:** `provider-set`, `provider-off` and
  `provider-secret-ending`, in the People group.
  - `provider-set` records the name, the issuer, the client ID, the way,
    whether the secret is new or kept, and its end date, if any.
  - Never the secret.
- **Alerts:**
  - setting the provider up, changing it and turning it off are a
    Security alert;
  - the secret's end within thirty days is a Health alert.

### Choices made while building the settings

- **Turning it off forgets the secret,** and its end date with it; the
  rest of the settings stay, off.
  - A secret nobody uses can still leak.
  - A provider turned off because it was broken into needs a new secret
    anyway.
  - Turning it on again asks for the secret. The links (part 2c) still
    stay.
- **A Security alert for every change of the provider.** The plan above
  had none.
  - A new provider decides who signs in, as much as a new administrator
    does, and the other administrators hear of it at once.
- **A team only, in the store too:** turning a provider on in Just me, or
  before the mode is chosen, is refused, not only hidden. Turning it off is
  always allowed. Part 2c offers the button only in a team as well.
- **A kept secret, checked twice:** an empty secret keeps the saved one
  only for the same issuer and client ID.
  - The transaction that saves checks it again.
  - So a change another administrator saved meanwhile never hands one
    client's secret to another.
- **Nothing asked in vain:** the fields, the name, the team and the secret
  to keep are checked before the helper is asked. A request that cannot
  be saved spends none of the budget.
- **The name on the button:** 1 to 32 letters of any script, digits,
  spaces, `.`, `-` and `&`, with no space at either end or two together.
- **Spaces pasted** around the name, the issuer and the client ID are
  dropped, never from the secret.
- **The issuer** is at most 255 bytes, so that Activity records it whole.
- **The same settings again** write nothing, whenever they were checked.
- **The address back** is kept as it was saved, so the card can say when
  a new name or port moved it.

### Tests of the settings

A fake helper stands in for the real one: it checks each request as the
real one does, and answers with documents and keys the tests make.

- **Who:** an approver, an auditor and a user get 403 for each request;
  without a session, 401.
- **A save:**
  - the helper is asked for the document, then the keys;
  - the card is told everything but the secret;
  - the secret is sealed in its own record;
  - a restart reads the same settings.
- **Fresh proof:** a stale proof saves nothing. Neither does a proof that
  grew stale while the helper was asked.
- **Fields:** 23 refused before the helper is asked, and each bound
  accepted.
- **The provider:** each word the helper or `internal/oidc` can give, and
  a helper that is gone.
- **The budget:** a third ask at once and an eleventh in the minute are
  refused, and a minute later one passes.
- **The secret:**
  - kept for the same issuer and client ID, refused for another;
  - a new secret alone is a change;
  - Activity never holds one.
- **Turning off:** the secret's record goes, the rest stays, and turning
  it on again needs the secret.
- **A team and a name:** Just me, the mode not chosen yet, and an address
  are refused; turning off still works.
- **The records:** 23 settings the store refuses to write, and records
  that do not agree or were sealed under the other name.
- **Changes while the helper is asked:** a role changed, another client
  or issuer saved, the secret forgotten, Just me chosen, and records
  broken.
- **The end date:**
  - marked to the second, and warned of once;
  - warned of again for a new date;
  - not warned of while off;
  - tried again a minute after a record that could not be written.
- **Sabotage, both directions:** 99 one-line cases, each
  failing its test.

### The people (part 2c-1)

The account record says how each person signs in. Nobody can sign in
through the provider yet: that comes with the round trip, in 2c-2.

- **The record:**
  - `Way` is `provider` for a provider person, and empty for a password.
  - `ProviderAccount` is the account name the administrator typed.
  - `Issuer` and `Subject` are the link. It is made when the invite is
    accepted at the provider (2c-2).
  - Each field is left out when empty, so older records keep their
    schema.
- **What the store refuses**, on reading a record and before writing one
  (`validAccount`, `validWay`):
  - a provider person who is an administrator;
  - a provider person with no account name, or with a password reset code;
  - an issuer without an ID, or an ID without an issuer;
  - a link on an invite;
  - anything of the provider on a password person.
- **Invites** (`POST /api/users`): `way` and `account` may be added. A
  provider invite needs a provider that is on, and a role other than
  administrator. It can never be accepted with a password.
- **Reset access → Both** (`POST /api/users/{id}/restart`) takes the same
  two fields. Any link goes: a provider person makes a new one by
  accepting the new invite.
- **No password:**
  - A provider person is never signed in by a password their record
    holds.
  - Their password is not changed on Your account, nor reset through
    Their password (409 `uses-provider`).
- **A passkey alone** (`/api/passkey/sign-in`): for a provider person it
  is refused with 409 `provider-first`. This happens only after its
  signature checks, and the passkey is not spent.
- **Links dropped:**
  - by a restore, with the passkeys;
  - by another issuer or client ID, in the same write as the settings,
    even while the provider is off.

  Turning off, a new secret or a new name keeps them.
- **The console:** `account-recover` sets a password, so a provider person
  it touches moves to that password, and Activity says so.
- **A start** that names the one account of a copy from before roles its
  administrator never names a provider person. The start goes on, and the
  operator's `account-recover --admin` names one.
- **Activity:** an invite and Reset access → Both record the way, and the
  account name for the provider. People shows the way, the account name
  and whether the provider has confirmed it.

### Choices made while building the people

- **Every write checked as a read is.** The store used to check a record
  only when reading it, so a faulty change could save a record that
  nobody could read after. `saveAccount` now refuses what `readAccount`
  would. Tests that need a broken record plant it from a test file.
- **Reset access → Both without a way** moves the person to a password,
  as before. Someone stays on the provider only when an administrator
  says so.
- **A provider invite needs a provider that is on,** so that no invite
  waits that nobody could accept.
- **Only a passkey's holder** learns that it must come after the
  provider: a wrong signature still gets the wrong password's answer.
- **Account names:** 1 to 255 bytes, no space or control character,
  with spaces at the ends dropped. 2c-2 compares them ignoring case.
- **The 422 reply of 2b** now carries its content type; it was set after
  the status, where it was lost.

### Tests of the people

- **Invites:**
  - refused with no provider, or as an administrator;
  - eleven malformed ways refused, with nothing made;
  - the name trimmed, and kept at 255 bytes;
  - a password invite as before;
  - Activity and People;
  - no provider invite taken with a password.
- **Administrators:** a provider person not made one, nor one moved to the
  provider. The store refuses both, and neither writes nor reads such a
  record.
- **Reset access → Both:**
  - each way;
  - the link dropped, also for the same way;
  - no way given meaning a password;
  - malformed ways;
  - the provider off.
- **No password:** sign-in, a reset code and a change are each refused,
  and work again once the person has a password.
- **A passkey alone:**
  - refused, not spent, and recorded;
  - a wrong signature still answered as before.
- **Links:**
  - kept by a new secret, name, end date, and off and on;
  - dropped by another client ID, and by another issuer while off;
  - dropped by a restore.
- **The console:** a provider person moved to a password.
- **A start:** a sole provider person is not named administrator, and
  nothing is written.
- **Records:**
  - 18 that are neither written nor read;
  - 7 a provider person may be.
- **Sabotage, both directions:** 48 one-line cases, each
  failing its test.

### The invite's round trip (part 2c-2a)

An invited provider person now accepts their invite at the provider.
**Sign in with Name** comes in 2c-2b, and the pages in part 3.

- **Starting** (`POST /api/invite/provider` with the username and the
  one-time code):
  - The code is checked, not used. A wrong code, a password invite, a
    blocked person and an invite past its time all get 401. Tries count as
    invite claims do: per address, then five a name and minute.
  - Without a provider that is on, a team and a DNS name there is no such
    route (404).
  - Keybash makes the state, the nonce and the PKCE verifier, 32 random
    bytes each, under a cookie of the trip's own: `__Host-keybash-provider`,
    HttpOnly, Secure and SameSite=Lax, for five minutes.
  - At most 256 trips wait, 8 from one address; a browser that starts again
    replaces its own.
  - The answer is the provider's address, with `response_type=code`,
    `response_mode=query`, PKCE (`S256`), the scopes
    `openid profile email` and `prompt=login`. Nothing is asked of the
    provider yet.
- **Coming back** (`GET /signin/provider/back`), the only request that
  carries a query:
  - The trip's cookie, the same address, the same settings and the
    matching state, in its five minutes. The trip ends at the first answer,
    whatever follows.
  - `iss` must be the issuer, and present when the provider said it sends
    it. An `error` ends it as the provider's no.
  - The code is exchanged through the helper, with the secret saved for
    these settings, the verifier and the same address back.
  - The ID token is checked with the provider's keys (part 2a).
  - The account must be the one the invite names: `preferred_username`, or
    `email` only when `email_verified` is true, equal to the name typed,
    ignoring case. With Google, `hd` must also be the name's domain.
  - An ID already linked to someone else is refused.
  - The invite must still be as it was when the trip began: not invited
    again, not blocked, not past its time, and naming the same account.
  - Then the person is linked, is no longer invited, and sets up their
    phone, with the invite as their setup code.
- **The answer is always a redirect** to the sign-in page, whose fragment
  names the outcome in one fixed word. Nothing the provider sent is shown,
  and the code leaves the address bar.
- **The keys** are kept in memory under the settings they were fetched for.
  They are fetched again after a day, or when a token names a key they
  lack, at most once a minute. While one fetch runs, everyone who needs the
  keys waits for it, and starts no other, even when it fails.
- **Activity:**
  - The invite accepted records `"way": "provider"`, and the first sign-in
    after it says it was through the organisation.
  - Refusals are grouped with other refused sign-ins, for the invited
    person, with one word: `provider-no`, `token`, `other-account` or
    `taken`.
  - A trip that is no longer this browser's records nothing, and neither
    does a provider that cannot be reached.

### Choices made while building the round trip

- **The query is allowed on one path only.** Every other request with a
  query is still refused before anything is read, as before.
- **The session cookie stays SameSite=Strict.** The provider's redirect is
  a navigation from another site, so a Strict cookie set there would not
  come back on a redirect straight to the workspace. Coming back therefore
  always ends on the sign-in page, and part 3 goes on from there.
- **The settings' generation:** every save counts one. A trip, the keys
  and a fetch under way each belong to one generation, so nothing begun
  under older settings is used. Saving also forgets every trip waiting.
- **The same address** is required to come back, as for passkey sign-in.
  A browser that moves to another network within five minutes starts
  again.
- **Refusals the person did not cause are not recorded:** a provider that
  cannot be reached, a busy helper, and a trip that is not this browser's.
- **Checks made twice:** a trip that is not found has no time left either,
  and saving both forgets the trips and counts a generation. Sabotage
  shows each pair, removed together, failing its test.

### Tests of the round trip

- **Accepting:**
  - the cookie, every parameter sent, and nothing asked of the provider
    when starting;
  - the exchange: the code, the secret, the address back, the way the
    client proves itself, and a verifier that matches the challenge;
  - the link, Activity, the phone set up with no password, and People;
  - the same answer again, and the code once accepted.
- **The way back:** twelve ways it is not this browser's, and three
  requests with a query elsewhere. None asks or records anything, and the
  invite still waits.
- **The provider's answer:** fifteen refusals, each with its word, its
  record or none, and the invite still waiting. An answer without `iss`
  from a provider that never said it sends one, and the budget spent.
- **The account:** six other accounts, an ID linked twice, the same ID from
  another issuer, a verified address in another case, and fourteen
  comparisons, Google's included.
- **The invite at both ends:** wrong codes, password invites, limits,
  blocked, past its time, off, outside a team and under an address; four
  changes while the browser is at the provider.
- **The keys:** one fetch for five waiting, then for four waiting on a
  fetch that fails; again after a minute for a key they lack, after a day,
  and not for older settings; a new key at the provider.
- **The trips waiting:** a browser starting again, 8 from one address, 256
  in all, and room made when their time ends. A save ends every trip and
  the keys of the settings before it; saving the same again ends nothing.
- **Sabotage, both directions:** 64 one-line cases, each failing its test.
  The trip's generation, checked again by the save that forgets every
  trip, passes when only one of the two is removed, and fails its test
  when both are.

### Signing in (part 2c-2b)

A linked provider person now signs in with **Sign in with Name**. The
button and its sentences come with the pages, in part 3.

- **Starting** (`POST /api/signin/provider`, with an empty body):
  - Without a provider that is on, a team and a DNS name there is no such
    route (404). `/api/setup` then names no provider, so the sign-in page
    offers none.
  - It counts against the address, as a password sign-in does: thirty a
    minute.
  - While nobody linked may sign in, it starts nothing and asks the
    provider nothing: 409 with `nobody`. A person linked and not blocked
    opens it. An invite waiting does not, since it is accepted through its
    own route, with its code. Strangers cannot spend the helper's budget
    of an installation without provider people.
  - The trip is the invite's (part 2c-2a), with the scope `openid` alone
    and no `prompt`: the provider may sign the person in without asking.
- **Coming back** has every check of the invite's trip. Then:
  - The issuer and the ID must name a person, and that person must not be
    blocked. Both refusals get the same word on the page, `not-allowed`:
    "Name signed you in, but this Keybash does not let that account in."
  - It counts against the person as a password sign-in does: five a minute
    from one address, thirty in all. Past either, and past the eight
    sign-ins a person may have at once, the page says to try again in a
    minute (`busy`).
  - The person then gets the second step, as after a password, and the
    page goes on with the word `continue`. A person linked who never set
    up their phone sets it up, with their setup code: the provider alone
    sets up nothing.
- **The second step:**
  - Their code or a recovery code, recorded as a sign-in through the
    organisation with the factor used.
  - Or a passkey. For a provider person a passkey finishes only the
    sign-in the provider began in the same browser: waiting for its
    second step, the person's own, within its five minutes. Anywhere else
    it is still refused as "sign in with the provider first", and not
    spent.
  - With Passkeys only, a passkey alone: the store accepts no code then,
    so a recovery code refused stays unused.
- **Every session of a provider person began at the provider**, since
  they have no password and a passkey alone does not sign them in. The
  gateway marks each one when it is issued, however often it is issued
  again (a new phone, new recovery codes, Passkeys only).
- **Turning off** ends every such session, at any step. Its record says
  how many it ended, and each ended sign-in that was ready records that
  its person was signed out. Trips waiting at the provider end too.
- **Activity:**
  - A sign-in records `"way": "provider"` beside its factor.
  - Refusals are grouped with other refused sign-ins, with one word:
    `provider-no`, `token`, `not-linked` (an ID linked to nobody, so
    recorded for nobody) or `not-allowed` (a person who may not sign in
    now).
  - `provider-off` records `sessions`, the number of sign-ins it ended.

### Choices made while building signing in

- **Only a linked person opens Sign in with Name,** not an invite waiting
  as the decision above first said. An invite is accepted through its own
  route, which its code guards, so nothing is lost, and the budget stays
  closed until someone can use it.
- **The address is counted when the trip starts, the person when it comes
  back.** Each start leads to at most one exchange, so the trip's start
  bounds the helper's use per address. The person is known only once the
  ID token is checked.
- **A code's sign-in keeps what its entry said.** Recording the factor
  used no longer replaces the entry's details, so a sign-in through the
  organisation keeps its way.
- **No team check on coming back.** Just me is refused while anyone else
  has an account, so a sign-in that finds its person always comes back to
  a team.
- **Checks for races no test reaches:** the person, read once by the ID and
  once by name, must be the same account at the same revision; and the
  settings' generation, the gateway's stopping and the request's end are
  checked again under the lock, as when an invite is accepted. Sabotage
  removing either of the first two passes the tests, as expected.

### Tests of signing in

- **Signing in:** the trip's cookie and every parameter sent, nothing
  asked of the provider when starting, the second step with a code, the
  session's stage and what it says, Activity, the same answer again, and a
  person who never set up their phone.
- **Starting only for someone:** an invite waiting, a blocked person, an
  empty body, thirty starts a minute from one address, off, outside a
  team and under an address.
- **Refusals:** an ID linked to nobody, the same ID from another issuer, a
  blocked person, the provider's no and another nonce, each with its word
  and record; five sign-ins a minute per person and address, and the
  ninth sign-in of a person at once.
- **The second step:** a recovery code; a passkey alone, from a ready
  session, from another person's sign-in and from one past its five
  minutes, all refused and not spent; a passkey after the provider in the
  same browser; Passkeys only, with codes refused and left unused.
- **Turning off:** two people's sign-ins at different steps, one issued
  again since, ended and counted, the administrator's kept, a trip
  waiting ended, turning off twice, the links back when it is on again,
  and a count of none.
- **Sabotage, both directions:** 38 one-line cases, each
  failing its test, and the two races above, which pass as expected.

### The key (part 2d-1)

Keybash can now prove its client with a key of its own (`private_key_jwt`,
RFC 7523) instead of a secret. A new key beside the old one, and the
warnings, came in 2d-2 (below); the card's buttons come in part 3.

- **Making it** (`POST /api/provider/key`, with an empty body):
  - Administrators only (403), with a factor proved within ten minutes
    (428), checked again before it is saved, and within their twenty
    changes a minute.
  - A DNS name (409), and in the store a team (409).
  - An RSA key of 3072 bits, exponent 65537, and a certificate for it,
    signed by itself: `CN=Keybash sign-in`, a random serial number of 127
    bits, SHA-256 with RSA, valid from an hour before it was made for two
    years, for digital signatures only, and not a certificate authority.
  - The answer is the key as the card shows it. Nothing is asked of the
    provider.
  - While the provider signs people in with the key, no other is made
    (409 `key-in-use`): the provider has only that key's certificate.
    Otherwise a new key replaces the one before. Part 2d-2 replaced this
    refusal: such a key now waits beside the key in use.
- **The record:** `provider-key`, sealed under a name of its own in
  `installation-v1`, holds the private key (PKCS #8) and the certificate.
  - It reads only as a key Keybash makes: RSA of 3072 bits, exponent
    65537, with a certificate signed SHA-256 with RSA for that very key.
  - Any other record is refused, and the provider's settings with it, so
    nobody signs in on a guess.
  - The private key never leaves the store and the gateway: no answer, log
    or Activity entry holds it.
- **The card** (`GET /api/provider`) is told `key`:
  - the certificate in PEM, to give the provider;
  - the same public key as a JWK set (`kty`, `use`, `alg`, `kid`, `n`,
    `e`), for a provider that takes one instead;
  - the key's ID, the base64url SHA-256 of the public key as the
    certificate holds it, which is also the ID Keycloak gives a
    certificate it is handed;
  - the certificate's SHA-1 thumbprint in hexadecimal, as Entra ID shows
    it;
  - the day the certificate ends.

  The provider's part names the key it was saved with.
- **Saving with the key** (`POST /api/provider` now takes `way` and `key`
  as well):
  - `"way": "key"` with the ID of the key whose certificate the provider
    was given, and an empty secret and end date (400 otherwise).
  - Another key, or none, is 409 `other-key`: before the provider is asked,
    and again in the transaction that saves. A key made again while the
    provider is checked is never saved in its place.
  - A provider that does not list `private_key_jwt`, or lists the
    algorithms it takes for assertions without RS256, is named
    `no-key-way` (422).
  - `"way": "secret"` saves as before, with an empty `key`.
  - Changing to the key forgets the secret and its end date.
  - Turning the provider off keeps the key and the ID it was saved with,
    so turning it on again needs no new certificate.
  - Going back to a secret needs one typed; the key stays.
- **Each exchange** carries an assertion signed for it, PKCS #1 v1.5 with
  SHA-256:
  - its header: `alg` RS256, `typ` JWT, `kid`, and the certificate's
    thumbprints `x5t` (SHA-1) and `x5t#S256`;
  - its claims: the client ID as `iss` and `sub`, the token endpoint as
    `aud`, a random GUID as `jti`, `iat` and `nbf` now, and `exp` a minute
    later;
  - the helper gets only the assertion, sent with `client_id` in the body,
    and only to the token endpoint it names.
- **The discovery document** (`internal/oidc`):
  `token_endpoint_auth_signing_alg_values_supported` is read by its exact
  name. When it is listed without RS256, a key is not among the ways
  Keybash has.
- **Activity:**
  - `provider-key-made` records the key's ID and the day its certificate
    ends, in the People group, with the provider's Security alert.
  - `provider-set` records `"key"`, the ID, in place of the secret's
    details.
  - `provider-off` records the way, since a secret is forgotten and a key
    stays.

### Choices made while building the key

- **The audience is the token endpoint, and the assertion goes only
  there.** Entra ID, Okta and Keycloak all ask for it. Attacks on
  `private_key_jwt` published in 2025 ("audience injection") need an
  assertion sent somewhere other than its audience. Keybash sends each
  assertion only to the address it names as audience, once.
- **RS256, with the key named three ways.** Every provider that takes a
  key takes RS256. Entra ID's page now shows PS256 with `x5t#S256`, so
  Keybash sends `x5t#S256` as well as `x5t` and `kid`. The live check in
  part 4 is to confirm it with Keycloak and one public provider.
- **The key stays when the provider is turned off,** unlike the secret.
  Its private part never left Keybash, so a provider broken into holds
  nothing of it, and the provider keeps the certificate, so turning on
  again needs nothing new. To retire the key, the administrator removes
  its certificate at the provider.
- **The save names the key.** The provider must have the certificate of
  the key in use, so the save names the key it was given, and the store
  checks it. A key made meanwhile, in another tab or by another
  administrator, never becomes the key in use unseen.
- **The settings name the key too,** and while on they read only with
  that key: a record of another key under them refuses them.
- **The store alone checks the team and the key in use.** A key refused
  there cost only the time to make it, within twenty changes a minute.
  Checking them first as well made no difference any test could see, so
  that was left out.
- **The serial number** has 127 random bits: positive, never zero, and the
  same length every time.
- **A check no test reaches:** the proof is checked again after the key is
  made, which takes a moment. Sabotage removing it passes, as expected.

### Tests of the key

- **Making it:** every field of the certificate, the ID and thumbprints
  computed again, the JWK set member by member, the card, the private
  key's parts in no answer, the record sealed apart, nothing asked of the
  provider, Activity and its alert, and a key made again.
- **Refusals:** an approver, an auditor and a user, no session, a GET,
  four bodies, stale proof, Just me and a mode not chosen, an address, a
  key in use (on the page and in the store), a key made again after
  turning off, and in the store a record it would not read, outside a
  team, and someone no longer an administrator.
- **Saving with the key:** no key made, eight fields that do not go with
  the way, another key's ID, a provider without a key or without RS256
  assertions (its keys not asked for), a secret changed to the key, the
  same again, turning off and on, back to a secret, and a key made again
  while the provider is checked.
- **Each exchange:** two sign-ins, each with the request's fields, the
  header, the signature checked with the certificate, every claim, and a
  GUID not sent before.
- **Records:** seven settings the store will not write; on without its
  key, with another key, or with the settings in its place; off, another
  key read; and nine records of keys Keybash does not make.
- **The discovery document:** the list read by name, with RS256 among
  others, without it, in lower case, empty, not a list, too long, and
  Keycloak's own.
- **Sabotage, both directions:** 61 one-line cases (57 in the gateway, 4
  in `internal/oidc`), each failing its test, and the check above that no
  test reaches, which passes as expected.

### A new key, the warnings and a refused client (part 2d-2)

A key can be changed while people sign in with it, and nothing ends
unseen: a certificate about to end, or a provider that refuses Keybash
itself, is told to the administrators.

- **A new key beside the key in use:** while the provider signs people in
  with the key, **Make a new key** (`POST /api/provider/key`) no longer
  refuses.
  - The new key waits beside the key in use, in a record of its own,
    `provider-key-next`, sealed under that name. It reads only beside the
    key in use, while the provider is on with the key, and as a key
    Keybash makes.
  - A key made again replaces the one waiting.
  - The card is told both: `key`, the key in use, and `next`, the key
    waiting, each as before, so the administrator gives the provider the
    new certificate.
  - Saving still names the key in use: the key waiting is `other-key`.
  - Turning off, or changing to a secret, forgets a key waiting.
  - Activity's `provider-key-made` adds `beside`, the key it waits beside.
- **Each exchange tries the new key first.** When the provider refuses the
  client, the other key is tried at once, in the same exchange: a provider
  proves the client before it reads the code (RFC 6749 3.2.1, 4.1.3).
  - A new key refused is not tried first again for ten minutes, so each
    sign-in does not ask twice. When the key in use is refused, the new
    key is still tried.
  - The first exchange the new key passes, answered with a token, makes it
    the key in use. The key before goes, its warning and any refusal with
    it.
  - Activity records `provider-key-used`, with the new key, its end, and
    the key before, whose certificate can then be removed at the provider.
    It is no alert.
- **The certificate's end:** the settings keep the day the certificate of
  the key in use ends (`key_ends`), checked against the key itself while
  on.
  - Thirty days before it, the card marks it, and Activity records
    `provider-key-ending` once, with the key and the day, as for a secret's
    end date.
  - A key waiting is not warned of. Taking it warns of its own end in turn.
- **A refused client:** an exchange the provider answers with Client
  refused (`invalid_client`, `unauthorized_client` or a 401), after both
  keys when two were tried, is recorded once as `provider-client-refused`,
  with the way and, with the key, the key in use.
  - The card is told `refused`, when it began.
  - The mark stays until an exchange passes, the provider is saved again,
    or it is turned off; then a new refusal is recorded again.
  - A refusal for settings saved since it was asked says nothing of them,
    and is not recorded.
- **Alerts:** both ends, the secret's and the key's, are one Health alert,
  `provider-ending`; a refused client is another, `provider-refused`.

### Choices made while building the new key

- **Tried in the same exchange, not on the next sign-in.** A person
  signing in while the provider has only one of the two certificates is
  never refused for it. This leans on the provider proving the client
  before it reads the code, as RFC 6749 asks; the live check in part 4
  is to confirm it with Keycloak and one public provider.
- **Taken only on a token.** A provider that refuses a code it does not
  know, `invalid_grant`, may not have proved the client first. So only an
  answer with a token makes the new key the key in use: a key the provider
  does not hold never replaces one it does.
- **Ten minutes' hold, in memory.** Until the administrator gives the
  provider the new certificate, each sign-in would otherwise ask twice,
  from a budget of ten asks a minute. The hold is not saved: after a
  restart, the new key is tried once more.
- **No alert for a new key taken.** It follows an administrator's own
  change, which was a Security alert when the key was made.
- **The refusal mark is saved,** like the warning, so the card keeps it
  after a restart, and a refusal is recorded once, not once per sign-in.
  Saving the same settings again takes it off: that is what an
  administrator does once the provider is fixed.
- **One alert for both ends.** The secret's and the key's end date are one
  kind of trouble, with one fix: give the provider a new secret or a new
  certificate before the day.

### Tests of the new key

- **Beside the key in use:** the card, the record sealed apart, Activity
  and its alert, the save naming the key in use and not the one waiting,
  the same settings again, another new key, and a key waiting forgotten on
  turning off and on changing to a secret.
- **Each exchange:** the new key first then the key in use, the hold of
  ten minutes, the new key taken on its first token with Activity and no
  alert, the key before never used again, and a provider given only the new
  key.
- **A refused client:** recorded once with its alert, the card marked, the
  person's refusal, a pass taking the mark off, recorded again, saving and
  turning off, both keys refused, and settings saved while it was asked.
- **The certificate's end:** warned of once at thirty days, ended, a key
  waiting not warned of, a key taken dropping the warning, and nothing
  while off.
- **The store:** a key taken only when it waits, a refusal only for its
  settings and key and only once, and a mark taken off only when there is
  one.
- **Records:** thirteen settings the store will not write, two it will,
  and a key waiting that is sealed as the key, has no certificate, is the
  key in use, or waits while off.
- **Sabotage, both directions:** 59 one-line cases, each failing its test.

## Tests, when built

- **Sabotage, both directions,** for every check of a sign-in: built in
  parts 2a, 2c-2a and 2c-2b (above).
- **Linking:** built in parts 2c-1 and 2c-2a (above).
- **Turning off and changing:** built in parts 2b, 2c-1 and 2c-2b (above).
- **The helper:** it refuses private addresses and every redirect, and the
  budget holds under the socket's limit.
- **The key:** the assertion verifies with the certificate and the helper
  never receives the key, built in part 2d-1 (above); a new key keeps the
  old one until it works, built in part 2d-2 (above).
- **No leaks:** the secret and the key never appear in Activity, a log or
  a page.
- **In a browser,** against a fake provider; and **on a real systemd,** in
  the service lab.
