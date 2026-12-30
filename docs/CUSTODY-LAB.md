# Durable identity and credential custody laboratory

> **Since 24 November 2026 (ADR 0010):** people no longer keep their own
> keys, passwords or connections. A server has accounts, each a key Keybash
> makes or a password typed once, and lists the people who sign in as it. The
> personal records, the reveal and the connection approvals described below are
> history; the first start of that version erases what they stored. The
> sealing, MFA and lease rules still hold. See `adr/0010-server-accounts.md`.

15 October 2026. This extends the memory-only identity experiment. Linux
operator provisioning, encrypted durable accounts, mandatory MFA, single-use
recovery and owner-scoped credential CRUD now exist. The loopback HTTPS lab
has its own bundled interface. It grants no SSH/RDP worker authority. Use
synthetic credentials only until remote authorization, installation, recovery
and independent candidate audit gates pass. There is no production release.

## Trust and cryptography

The local service UID, host administrator, kernel, filesystem and instance-key
holder are trusted. This is server-side encryption, not zero knowledge or
protection against a compromised service/browser. Login password replacement
does not reencrypt the vault with that password. A separate new random 32-byte
instance key is required; Denyfirst signing/release keys are never reused.

`custody.db` is an embedded bbolt transactional file, exclusively locked by one
process, with fsync enabled. Data directory permissions are owned 0700, regular
DB and key files owned 0600. Opened roots/inodes are pinned; final file symlinks
and changed entries are refused. The key's private directory must resolve
outside the data directory. Exported storage/provisioning refuses non-Linux.
Portable tests use private synthetic fixture helpers, not a runtime bypass.

HKDF-SHA256 derives independent wrap/index/check/recovery keys with a random instance
ID as salt and version/purpose labels. Each account/credential save generates
a new random 32-byte data key. Standard-library AES-GCM with random nonces
encrypts the record and wraps its data key separately. AAD binds instance,
record kind, immutable owner/record IDs and revision, with separate data/wrap
prefixes. The standard API generates/prefixes the nonce; nil at that API is
required, not a fixed nonce. An authenticated monotonic seal budget stops
before 2^31 wrapping operations: a change every second for 68 years. An
installation that got there would seal nothing more, so no change and no
sign-in, and a copy made then does not restore either, since restoring seals:
its way on is a new installation. The DB stores keyed username indexes and
encrypted accounts (hash, seed, recovery digests, revision, factor budget)
and credentials. Bootstrap status/expiry, instance ID, record IDs, counts,
sizes and access patterns are visible metadata; its state is HMAC protected.

Removed and replaced records do not stay on the file's free pages: every write
and every open overwrites those with zeros (ADR 0035). Copies made earlier, a
file system that never writes in place and an SSD's spare blocks are out of
its reach.

Wrong keys and changed tags/owner bindings fail closed. Whole-file rollback
(said for administrators in `BACKUP-RESTORE.md`, "Limits"),
record replay within an old authenticated database snapshot, arbitrary corrupt
bbolt files and offline deletion are not solved by AEAD. The same holds for
one record: someone who can write the database file, even without the
instance key, can put back an older copy of a single account or credential
(its own revision is what the associated data binds), restoring for example
an earlier password hash or recovery codes already spent. It helps only
someone who also knows the old secret. In the standard install the database
and the instance key share the gateway's owner, so this needs that owner's
access or a copy of the file taken outside it; detecting it would need a
monotonic counter kept beyond that owner's reach. An old backup could
resurrect a consumed code, so restore (`BACKUP-RESTORE.md`) resets every
account's factor and recovery codes in the same transaction that writes the
records. Filesystem quotas, crash/power-loss fault injection, key rotation and
migration remain gates. Do not copy a live DB file as a backup. Losing the instance key
loses access; host root or DB plus key can decrypt the records. Go/browser RAM,
swap, core dumps, already delivered bytes and clipboard retention cannot be
guaranteed erased by clearing local buffers or hiding a field.

## Identity and factor state

An operator prints a random single-use 15-minute bootstrap code once. Its
digest is stored; there is no default account or public registration. The
first successful account transaction consumes setup permanently, and makes the
code that account's own setup code (below). Offline renewal works only while
uninitialized and replaces the previous code.
Accounts have immutable random 128-bit IDs, case-sensitive restricted names,
encrypted fixed-version Argon2id hashes (64 MiB, three passes, four lanes).
Password creation/change also rejects the bundled 10k common-password list,
explicit long common examples and repeated short patterns. Comparison for
rejection is case-folded/trimmed; hashing preserves exact input bytes. This
offline list is not a complete breach corpus or a NIST compliance claim.

Password authentication issues only a five-minute `enroll` or `challenge`
session. No credential operation is allowed until MFA succeeds and rotates the
cookie. TOTP is RFC 6238 over an in-tree RFC 4226 HOTP (standard library only),
with a random 160-bit seed, SHA1, six digits, 30 seconds, +/- one time step.
The greatest consumed counter commits durably, and so does the count of wrong
codes at sign-in (ADR 0033): from the fifth in a row each next code waits twice
as long, from a minute to a day, unread until then; a day without a wrong code
takes one off. A known browser (ADR 0028) has a count of its own, a right
recovery code never waits, and a new password begins the counts again. Ten
random 128-bit recovery codes are shown once and only their owner-bound
HMAC-SHA256 digests under the separate derived recovery key persist. Each is
atomically removed when used. These random tokens are not user-chosen
passwords; login passwords always use Argon2id. The per-purpose, per-account
attempt budgets and KDF two-slot cap remain process-local; a restart resets
those limits but never the durable factor replay state or the count of wrong
codes.

Ready sessions expire after 15 idle minutes/eight absolute hours; status reads
and page loads do not extend idle, and a page says itself that the person
opened it (ADR 0032). Sessions/CSRF material are memory-only and die on
restart. Live operations recheck durable account identity/revision, and a
one-second sweep cancels changed cached generations. Password/factor/recovery
changes revoke previous sessions. Expired, canceled, corrupted or stale work
cannot grant fresh authority. Revealing or deleting a record or a connection,
password replacement and most changes need a
factor proved within ten minutes (`freshProof`). Completing sign-in counts
until its password check is ten minutes old. After that the server answers
`428`, and the page asks for the authenticator code, or an unused recovery
code, in a dialog and resends the action. The step-up takes the code alone
(`POST /api/reauth {"code"}`): the session proved the password at sign-in, and
what a stolen or unattended session lacks is the phone. Five wrong codes in a
row end that session (`stepUpFailures`), so a stolen session gets five guesses
rather than one every few seconds for eight hours; they count nowhere else, so
nobody's sign-in waits for them. A previously used TOTP must wait for the next
code. Under a name, a passkey (ADR 0022) does the same: `POST
/api/reauth/passkey/options` gives the session a challenge for five minutes,
and `POST /api/reauth/passkey` takes the signature, with the same limit and the
same five refusals. A passkey sign-in counts as fresh proof from that moment.
A change of the alerts (ADR 0024), new recovery codes, another phone and a new
passkey (ADR 0022) each need a factor proved for them alone: the page sends it to
`/api/reauth/once` or `/api/reauth/passkey/once`, which is a fresh proof like any
other and also allows the next such change, once. A sign-in with the last
recovery code allows the last three while it is fresh.
Adding a record, creating a connection, trusting a catalog identity and opening
an approved connection need only a ready MFA session.

Factor replacement retains the old seed until the new seed/code is confirmed.
Abandoning replacement leaves the old factor working. If the ten-minute proof
expires during replacement, sign out and sign in again before retrying. Local
offline account recovery changes the password and can explicitly clear a lost
factor, forcing new enrollment. The exclusive DB lock requires stopping the
lab first. No HTTP reset can bypass a factor by supplying only a password.

A password alone cannot enroll a first factor either. `account-add`, and any
`account-recover` that leaves the account without a factor, print one random
256-bit setup code. Only its SHA-256 digest and a 72-hour expiry are kept,
inside the encrypted account record. The enrollment seed is shown only after
that account's own unexpired code is proved; wrong codes keep nobody waiting,
enrollment spends the code, and the next recovery replaces it. The bootstrap
account's setup code is its bootstrap code: the page that created the account
has proved it, and a sign-in after an interruption asks for it again. Hand the
code to the person separately from the password.

## Roles and invites

Every account has one role, kept inside its encrypted record:

| Role | What it may do |
| --- | --- |
| user (stored empty) | the servers whose accounts list it, and its own account |
| `admin` | the same, plus servers and their accounts, people, requests, open sessions, Activity, backups, alerts and Installation |
| `auditor` | reads servers, requests, open sessions and Activity, and its own account; signs in to no server and changes nothing else |
| `approver` | the same as a user, plus the Requests page: it answers requests for access to the accounts that name it as an approver, or name none (ADR 0019) |

The bootstrap account is an administrator. A store from before roles that has
exactly one account names it administrator when the gateway starts; a store
with several and none waits for the operator's `account-recover --admin`. That
offline command also makes an account an unblocked administrator when none can
sign in. Unknown role words and malformed role records are refused.

The Users page is for a ready administrator. Listing needs the ready session.
Every change needs a factor proved within the fresh window, like revealing a
secret, and counts against a per-administrator budget:

- **Invite:** creates an account with a random 256-bit password nobody keeps
  and a 72-hour setup code, shown once to the administrator. Its holder posts
  username, code and a password they choose to `/api/invite`. That sets the
  password once, and continues at phone setup with the code already proved;
  it is the setup code until enrollment spends it. A password the rules
  refuse is refused first, whatever else is right. Every other claim costs an
  Argon2id derivation, so a wrong name, a wrong code, a spent code and an
  expired code look alike. Wrong claims count per name and per source. An invited account cannot sign in with any password.
- **Change role, block, unblock, reset access, delete:** each bumps the
  account's revision, which ends its sessions and terminals at once.
  - "Reset access" asks what the person lost:
    - **Their phone** clears the phone and recovery codes and gives a new
      setup code. The password stays and the account is not made an invite,
      so only its holder, with their own password and that code, can enroll
      again; the administrator who holds the code cannot sign in as them.
    - **Their password** (`/api/users/{id}/password`) gives a password-reset
      code and changes nothing else. On the sign-in page the holder chooses
      "Forgot password?" and sends their username, the code, their own
      current phone code or a recovery code, and a new password to
      `/api/password-reset`. All of it is checked in one transaction, which
      sets the password, spends the code and the factor, ends every session
      and signs that browser in.
      - A wrong name or code is refused before the factor is looked at. Five
        wrong factors beside the right code end that code, and count nowhere
        else (ADR 0033).
      - The administrator, who holds the code but not the phone, cannot
        become the account.
      - Only an enrolled account that is neither invited nor blocked gets a
        code. The code expires after 72 hours, and a new one replaces it.
      - Attempts with a wrong code count per name and per source, each after an
        Argon2id derivation. The right one waits for nobody's.
    - **Both: start over** (`/api/users/{id}/restart`) makes the account an
      invite with a new code, takes it off every server account and makes its
      role User, in one transaction, so the administrator who receives the code
      reaches nothing with it (ADR 0039). Its ID and name stay.
  - After the other two the role and the server accounts stay.
  - Delete takes it off every server account in the same transaction.

An administrator cannot change their own account on this page (their own
password and factor are on Account), and every change is refused unless an
active administrator remains. Nobody, administrators included, can read
another account's secrets: the API has no owner selector, and the list holds
only id, name, role and state.

Requests for access (ADR 0019) have an API of their own:

- `GET /api/requests`, for approvers, administrators and auditors: the
  newest 60 requests the viewer may see, each with at most three server
  names and the count of the rest; `more` counts those not shown, and
  `waiting` those the viewer may answer. An approved one says `running`
  while the time it opened still runs, and `end` when the viewer may end it
  now.
- `POST /api/requests` with `account` (the link ID a card of
  `/api/access` names), `seconds` and `reason`. A ready session is enough:
  asking gives nothing. 404 when the person does not need approval for it or
  is within an approved time, 409 when one waits already, 422 when nobody
  else could approve it, 429 past a limit.
- `POST /api/requests/{id}/withdraw`, by its asker.
- `POST /api/requests/{id}/approve`, `/deny` (with an optional `reason`) and
  `/end`: the Approver or Administrator role, a factor proved within the
  fresh window, and the servers limit. 404 for a request the actor cannot
  act on; 409, and the request closes, when it no longer applies.
- An administrator sets how each person on an account connects with fresh
  proof: `POST /api/accounts/{id}/grant` takes an optional `needs_approval`,
  `yes` or `no`, and `approval-require` and `approval-lift` take `person`
  (404 when they are not on it, 409 when they connect that way already).
  `approver-grant` and `approver-revoke` take `person`, and `longest` takes
  `seconds`.

## Vault and browser boundary

Up to 256 accounts, 256 credentials/owner, 4096 overall, 64 MiB live credential
ciphertext and a 256 MiB DB allocation cap. File growth/IO exhaustion refuse
writes; these limits are not a service-wide CPU/RAM/DoS guarantee.
Credentials are independent of future connections. Password secrets up to
4096 UTF-8 bytes, without NUL, and a single OpenSSH private key up to 64 KiB
(Ed25519, ECDSA P-256/384/521, or RSA 2048–8192 bits) are supported. Encrypted
keys require aes256-ctr/bcrypt, salt 16..64 bytes and 1..64 rounds before
invoking the library. Wrong passphrases, weak RSA, other curves, legacy PEM,
multiple keys, trailing data and a stored public half that is not the private
key's own refuse. A key that comes with its passphrase is unlocked once, when
it is saved, and kept as the same key without one: the record is sealed like
every other, and a passphrase sealed beside its key protects nothing, while
bcrypt on every connection cost 238 ms at 16 rounds on the test VM. Reveal
therefore shows the unlocked key. Keys an earlier version stored with their
passphrase are unlocked once when the gateway starts; one that no longer
opens is left as it was. A password serves SSH and RDP alike.
Labels/usernames reject controls and formatting characters. RDP domain fields,
other key formats, edit/export and sharing are not implemented in this slice.

The HTTP API accepts no owner selector. Metadata never includes secrets;
explicit fresh-authorized POST reveal does. Even relocated ciphertext cannot
cross owner AAD. Strict bounded scalar JSON rejects duplicate/unknown fields,
null, malformed Unicode and trailing values. Bodies are bounded/read-deadlined
before the session mutex; key parsing/KDF use bounded slots outside it. Secret
responses stop on observed session cancellation, but bytes already delivered
cannot be retracted. The loopback/numeric exact Host, TLS 1.3, exact Origin,
custom request header, page key, CSRF, secure HttpOnly SameSite Strict host
cookie, no-store on every page and answer, self-only CSP and fixed public errors
remain enforced. Only Keybash's own scripts, styles, font and desktop module may
stay in the browser, which asks each time whether they are still the same.

A person without an SSH key can have one made here
(`POST /api/credentials/generate {"name","username"}`, a ready session like any
new record). It is an Ed25519 key sealed like every record; its private half
is never revealed (`reveal` answers 403) and the API never returns it. Only
its public `authorized_keys` line leaves, shown as one command to append it
on the server, which the person pastes through the terminal's paste review.
Imported records cannot claim to be made here. Encrypted backups hold it like
any record, so a restore keeps it working.

The workspace has a page per path, one document behind the session: `/` for the
person's servers, `/files` and `/account`, and for those whose role opens them
`/servers`, `/accounts`, `/users`, `/requests`, `/sessions`, `/activity`,
`/backups`, `/alerts` and `/installation`. The script shows the part the path names, and the menu marks
it. On a phone the menu folds behind one button, in a bar that names the
page; the button opens the pages and Sign out, and Escape or a tap elsewhere
folds them again. Before the first connection a short guide lists the three
steps. Until the second factor is done (phone setup, the code, the first
recovery codes) the page is its card alone in the middle, with no menu, and
Sign out under it. On a copy set up since ADR 0021, the first administrator
then answers who will use it, Just me or A team, on a card of the same kind.
Deleting a key, a password or a connection first asks in a sheet.

Each account chooses its look: System, Light or Dark (System until chosen),
and the menu open or collapsed to its icons. The choice is kept with the
account, not in the browser: a ready session of any role sends
`POST /api/preferences {"theme","menu"}` with exactly the words `system`,
`light` or `dark` and `open` or `collapsed`. It is sealed like every record,
under the account's own name in the optional `preferences-v1` namespace,
deleted with the account and carried by a backup. Every page arrives with it
on its root tag (`data-theme`, `data-menu`), written only from those words, so
it is right from the first paint. A look reaches no server and changes no
security. A desktop's picture (`POST /api/preferences/picture`, `smooth` or
`sharp`) and zoom (`POST /api/preferences/zoom`, one of `100`, `110`, `125`,
`150`, `175` or `200`), and a terminal's text size
(`POST /api/preferences/text`, those or `80` and `90`), are kept in the same
record, `100` as none, and arrive on the session page's body tag. How the
Servers page lays out its servers (`POST /api/preferences/servers`, `cards`
or `list`) is kept there too, `cards` as none, and arrives on every
workspace page's root tag as `data-servers="list"`. Limit: an older binary
does not read a record holding a choice it does not know (a look, a picture,
a zoom, a text size or a Servers view): its pages show none, it will not
write over the record, and its backup refuses the store.

All assets are local; no CDN, external authentication, telemetry, QR image URL,
browser persistent storage or automatic clipboard read/write. The enrollment
reply carries the seed twice: as text and as QR modules of the standard key
URI (`otpauth://totp/Keybash:<account>?secret=…&issuer=Keybash`, SHA1/6/30 by
the format's defaults). The server encodes only its own seed and a validated
account name; the page draws the modules as one SVG path through DOM calls,
with a four-module white margin in both schemes, and removes code and text when
the page is hidden or the step ends. A QR code is a secret on screen like the
text: a camera that sees it can enroll the same factor. Confirmation with a
current code remains the proof that the phone holds the seed. Clipboard writes require an explicit copy action;
rejection gives manual selection guidance. Revealed secrets auto-hide after
60 seconds and on background/pagehide. One-time recovery codes survive a tab
switch for saving, but clear on pagehide/logout or acknowledgment. BFCache
restoration clears and reloads state. This cannot erase OS clipboard history.
This is not the desktop's clipboard, which has its own rules
(`BROWSER-RDP-PAGE.md`).

## Operator laboratory

Build from reviewed source with the pinned Go toolchain; no binary release is
published. On Linux create separate owned 0700 directories, e.g. `/srv/keybash-data`
and `/srv/keybash-key`, as the service UID. Run the following with synthetic
data and a locally trusted operator TLS certificate, whose SAN matches the
numeric listener. Do not log/redirect setup-code output into service logs.

```sh
go run ./cmd/keybash init --data /srv/keybash-data --key-file /srv/keybash-key/instance.key
go run ./cmd/keybash serve-lab --data /srv/keybash-data --key-file /srv/keybash-key/instance.key \
  --listen 127.0.0.1:8443 --tls-cert /operator/tls/cert.pem --tls-key /operator/tls/key.pem
```

Visit `https://127.0.0.1:8443/login`, enter the one-time code, create a unique
password, enroll MFA, and save recovery codes separately. There is no TLS trust
bypass. The listener is loopback unless `--allow-from` names the networks it
admits (`LAN-INGRESS.md`). To install Keybash, follow `INSTALL.md` instead.
`bootstrap-renew` reissues setup before initialization only. Stop the lab before
`account-add` or `account-recover` (optional `--lost-mfa`, and `--admin` to make
the account an unblocked administrator). On a terminal these ask for the
username and, twice and without showing it, the password. From a pipe they read
exactly two LF-delimited stdin lines: username, password, with an optional final
LF, total 2048 bytes. They emit neither password nor account; when the account has no
factor afterwards they print its one-time setup code (above). Supply stdin through an
operator-controlled private mechanism, never CLI arguments, environment,
shell history or a command containing the password. Passwords containing LF
cannot use this offline two-line protocol. HTTP password input preserves UTF-8.
Provisioning failures retain existing files and require operator inspection;
the tool never deletes/replaces an installation or silently generates a lost key.

## Evidence and remaining work

`TestCustodyHTTPBootstrapAndMFA`, `TestCustodyMFAReplayRecoveryAndRestart`,
`TestCustodyFactorFailuresPersistAndReplacementKeepsOldMFA`,
`TestCustodyCiphertextOwnerBindingTamperAndPlaintextAbsence`,
`TestCustodyRandomEnvelopesQuotaAndHTTPIsolation`,
`TestCustodySSHRejectsCostBombAndMismatchedPublic`,
`TestCustodyOfflineRecoveryBootstrapRenewalAndSealLimit`,
`TestCustodyStrictFieldsAndSlowBodyIsolation`, `TestCustodyCancelledReauthentication`
exercise successful/refused/malformed/abusive synthetic flows. Linux CI also
runs `TestCustodyLinuxPrivateProvisioning` and
`TestOperatorLinuxInitBootstrapAndOfflineRecovery`; portable tests do not prove
Linux permission behavior. `TestBrowserDurableCustody` uses Edge locally and
Chromium in required CI, including restart/replay, DOM labels, fresh proof,
failure handling, cookies, and absence of external/secret URL requests or of
anything in storage but the page key. `TestBrowserPageKey` shows in a real
browser that a program on another port of the same address receives the session
cookie and opens nothing with it.
`FuzzCustodyFields` gets two million executions with a hard timeout in CI.
See `VERIFICATION.md` for deliberate sabotage and adversarial self-review.

Follow-up: `OWNED-REMOTE-LAB.md` links owned records/MFA/custody to synthetic
SSH and isolated native RDP browser sessions with revocation. The installer, the
workspace, Activity, backup and restore have been built since. What remains is in
`STATUS.md`.
