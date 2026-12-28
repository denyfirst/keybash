# Backup, key recovery and restore

Keybash keeps two things that only together open the stored credentials: the
custody database in the data directory, and the 32-byte instance key in its own
directory. A backup copies the first; the key is written down once, separately.

There are two ways to make one, and both write the same file:

- **The Backups page** (ADR 0015): the running gateway makes a copy every day
  by default, and when an administrator presses Back up now. Nobody is
  disconnected. This is the way to use.
- **The `keybash backup` command**, offline, with the service stopped (below).

## Backups from the page

Administrators only (`GUIDE.md`, "Backups").

- **What:** the file `keybash backup` writes, its records verified and copied
  out in one read transaction of the running database, so `keybash restore`
  restores it unchanged.
- **Where:** `/var/lib/keybash/backups`, a private folder (0700) in the data
  directory; each copy is a new 0600 file named for the time it was made, such
  as `keybash-20261201T031500Z.backup`. A folder that is a link, or is not
  private, is refused. Files in it that are not copies are left alone.
- **When:** every day (the default), every week, or never. The next copy is due
  when the newest in the folder is as old as that; after a start, a copy that
  is due is made 10 to 20 minutes later. Back up now runs at most once a
  minute, and needs the phone confirmed in the last ten minutes, since a new
  copy can replace the oldest. A scheduled copy that fails is tried again an
  hour later.
- **Checked:** after it is written and synced, the copy is read back. It must
  open with this installation's key, name this instance, parse, and hold
  exactly what was sealed. Otherwise it is removed. Until then it has a
  temporary name no copy has (`.keybash-partial-…`), and it takes its own
  only after its entry is written: a copy cut short is never listed, and the
  next start sweeps what it left.
- **Room:** no copy is made that would leave less than 512 MiB and twice its
  own size free, so the database can always record.
- **Kept:** the newest 7, 14 (the default), 30 or 90. Older copies are removed
  only after a new one is checked and recorded.
- **Recorded:** `backup-made`, `backup-failed`, `backup-downloaded` and
  `backups-changed` in Activity. A copy whose entry cannot be written is
  removed, so every copy on disk has its entry.
- **Downloaded** from the page, to keep one elsewhere: administrators only,
  with the phone confirmed in the last ten minutes, recorded before a byte is
  sent, with up to 20 minutes to arrive on a slow link.

## Step by step on an installed server

The database has one owner at a time, so each command runs as the gateway's
account with the gateway stopped. Sessions close while it is stopped.

**The recovery code.** The installer printed it once. Keep it on paper or in a
password manager, apart from the server and from the backups. To print it
again:

```sh
sudo systemctl stop keybash-gateway
sudo setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups --reset-env -- \
  /usr/local/libexec/keybash/keybash key-export --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key
sudo systemctl start keybash-gateway
```

**A backup.** Make a private directory for it once, then:

```sh
sudo install -d -o keybash-gateway -g keybash-gateway -m 0700 /var/backups/keybash-custody
sudo systemctl stop keybash-gateway
sudo setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups --reset-env -- \
  /usr/local/libexec/keybash/keybash backup --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key \
  --out=/var/backups/keybash-custody/keybash-$(date -u +%Y%m%dT%H%M%SZ).backup
sudo systemctl start keybash-gateway
```

The file holds no key and no plaintext secret, not even usernames, so it can
be copied to another disk or site. Never keep it with the recovery code.

**A restore.** Restore writes into an empty private directory owned by the
account that runs it, with the key written from the recovery code (read from
standard input, never from an argument):

```sh
mkdir -m 700 restored-data restored-keys
keybash key-import --data=restored-data --key-file=restored-keys/instance.key
keybash restore --data=restored-data --key-file=restored-keys/instance.key --in=keybash-….backup
```

It prints one setup code per account; give each person their own. Every
account sets up its phone again (see "Restore" below). Pointing an installed
service at a restored directory is not scripted yet.

**Check your backups.** From time to time, restore one into a spare empty
directory, check that it opens, then delete that directory. Making backups
alone is not enough.

## Restoring a copy

A copy from the Backups page restores the same way. Use one you downloaded,
or one from `/var/lib/keybash/backups` on the old server's disk. You need the
installation's recovery code (`KB1-…`); without it no copy opens.

1. Copy the file to the machine that will run Keybash.
2. As the account that will own the data, write the key from the recovery code
   and restore into a new, empty private directory:

   ```sh
   mkdir -m 700 restored-data restored-keys
   keybash key-import --data=restored-data --key-file=restored-keys/instance.key
   keybash restore --data=restored-data --key-file=restored-keys/instance.key --in=keybash-20261201T031500Z.backup
   ```

3. Give each person the setup code printed for them. Everyone sets up their
   phone again, and adds their passkeys again; passwords stay.

Restore refuses a copy that does not open with that key, one changed by even a
byte, and a directory that already holds a database. Pointing an installed
service at the restored directory is not scripted yet.

## Commands

All four are offline operator commands. Like `account-add`, they take the
database's exclusive lock, so the service is stopped while `backup` or
`key-export` runs. Nothing secret is read from arguments or the environment.

| Command | Does |
|---|---|
| `keybash backup --data D --key-file K --out FILE` | writes a sealed backup to a new 0600 file; refuses an existing file and the key's own directory |
| `keybash key-export --data D --key-file K` | prints the instance key's recovery code, only after that key has opened the store |
| `keybash key-import --data D --key-file K` | reads a recovery code on stdin and writes a new 0600 key file; never replaces one |
| `keybash restore --data D --key-file K --in FILE` | restores into a private data directory that has no database, and prints one setup code per account |

## What a backup is

A logical copy of every custody namespace, read in one transaction: the state,
the people's accounts and their name index, the servers, the accounts on them,
each person's chosen look, the Activity record with any file operation still
waiting for its answer, the requests for access, and the installation's
settings, with the alert channels' secrets and Keybash's own certificate among
them. Before anything is written, every record is read as the service
would read it: the state's tag, each account, one name-index entry per
account, each look under its own account's name, each server, each server
account on listed servers only, with a name of its own on each and only people
who exist and are not auditors, and each entry, request and setting, within the
write quotas (256 accounts, 256 servers, 16 accounts per server and 2048 overall,
one look per account). A store holding any other namespace, a nested one, a record that does
not read, or anything earlier versions kept for the personal path (ADR 0010)
is refused rather than backed up in part.

A backup taken by an earlier version still restores. Its personal keys,
passwords and connections and its shared credentials are read past and
dropped, and its servers' access lists are erased, in the restore's own
transaction. Server accounts an earlier version kept under one server become
accounts on that server (ADR 0018). A copy from before server accounts has
servers and people but no accounts on them until an administrator adds some.

The copy is sealed with AES-256-GCM (random nonce) under a key derived from the
instance key by HKDF for that one file (a random 32-byte salt). The header,
which names the format, the instance ID, the creation time and the salt, is the
associated data, so none of it can change undetected. The records inside are
already the store's own envelopes; the file encryption also hides usernames'
index entries, record counts and sizes. A backup contains no key and no
plaintext secret, and records the program version that wrote it.

## The instance key's recovery code

`KB1-` followed by the key and a four-byte check in base32, in groups of five
(73 characters). Case and separators do not matter on import; a mistyped
character fails the check, and only canonical base32 is accepted. Keep it apart
from the server and from the backups: on paper or in a password manager.

Lose the key and its code, and no backup can ever be opened; there is no
recovery by Keybash or anyone else. Anyone with both a backup and the key can
read every stored credential, as anyone with the server's disk and key could.

## Restore

Restore reads at most `MaxBackupFile` bytes, checks the header, and decrypts
before creating anything: a wrong key, another instance's key or a changed
byte creates no file. Entries must be in canonical order (namespaces in file
order, keys strictly increasing), so nothing can repeat.

The database is created exclusively. Copying the records, the full
verification above and the reset of every account's MFA commit in **one**
transaction. On any refusal the new file is removed; an existing database is
never touched. The restored instance keeps its instance ID, so the same key
opens it.

Every account's TOTP seed, recovery codes and passkeys are cleared, its
"Passkeys only" is turned off, and a fresh one-time setup code is issued, exactly
as `account-recover --lost-mfa` does. An old
backup would otherwise bring back recovery codes used since it was made, or a
factor that was replaced because it leaked. Passwords are kept; enrolling again
needs the password and the setup code together. Users delete the old Keybash
entry from their authenticator app and enroll anew.

## Limits

- A backup is a point in time. Restoring it brings back server accounts and
  their keys and passwords as they were then: an account removed or a secret
  replaced since, or a person's password changed since, returns to its old
  value. Rotate what
  changed for a reason, and use `account-recover` for a user whose password
  changed after the backup.
- A copy made before a removal still holds what was removed, sealed (ADR
  0035). When a key or password must be worth nothing at once, take the key's
  line off the server, or change the password there; deleting the older copies
  is not enough if anyone else has one.
- **Keybash does not notice an old database put back.** Whoever can write
  `/var/lib/keybash/custody.db`, which takes root on the server or the
  gateway's own user, can replace it with an older copy without
  `keybash restore`. People removed since are then back with their old
  passwords and authenticators, and the Activity record ends where that copy
  does, with nothing to show it. Keep copies of the database, the ones an
  upgrade makes too, as carefully as the server itself.
- Restore replaces an instance, it does not fork one. Running the restored
  instance beside the original with the same key is not supported.
- `keybash backup` needs a stopped service; the gateway's own copies do not.
  Those copies stay on the server, and are lost with its disk, unless one is
  downloaded or another disk is mounted at the folder: nothing copies them off
  the server by itself yet. Copying a live `custody.db` is still not a backup.
- Restoring is offline, onto a new data directory; the web pages cannot
  restore, since a restore replaces the installation they run in.
- There is no optional passphrase on the backup file itself yet; its secrecy
  rests on the instance key alone.
- Key rotation is not implemented: a key that may have leaked cannot yet be
  replaced while keeping the data.

## Evidence

`TestBackupRestoresEveryRecordAndResetsMFA`,
`TestRestoreRefusesWrongKeyTamperingAndExistingFiles`,
`TestRestoreRefusesMalformedOrInconsistentBodies`,
`TestBackupRefusesWhatItCouldNotRestore`, `TestBackupHoldsTheWriteQuotas`,
`TestInstanceKeyCodeRoundTripAndTypos`, `FuzzBackupFile` and, on Linux, the
whole operator path in `TestOperatorLinuxBackupKeyRecoveryAndRestore`.

The page's copies (ADR 0015): `TestACopyRestoresWithTheOfflineCommand`,
`TestACopyThatFailsIsNotKept`, `TestOnlyTheNewestCopiesAreKept`,
`TestTheScheduleMakesACopyWhenOneIsDue`,
`TestTheBackupScheduleIsAnAdministratorsRecordedChoice`,
`TestTheBackupScheduleIsCheckedLikeEveryRecord`,
`TestDownloadingACopyNeedsAFreshFactorAndIsRecordedFirst`,
`TestDownloadingIsLimitedLikeOtherChanges`, `TestOnlyAdministratorsUseBackups`,
`TestBackUpNowIsLimitedAndRecorded`, `TestACopyIsNamedOnlyOnceCheckedAndRecorded`,
`TestAFailedCopyRemovesNoOlderOne`, `TestACopyFromTheFutureDoesNotHoldTheScheduleBack`,
`TestALargeCopyDownloadsWholeOverASlowLink`,
`TestABackupFolderThatIsNotPrivateIsRefused` (Linux), and the Backups stage of
`TestBrowserDurableCustody`.
