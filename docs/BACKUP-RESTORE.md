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
  hour later. A copy dated after the server's clock, made while that clock was
  wrong, counts as none: the schedule goes on without it, and the page marks it.
- **Damage:** a record that does not read stops the copy: administrators get an
  alert, and the page and Activity say which kind of record it is. A block of
  the activity record that does not read is copied as it is, and a person's
  chosen look is left out, so neither stops the backups; the page says that it
  was found. When a page of the file itself does not read, which a failing disk
  can leave, no copy can be made of it either: Keybash goes on with everything
  that does not need that page, and the newest copy is the way back.
- **Checked:** after it is written and synced, the copy is read back. It must
  be what was written, open with this installation's key, name this instance, parse, and hold
  exactly what was sealed. Otherwise it is removed. Until then it has a
  temporary name no copy has (`.keybash-partial-…`), and it takes its own
  only after its entry is written: a copy cut short is never listed, and the
  next start sweeps what it left.
- **Room:** no copy is made that would leave less than 512 MiB and twice its
  own size free, so the database can always record.
- **Kept:** the newest 7, 14 (the default), 30 or 90. Older copies are removed
  only after a new one is checked and recorded, those dated after the server's
  clock first.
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

**Check your backups.** Making them is not enough. From time to time, open one
in a spare folder, on any Linux machine with the `keybash` program: this
starts nothing, and changes nothing where Keybash runs. The second command
asks for the recovery code; it is not shown as you type it.

```sh
mkdir -m 700 check-data check-keys
keybash key-import --data=check-data --key-file=check-keys/instance.key
keybash restore --data=check-data --key-file=check-keys/instance.key --in=keybash-20261201T031500Z.backup
```

It prints how many people, servers and accounts the copy holds, and a code for
each person, which is good only in that folder. Then delete both folders: they
hold everything, and the key that opens it.

```sh
rm -r check-data check-keys
```

## Restoring a copy

The installer starts Keybash on a copy. You need two things:

- **A copy:** one you downloaded, or the newest in `/var/lib/keybash/backups`
  on the old server's disk.
- **The recovery code** (`KB1-…`) of the Keybash it is from. Without it no copy
  opens.

What is in the copy comes back: people, servers, the accounts on them with
their keys and passwords, settings, and Activity up to that moment. What
happened after it was made does not.

### On a new server

Install Keybash as `INSTALL.md` says, from the same version as the old one or
a newer one, and add `--restore` with the file to the install line. Name the
networks your servers are in, as you would for a new Keybash:

```sh
sudo sh scripts/install.sh --stage="$HOME/keybash-stage" --target-networks=192.168.1.0/24 \
  --tls-cert="$HOME/keybash-tls/cert.pem" --tls-key="$HOME/keybash-tls/key.pem" \
  --listen=192.168.1.10:8443 --allow-from=192.168.1.0/24 --server-name=keybash.lan \
  --restore="$HOME/keybash-20261201T031500Z.backup"
```

1. It asks for the recovery code. Paste it or type it: it is not shown.
   Capitals, dashes and spaces do not matter, and a mistyped character is
   noticed. The copy is opened before anything changes on the server, so with
   a wrong code, or a file that is not whole, nothing has happened.
2. It installs and starts Keybash, and shows one setup code for each person,
   once.
3. Give each person their own code. Everyone signs in with the password they
   had, and sets up their phone again with the code, within 72 hours. Passkeys
   are added again.

Give the new server the old one's name (`--server-name`), and people go on
using the same address. The recovery code stays the same one.

### On the same server

When Keybash says that its database is damaged, or a mistake has to be undone.
If a disk is failing, use a new server. The gateway's journal says which it is:

```sh
sudo journalctl -u keybash-gateway --since=-7d | grep 'keybash: '
```

- **the database file is damaged:** a page of it does not read.
- **the activity record is not whole:** entries were taken out or changed
  outside Keybash, or a page of the file does not read, which the first line
  then says too. When it does not, find out who could write the file.
- **the disk does not take the database's last state:** nothing can be changed
  until it does. Nothing is lost yet: look at the disk first, and at the room
  left on it. Keybash goes on by itself once the disk takes a write.
- **the database takes no more changes until Keybash starts again:** look at
  the disk, then `sudo systemctl restart keybash-gateway`.

**Look first at which copy you go back to.** Everything since then is lost:
people and servers added, passwords changed, what Activity holds.

1. Remove the programs. The data stays:

   ```sh
   sudo sh scripts/uninstall.sh
   ```

2. Put the old data aside, and remove the two accounts:

   ```sh
   sudo mkdir -m 700 /root/keybash-before
   sudo mv /var/lib/keybash /root/keybash-before/data
   sudo mv /etc/keybash /root/keybash-before/etc
   sudo userdel keybash-gateway
   sudo userdel keybash-worker
   ```

3. See which copies there are, the newest last:

   ```sh
   sudo ls /root/keybash-before/data/backups
   ```

4. Install as above, with `--restore=/root/keybash-before/data/backups/…` and
   the file you chose. The certificate it had is in
   `/root/keybash-before/etc/tls`, as `cert.pem` and `key.pem`.
5. When everyone has signed in, delete `/root/keybash-before`: it holds the old
   database and the key that opens it. Download or move the copies you want to
   keep first.

## Commands

All four are offline operator commands. Like `account-add`, they take the
database's exclusive lock, so the service is stopped while `backup` or
`key-export` runs. Nothing secret is read from arguments or the environment.

| Command | Does |
|---|---|
| `keybash backup --data D --key-file K --out FILE` | writes a sealed backup to a new 0600 file; refuses an existing file and the key's own directory |
| `keybash key-export --data D --key-file K` | prints the instance key's recovery code, only after that key has opened the store |
| `keybash key-import --data D --key-file K` | asks for a recovery code, or reads it on stdin, and writes a new 0600 key file; never replaces one |
| `keybash restore --data D --key-file K --in FILE` | restores into a private data directory that has no database, and prints one setup code per account |

`install.sh --restore` uses the last two, as root in a folder in `/run`, which
is memory and goes when it ends, and then gives the gateway the key and the
database.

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
is refused rather than backed up in part, and the refusal names the kind of
record: Keybash's first record, a person, a username's, a server, a server
account, a request, a file operation or a setting. It never names whose.

Two kinds do not stop a copy, because nobody signs in or connects with them,
and a year of copies that never came would cost far more:

- a block of the activity record that does not read is copied byte for byte.
  Activity goes on showing the break where it is, in the restored Keybash too;
- a person's chosen look that does not read is left out, and that person has
  the usual one.

Each copy's entry in Activity, the Backups page and the command say how many
there were.

The command also says when the activity record is not whole from some entry on,
and nothing that does not read explains it: entries were then taken out or
changed outside Keybash. The copy is made or restored all the same, and
whoever administers the server should find out what happened.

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
- What was taken from people since comes back too: somebody blocked or deleted
  is there again, a lowered role is the old one, and access whose time was cut
  short has its old end. Nobody signs in before you give them their setup code,
  so look at People, Servers and Requests first, and block who should not be
  back.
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
- The folder of the copies needs a disk that knows hard links, as every usual
  Linux file system does (ext4, XFS, Btrfs, ZFS): a copy gets its name by one,
  in one step and never in another's place. On exFAT, FAT and some network
  shares every copy fails, and the page says that it could not be written.
- The web pages cannot restore, since a restore replaces the installation they
  run in: it is the installer's, on the server's command line.
- While `install.sh --restore` opens a copy it needs about three times the
  copy's size free in `/run`, which is memory; it says so when there is less.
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
What does not read: `TestADamagedRecordIsPassedOrNamed`,
`TestADamagedBlockGoesIntoTheCopy`, `TestADamagedLookIsLeftOut` and
`TestTheCommandSaysWhatIsDamaged`, and of the file itself
`TestADamagedPageStopsOnlyWhatNeedsIt` and
`TestAStartSaysThatTheFileIsDamaged`. The installer's `--restore` runs in
`scripts/install-lab.sh` on a real systemd, as "On the same server" above says
it: a code of another Keybash changes nothing on the host, the right one gives
back the same key and people, the password goes on working, and the setup code
opens the phone's enrolment.

The page's copies (ADR 0015): `TestACopyRestoresWithTheOfflineCommand`,
`TestACopyThatFailsIsNotKept`, `TestOnlyTheNewestCopiesAreKept`,
`TestTheScheduleMakesACopyWhenOneIsDue`,
`TestTheBackupScheduleIsAnAdministratorsRecordedChoice`,
`TestTheBackupScheduleIsCheckedLikeEveryRecord`,
`TestDownloadingACopyNeedsAFreshFactorAndIsRecordedFirst`,
`TestDownloadingIsLimitedLikeOtherChanges`, `TestOnlyAdministratorsUseBackups`,
`TestBackUpNowIsLimitedAndRecorded`, `TestACopyIsNamedOnlyOnceCheckedAndRecorded`,
`TestAFailedCopyRemovesNoOlderOne`, `TestACopyFromTheFutureDoesNotHoldTheScheduleBack`,
`TestAClockThatWasAheadStopsNoCopies`, `TestCopiesFromTheFutureGoFirst`,
`TestACopyThatIsNotDueAfterAllIsNotMade`,
`TestALargeCopyDownloadsWholeOverASlowLink`,
`TestABackupFolderThatIsNotPrivateIsRefused` (Linux), and the Backups stage of
`TestBrowserDurableCustody`.
