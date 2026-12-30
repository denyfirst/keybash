# Installing Keybash from source

`scripts/build-stage.sh` builds a stage as an ordinary user and
`scripts/install.sh` installs it, as root, on a **fresh** Linux x86-64 host
with systemd and cgroup v2. `scripts/uninstall.sh` removes programs and units
and keeps data. The manual steps these scripts replace remain in
`TEST-SETUP.md`.
Once it runs, `GUIDE.md` says what each page is for.

This is a source installer for test and small self-hosted use, not a package
or a release; signed releases remain a gate. Keep only test data on it for now.

## Where it runs

On x86-64, on a system Keybash was really installed and used on, and no other:

| System | What to know |
|---|---|
| Ubuntu 24.04 | Every change is tested on it. |
| Debian 13 | See below. |
| Debian 12 | See below. Its Go is too old to build the stage. Use a signed release, or build the stage on another machine with Debian 13 or Ubuntu 24.04 and copy the directory over: the programs need nothing of the machine they were built on. |

On Debian:

- **`sudo`** is there only when root was given no password at Debian's own
  install. Otherwise `apt-get install sudo` as root and add yourself to the
  group `sudo`, or run the lines that begin with `sudo` as root.
- **Security updates** do not install themselves until you turn them on
  ("Keeping the server itself current").
- **A DNS server on your own network** is not enough for the release check and
  for alerts: they need systemd-resolved, which Debian does not install, or a
  public DNS server ("Checking for a newer release").

The servers people connect to can run anything that speaks SSH or RDP.

Fedora, Red Hat and their family keep the system's libraries elsewhere, and
the installer refuses there before it changes anything (ADR 0031).

## Step by step

For a **fresh** machine with one of these systems, systemd and cgroup v2. Give
Keybash a machine of its own: a browser sends a host's cookies to every program
on it, whatever the port. Keybash's sessions need more than the cookie
(ADR 0032), but another program there could still sign people out, or show a
page that looks like Keybash's.

The installer writes over no file, service or account; it checks everything
first and stops without touching anything when something is wrong.

### 1. Build the stage, as an ordinary user, not root

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends git golang-go python3 curl ca-certificates \
  bubblewrap openssl openssh-client
git clone https://github.com/denyfirst/keybash.git
cd keybash
sh scripts/build-stage.sh "$HOME/keybash-stage"
```

To reach Windows servers over RDP as well, add `--with-rdp`. It builds Keybash's
RDP proxy (`BROWSER-RDP-PROXY.md`) and the small runtime around it, and needs
rustup with the toolchain IronRDP pins. It fetches the C compiler it uses,
checked by hash, and installs none:

```sh
rustup toolchain install 1.94.1 --profile minimal
sh scripts/build-stage.sh "$HOME/keybash-stage" --with-rdp
```

**Or a signed release instead of a build.** Once Keybash publishes releases
(ADR 0013), a release is a ready stage. `VERIFY.md` checks its signature and
its checksums. Both of its archives unpack into one directory,
`keybash_vX.Y.Z_linux_amd64`, which holds `install.sh` too. Pass that
directory as `--stage` and run that `install.sh`. No checkout, Go or Rust is
needed on the server.

### 2. An HTTPS certificate, for testing

For the name or address browsers will use:

```sh
"$HOME/keybash-stage/bin/keybash-test-tls" --name keybash.lan --output "$HOME/keybash-tls"
```

Use `--address 127.0.0.1` instead when you will reach it through a tunnel.

The command writes `ca.pem`, `cert.pem` and `key.pem` and prints the
authority's fingerprint. The authority can sign **this one name only**, and
its private key was never written to disk (see "Test HTTPS" below).
1. Copy `ca.pem` to the PC and compare the fingerprint.
2. On Windows, add it to "Trusted Root Certification Authorities".

The browser then shows no warning.

### 3. The networks your servers are in

Servers are added after the install, on the Servers page. At the install you
name only the networks they are in, with `--target-networks`, for example
`192.168.1.0/24`. Beside them the gateway reaches this host itself and the
networks people open Keybash from (`--allow-from`), and nothing else: the
kernel refuses it every other address. The page adds servers inside
`--target-networks` only.
No website setting can widen them; that takes `upgrade.sh` on the server.
When you leave them out, the installer stops and suggests this host's own
network.

An existing `targets.json` (the format is in `OPERATOR-CATALOG-LAB.md`) can
still be given with `--catalog`: its servers move into the Servers page at the
first start, and their addresses become the default networks.

### 4. Install, as root

For use on this machine only, through a tunnel:

```sh
sudo sh scripts/install.sh --stage="$HOME/keybash-stage" --target-networks=192.168.1.0/24 \
  --tls-cert="$HOME/keybash-tls/cert.pem" --tls-key="$HOME/keybash-tls/key.pem"
```

So everyone in the office can connect without a tunnel. It is open only to
the networks you name (`LAN-INGRESS.md`):

```sh
sudo sh scripts/install.sh --stage="$HOME/keybash-stage" --target-networks=192.168.1.0/24 \
  --tls-cert="$HOME/keybash-tls/cert.pem" --tls-key="$HOME/keybash-tls/key.pem" \
  --listen=192.168.1.10:8443 --allow-from=192.168.1.0/24 --server-name=keybash.lan
```

People then open `https://keybash.lan:8443`. To leave the port out, put
something in front that takes port 443, and add `--browser-port=443`
(`LAN-INGRESS.md`, "Behind a gate"). Keybash itself cannot listen on 443: it
has none of root's rights, and the installer refuses such a `--listen`.

The name is also what passkeys belong to (ADR 0022). Keybash offers them only
when browsers reach it by a name with a dot, such as `keybash.lan`, never by
its address. Choose the name to keep: a later change of name makes every
passkey useless, and people sign in with their password and phone again and
add new ones.

At the end the terminal shows two codes, **once**:

- **The bootstrap code** creates the first account and is valid for 15
  minutes. Keep it until that account's phone is set up.
- **The instance key's recovery code** (`KB1-…`). Write it on paper or into a
  password manager, and keep it **apart** from the server and the backups.
  Without it no backup can be restored.

Never put these codes in a chat, a screenshot or notes.

The installer keeps its own copy of the certificate and key in
`/etc/keybash/tls`, readable only by the gateway. Delete yours, so the key
exists once; keep `ca.pem` for the PCs that trust it:

```sh
shred -u "$HOME/keybash-tls/key.pem"
```

### 5. First sign-in

Open the printed address in the browser, for example
`https://keybash.lan:8443/login`. Create the first account with the bootstrap
code, then set up the phone and save the recovery codes. Last, answer who will
use this Keybash: **Just me** or **A team**. Just me leaves People, Requests
and Sessions out of the menu; Installation shows them again whenever you need
them (`GUIDE.md`, "Who uses it").

If you are interrupted before the phone is set up, sign in with the name and
the password you chose. The page then asks for a one-time code: it is the
bootstrap code once more, for 72 hours. After that, recover the account on the
server ("Adding people", at its end).

If the bootstrap code has expired before there is an account:

```sh
sudo systemctl stop keybash-gateway
sudo setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups --reset-env -- \
  /usr/local/libexec/keybash/keybash bootstrap-renew --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key
sudo systemctl start keybash-gateway
```

## What the installer does

1. **Checks everything before the first change.** Root, Linux x86-64,
   systemd as PID 1, cgroup v2, `bwrap`, `setpriv`, `prlimit`. The stage holds
   regular executable programs; an RDP runtime, if present, has no symlinks or
   hard links. Nothing of Keybash exists: no program, data or configuration
   directory, sysusers file, unit file or loaded unit, runtime directory,
   account or group. The two service IDs are free (given, or the first free
   pair counting down from 65533; never 65534, never equal). The catalog passes
   `keybash check-targets`, with `--ssh-only` when the stage has no RDP runtime.
   The TLS pair passes `keybash check-tls`: it loads, is valid now, and covers
   the address or `--server-name` browsers use. The port to listen on is one
   the gateway can take. The limits and listener pass
   the service plan itself. A refusal before this point leaves the host
   untouched and says `install refused: …`.
2. **Installs.** Programs go to `/usr/local/libexec/keybash` (root, 0755),
   each compared by SHA-256 with the stage; the RDP runtime goes to
   `/usr/local/lib/keybash/rdp`, root-owned with no group or world write. The
   unit plan is rendered from the *installed* worker and runtime digests.
   `systemd-sysusers` creates `keybash-gateway` and `keybash-worker`, then the
   IDs are confirmed. `/etc/keybash` is root 0755 with the catalog root 0644;
   `/etc/keybash/keys`, `/etc/keybash/tls` and `/var/lib/keybash` are
   gateway-owned 0700, the TLS pair 0600.
3. **Checks that a session can start.** After `systemd-analyze verify` it
   starts the managers and has them start one worker of each kind, the way a
   session's is, and end it (`keybash check-sessions`). No server is
   contacted. On a host where that fails the install stops here, before there
   is any data, and says what the sandbox said.
4. **Initializes as the gateway**, through `setpriv` with a clean environment
   and no supplementary groups: `init`, then `key-export`. With `--restore` it
   gives the gateway the key and the database it made from the copy before the
   first change, and `key-export` shows that they open together.
5. **Starts** the update checker's and the alert sender's sockets and the
   gateway, and waits until the gateway is active and listening. The checker
   itself starts only when an administrator checks for a release (see
   "Checking for a newer release"), the sender only to send an alert (see
   "Sending alerts").
6. **Prints once, to the terminal only**, the bootstrap code (15 minutes) and
   the instance key's recovery code (`BACKUP-RESTORE.md`). Run it on a terminal
   with nothing after it: when its output goes to a pipe or a file, it refuses
   before the first change, so neither code stays in a log. With `--restore` it
   prints each person's setup code instead.

It never replaces a file, unit or account. If a step fails after the first
change, or its terminal closes there, it stops, says so, and rolls nothing back;
`uninstall.sh` removes programs and units.

## Options

| Option | Meaning |
|---|---|
| `--stage=/abs/stage` | from `build-stage.sh` (required) |
| `--catalog=/abs/targets.json` | an existing server file (`OPERATOR-CATALOG-LAB.md`); its servers move into the Servers page at the first start. Optional |
| `--tls-cert=…`, `--tls-key=…` | the gateway's HTTPS pair (required) |
| `--listen=IP:PORT` | default `127.0.0.1:8443`; another address needs `--allow-from` (`LAN-INGRESS.md`). An address this host has, and never a port the kernel keeps for root, below 1024 unless the host says otherwise |
| `--allow-from=NETS`, `--server-name=NAME` | exposed listener only |
| `--browser-port=PORT` | exposed listener only: the port people open, when a gate in front takes another than `--listen`, such as 443. Kept by `upgrade.sh` |
| `--gate=ADDRESS` | exposed listener only: the one address of a gate that says in `X-Forwarded-For` who each request is from (`LAN-INGRESS.md`, "A gate that says who asks"). Without a gate, leave it out. Kept by `upgrade.sh` |
| `--target-networks=NETS` | the networks the gateway may reach, such as `192.168.1.0/24`; the kernel denies its unit every other address but this host's own and those of `--allow-from`. Required without `--catalog`; with one, the default is one host network per server in it. Each must hold every server in the file and touch no protected network, loopback, link-local or metadata address |
| `--cpu-percent`, `--memory-mib`, `--tasks` | aggregate limits for every Keybash service together. CPU defaults to every processor but one, at least 200% (a desktop at 200% scale keeps more than two busy while it scrolls); memory to half the machine's memory, at least 1024 MiB (such a desktop peaks near 700 MB with the graphics pipeline); tasks 512. `upgrade.sh` can change them later |
| `--gateway-id`, `--worker-id` | otherwise picked |
| `--restore=/abs/file.backup` | start on a copy of an earlier Keybash instead of an empty one. It asks for that one's recovery code (`BACKUP-RESTORE.md`, "Restoring a copy") |

The listener settings reach the gateway unit only through
`keybash-service-plan`, which applies the gateway's own rules
(`ingress.Exposure`), so nothing can be injected into a unit line.

## Keybash's own certificate

The browser checks this certificate before it opens Keybash. Servers and the
sessions on them do not use it. Installation shows until when it is valid, and
administrators are told a month, a week and a day before it ends. Once it has
ended, browsers do not open Keybash at a name at all.

**The easy way is on Installation:** choose **Replace**. Keybash makes the
private key and a request for your authority, and you put the certificate it
answers with in place on the same card. Or give it a certificate and a key you
have, as PEM text. Keybash tries the new one in your browser first: if the
browser does not take it, the one from before is back within a minute.

**On the server it works too,** for a tool that renews certificates by itself,
or when nobody can open Keybash any more. The last one put in place, on the
page or here, is the one in use:

1. **Get a certificate for the same name or address,** from your
   organization's authority or a public one, as PEM text: the certificate
   first, then the authority's own, if it sent any. The private key must not
   be locked with a passphrase. ECDSA P-256 or P-384 is best; RSA of 2048 to
   8192 bits works too. If you have a `.pfx` file, take both out of it:

   ```sh
   umask 077
   openssl pkcs12 -in keybash.pfx -clcerts -nokeys -out cert.pem
   openssl pkcs12 -in keybash.pfx -cacerts -nokeys >>cert.pem
   openssl pkcs12 -in keybash.pfx -nocerts -nodes -out key.pem
   ```

   A `.p7b` file holds certificates and no key. This takes them out; if it says
   that it cannot read the file, add `-inform DER`:

   ```sh
   openssl pkcs7 -in keybash.p7b -print_certs -out cert.pem
   ```

2. **Copy both over the ones Keybash has:**

   ```sh
   sudo cp cert.pem /etc/keybash/tls/cert.pem
   sudo cp key.pem /etc/keybash/tls/key.pem
   ```

   `cp` writes into the files that are there, so they go on belonging to
   Keybash's own account. With `mv` they would be yours, and Keybash could not
   read them.

3. **Look at Installation.** Within two minutes it shows the new certificate.
   Nothing restarts and no session closes. Then delete your copy of the key:

   ```sh
   shred -u key.pem
   ```

If the new files are not right, Installation says why, and Keybash goes on
with the certificate it has. Put the right ones there before Keybash restarts:
it reads the files again then, and does not start with a pair that does not
fit. `journalctl -u keybash-gateway` says the same. There are two exceptions.
With a certificate that has ended, or is not valid yet, Keybash starts, and
browsers judge it. With one an administrator gave it on Installation it starts whatever the files hold.

If the certificate has ended already, the same steps bring Keybash back: they
need only the server's console or SSH.

**When a certificate given on Installation keeps people out,** go back to the
one on the server. If its files are still right, mark them as written now:

```sh
sudo touch /etc/keybash/tls/cert.pem /etc/keybash/tls/key.pem
```

Within two minutes Keybash uses them again and forgets the other one.

### When something renews it for you

Have it copy the new files the same way. With certbot, for the name
`keybash.example.com`, save this as
`/etc/letsencrypt/renewal-hooks/deploy/keybash` and make it executable
(`chmod 755`):

```sh
#!/bin/sh
set -eu
test "${RENEWED_LINEAGE}" = /etc/letsencrypt/live/keybash.example.com || exit 0
cp -- "${RENEWED_LINEAGE}/fullchain.pem" /etc/keybash/tls/cert.pem
cp -- "${RENEWED_LINEAGE}/privkey.pem" /etc/keybash/tls/key.pem
```

Activity then says "Keybash took a new certificate of its own" at each
renewal. If a renewal ever fails, the warnings above come in time.

## Test HTTPS

`keybash-test-tls --name keybash.lan --output DIR` (or `--address IP`) writes
`ca.pem`, `cert.pem` and `key.pem`. The authority is P-256, at most 397 days,
path length zero, and name-constrained to that one name (every address
excluded) or that one address (names limited to `.invalid`). Its private key
is never written, so it cannot sign anything else. Trusting `ca.pem` on a test
PC, after comparing its printed SHA-256 fingerprint, vouches for this gateway
only. Production uses the organization's own CA or a public one ("Keybash's
own certificate").

## The server's clock

Authentication codes follow the time. Keybash checks each 6-digit code
against the server's clock, one 30-second step either way. When the server's
clock is off by a minute or more, every right code is refused; between 30
seconds and a minute, some are. The refusal on the page then says how far
the server's clock is from the device's, and which way (`GUIDE.md`,
"Your account").

Keep the clock set from the network. `timedatectl` shows
`System clock synchronized: yes`, and `timedatectl timesync-status` shows the
time server and the last offset.

A virtual machine that its host pauses, for example while the host PC sleeps,
wakes with its clock behind. `systemd-timesyncd` corrects it only at its next
check, by default up to 34 minutes later. To check about every two minutes:

```sh
sudo mkdir -p /etc/systemd/timesyncd.conf.d
printf '[Time]\nPollIntervalMaxSec=128\n' | sudo tee /etc/systemd/timesyncd.conf.d/60-keybash.conf
sudo systemctl restart systemd-timesyncd
```

The restart also corrects a clock that is off right away.

## Adding people

The account made with the bootstrap code administers Keybash. Its **People**
page invites people, without the terminal:

1. **Invite someone:** choose a username and a role.
   - **User:** connects to the servers an administrator puts them on.
   - **Approver:** connects like a user, and approves or denies requests for
     access on the Requests page (see `GUIDE.md`).
   - **Auditor:** sees the servers and who may use them; reaches no server.
   - **Administrator:** manages servers and people, and connects where they
     put themselves.
2. Keybash shows a one-time code once. Give it to the person apart from their
   username.
3. On the sign-in page they choose **I have an invite**, enter both and choose
   their own password. Then they set up their phone. The code works once and
   expires after 72 hours.

Each person has their own page (open them from the list). It lists the
servers they sign in to, and as which account, with **Give access** and
**Take off**. It also changes their role, blocks and unblocks them, and
deletes them, which takes them off every server account. "Reset access" asks
what the person lost, and gives a one-time code to hand over:
- **Their authenticator:** they sign in as usual with their own password, and
  the code lets them set up a new phone. Their passkeys are removed, and
  Passkeys only turns off with them.
- **Their password:** on the sign-in page they choose "Forgot password?" and
  enter the code with the current code from their phone (or a recovery code),
  then a new password. Their passkeys stay. Not for a person who uses
  Passkeys only: their password signs nothing in, and they change it on Your
  account.
- **Both:** their password and phone stop at once, and they accept a new
  invite. Their passkeys are removed. They come back as a user on no server;
  Keybash shows once what they had, and you give them what they need again.

The first two codes alone open nothing, so the administrator who holds one cannot
become that person. The third does open the account, and that is why the account
has nothing then.
Each change asks for the phone and signs that person out at once. An
administrator cannot change their own account there, so one always remains.

If no administrator can sign in, recover one on the server. The database is
locked while the gateway runs, so stop it first:

```sh
sudo systemctl stop keybash-gateway
sudo setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups --reset-env -- \
  /usr/local/libexec/keybash/keybash account-recover --admin [--lost-mfa] \
  --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key
sudo systemctl start keybash-gateway
```

It asks for the username and a new password, which is not shown as you type it,
twice. It prints a setup code when the account has no factor. `--lost-mfa` also removes
the administrator's passkeys and turns Passkeys only off; an administrator
who uses Passkeys only and lost every passkey needs it.

## Adding a server later

Administrators add servers on the **Servers** page, with no restart. For an SSH
server:

1. **Add server:** a name, the server's IP address and its SSH port, and if
   you like the picture on its cards (at the start of the name field). The
   gateway reads the server's Ed25519 host key, through the target guard and
   inside the target networks only. The handshake stops at the key and never
   authenticates.
2. Compare the fingerprint it shows with
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on that server's own
   console (on Windows,
   `ssh-keygen -lf C:\ProgramData\ssh\ssh_host_ed25519_key.pub`), tick "It is
   the same" and add it. Keybash reads the key again and adds the server only if
   it is still the one compared. This needs a phone code from the last ten
   minutes.
3. Keybash opens the server's own page and asks for its first **account**:
   the name you type to sign in there (for example `deploy` or `root`), which
   must already exist on the server, and who signs in with it. Until a server
   has an account with people on it, nobody reaches it, administrators
   included. People never see the account's key or password, and they find
   the server ready under **Your servers**.
   - **New key (safer):** Keybash makes a key and keeps it, and nobody ever
     sees it. Run the line the page shows once on the server, as that account.
     The line begins `restrict,pty`, so the key can open a terminal and
     nothing else. Keybash never takes a key of your own: copies of it live
     elsewhere, and anyone holding one could sign in without Keybash. Use your
     own key, or the console, only to put this line there.

     The page gives the command for a shell (**Linux, macOS, BSD**) or for
     PowerShell (**Windows**); it starts with PowerShell when the server is
     marked Windows, and the other is one click away. Either first checks
     that it runs as the account, and otherwise stops with "Sign in as …"
     and writes nothing: run as someone else, the line would land in their
     file, and an account that does not exist cannot be signed in as. (A
     name with anything but letters, digits, `.`, `_` and `-` is never
     written into a command, so for it that check is left out.) Either adds
     the line after a line break of its own, so a file whose last line has
     none keeps its keys apart. On Windows OpenSSH, an administrator's keys
     go in `C:\ProgramData\ssh\administrators_authorized_keys`: open PowerShell
     with **Run as administrator** (the command stops and says so otherwise),
     and it leaves that file to Administrators and SYSTEM alone, owned by
     Administrators, as Windows OpenSSH requires. Every administrator shares
     that file, so the key opens each administrator account on that server;
     an administrator can do anything there already, and Keybash signs in only
     as the account the key belongs to. Anyone else's key goes in their own
     `.ssh\authorized_keys`.
   - **Password:** the account's own password, typed once. Anyone who already
     knows it can still sign in without Keybash, so change it when one of them
     leaves, on the server and then here.

A server may have several accounts, up to 16, each with its own people: for
example `deploy` for most people and `root` for one. Each account's card
shows who signs in with it and, for a key, its state: **Not set up yet** until
the key has opened a session, then **Set up**. Until then, **Put the key on the
server** shows the line again. **Take off** takes the account off this server;
**Remove** is there instead when it is on no other.

**Edit** opens the account's own page. There, **Change who** chooses its people.
**Replace key** makes a new key that waits beside the current one, and
**Switch to the new key** shows the new line, then **Use the new key** once
it is on the server (or **Discard the new key**). A password account has
**Change password** instead.

Taking someone off an account, or removing it, ends their open sessions through
it at once. When the server refuses an account's key, its session page says so
("its line is not on the server yet, or there is no such account there")
rather than only that the session closed; a refused password says the same
of the name or password.

A Windows desktop (**Desktop (RDP)**, on an installation built with
`--with-rdp`) uses the certificate Windows makes for itself:

1. **Add server:** a name, the server's IP address and its RDP port. The gateway
   checks that it requires Network Level Authentication and shows a usable
   certificate. It sends no username or password, and it does not tell you the
   fingerprint.
2. On the server's own screen, open PowerShell as administrator, run the command
   the page gives you, and paste the line it prints. Keybash reads the
   certificate again and adds the server only if they match. If someone is in
   between, they differ and nothing is added. This needs a phone code from the
   last ten minutes.

   The box **Check it on the server's own screen** is ticked for this. If you
   untick it, Keybash keeps the certificate that answers at that moment and
   marks the server **Not checked**, for you and for everyone who connects to
   it. Anyone between Keybash and the server at that moment would then receive
   the Windows password Keybash sends. **Check now** on its page compares it
   later, with the same command.
3. Its first **account**, as above. A desktop takes a password only.

On a server's page, its identity card has **Check identity** (accept a new
host key or certificate, for example after a reinstall, in the same way; open
sessions end, and new ones use it). Under **Settings** are its name and address
(**Edit**), a picture of what runs on it, its folder, file transfer (SSH servers)
and **Remove server** (open sessions end, and an account on no other server goes
with it).

The page adds servers only inside the gateway's target networks
(`--target-networks`, set at install or with `upgrade.sh`); a server added
earlier that is outside them now stays listed but unreachable. Auditors see
the page read-only.

### When Windows renews its certificate

Windows renews its own RDP certificate about every six months. Keybash reads
each desktop's certificate every hour and just before each session, with no
username or password, and never accepts a new one by itself:

- **The person connecting** sees that the server changed and that no password
  was sent.
- **An administrator** sees a mark on the rail and a line above every page, and
  gets an alert within the hour if a channel is set up (see
  [Sending alerts](#sending-alerts)). Activity says which server.
- **To fix it:** **Check identity** on that server, run the command on the
  server's own screen and paste the line. This takes about half a minute and
  needs that screen: a hypervisor console, or SSH through Keybash if the server
  has it. You can also untick the check there and accept the certificate as it
  answers; the server is then marked **Not checked**. People connect again at
  once: the decision is yours, for everyone on its accounts.

A server's page also says when its certificate ends, two weeks ahead. If a
certificate has ended and Windows has not made a new one, restart Remote Desktop
Services on the server; Windows then makes one.

### When a desktop ends as "refused"

Keybash ended the desktop because the browser or Windows sent something it
does not accept. The page says only that Keybash ended the session because the
server sent something it does not accept; the gateway's journal says which side
sent what, in one line per desktop, as root:

```sh
journalctl -u keybash-gateway | grep 'desktop refused'
```

For example `desktop refused: side=windows reason="clipboard capabilities"`.
The words come from a fixed list and never hold anything from the session
(`BROWSER-RDP-PROXY.md`, "Why a desktop was refused").

### What the web server says of itself

The gateway's journal also holds what its web server says of connections, such
as `http: TLS handshake error` for a browser that does not know the
certificate, or for something else that knocked on the port. Of these it writes
ten a minute, and then how many more there were (ADR 0036). Who signed in, and
who was refused, is in Activity, not here.

### Servers from `targets.json`

At the first start of this version, every server in `/etc/keybash/targets.json`
moves into the Servers page once:

- It keeps its ID, and comes with no account, so nobody can use it until an
  administrator adds one.
- From then on it is managed on the page like any other. Removing it there is
  remembered, so the file never brings it back. A server added to the file
  later moves in at the next start, open to nobody.

The file is still read for its protected networks and session capacity.

## Upgrading

In the checkout on the server, as the usual user, then as root:

```sh
git pull --ff-only
sh scripts/build-stage.sh ~/keybash-stage-$(git rev-parse --short HEAD)    # add --with-rdp for an RDP install
sudo sh scripts/upgrade.sh --stage=$HOME/keybash-stage-$(git rev-parse --short HEAD)
```

**From a signed release** instead, the Installation page gives the two
commands for the release a check found (below). The first downloads it into
`~/keybash-releases/vX.Y.Z`, verifies its signature with the key this Keybash
carries, checks every file and unpacks it. If anything fails, it prints `STOP`
and removes the download. The second, as root, runs the release's own
`upgrade.sh` with `--stage=` set to the unpacked directory. `VERIFY.md` has the
same lines and says what each part proves.

A release goes on to a later one. `upgrade.sh` refuses one that is older than
what is installed, since it brings back every fault mended since; `--back` does
it all the same, for example when a new release does not work for you. A build
from source has no number, and is not compared.

`upgrade.sh --target-networks=NETS` changes the networks the gateway may reach; an
install from before that boundary gets one host network per catalog server.
`--cpu-percent=N`, `--memory-mib=N` and `--tasks=N` replace the aggregate
limits the same way; the new plan checks their range before anything changes,
and later upgrades keep them. An install made before the CPU default followed
the machine keeps its 200% until an upgrade names another.

`upgrade.sh` replaces the programs (and the RDP runtime) and keeps everything
else unless named: accounts, IDs, listener, networks, server name, limits, catalog, TLS
pair, keys and data. The Installation page in the workspace shows these
commands too, for a release or for a source checkout.

- Each build changes every program's digest, since Go stamps the commit into
  it. The units pin the workers' digests, so the upgrade writes a new service
  plan rather than replacing files under the old one.
- The settings are read back from the installed gateway unit. They are used
  only if the installed `keybash-service-plan`, given them and the old
  digests, writes every installed unit and the sysusers file again byte for
  byte. A unit edited by hand is refused.
- Before the first change:
  - the new programs must accept the installed catalog and TLS pair;
  - the new plan must keep the same accounts and pass `systemd-analyze verify`;
  - the stage must keep the mode: an SSH-only install upgrades to SSH only,
    and an RDP install to RDP;
  - the kernel must keep a service to its networks, tried with a unit of its own.
- **It does not need its terminal** (ADR 0038). It runs as a systemd unit of its
  own, `keybash-upgrade`, and the terminal only waits for it. If the terminal
  closes or the connection drops, the upgrade goes on, also when that terminal
  was opened through this Keybash. `sudo journalctl -u keybash-upgrade` says
  how it ended. One upgrade runs at a time.
- While Keybash still runs, it copies the old programs, units, runtime and
  database to `/var/backups/keybash/<UTC time>` (root, 0700) and writes the new
  ones beside the installed ones. If there is no room for that, or none to put
  the database back, it stops there and nothing has changed.
- Then it stops the services, which closes open sessions, takes the database's
  final copy, puts the new files in the old ones' place by renaming them, and
  starts them. If they do not come up, or no session can start with them, it
  says why, takes the renames back, puts the database back and starts the old
  version.
- It replaces the programs' folder `/usr/local/libexec/keybash` whole, so it
  refuses one that holds anything else.
- The backup holds the sealed database, not the instance key. Remove it once
  the new version works: accounts removed after the upgrade are still in it
  (ADR 0035).
- The first start of the version with server accounts (ADR 0010) erases what
  earlier versions kept for people's own keys, passwords and connections, the
  one shared key or password per server, and every server's list of who could
  use it. Nobody reaches a server again until you add its accounts and put
  people on them. The copy in `/var/backups/keybash` still holds the earlier
  data, sealed, until you remove it.

**If the machine went down during an upgrade, run the same `upgrade.sh` line
again.** It first takes back what was half replaced and starts the old version,
and then upgrades. In the worst moment, between two renames, the machine comes
up without Keybash until you do.

A new version that was whole in its place when the machine went down stays: it
may have run and been used since. The next `upgrade.sh` says so, and names the
folder of `/var/backups/keybash` that holds the version before it: its programs,
units, runtime and database. Should the new version not run, and upgrading again
not help, take that folder. Every try makes a newer one, with a copy of the
version that was installed then; `<folder>/bin/keybash version` says which it
is.

An upgrade from a source checkout trusts the code GitHub serves over HTTPS;
signed commits are checked in CI, not on the server. A signed release is
checked on the server, against the release key.

An install from before the update checker or the alert sender gets its two
units at the next upgrade, and loses them again if that upgrade fails. An
upgrade refuses an install that has only one of either pair.

An upgrade from a version without alerts leaves them off: nothing is sent
until an administrator sets up a channel on the Alerts page, and nothing
that happened before that moment is sent.

### Checking for a newer release

Administrators check on the Installation page (ADR 0013). The gateway may
not reach the internet, so a separate checker does it:

- `keybash-updates.socket` listens on `/run/keybash-updates/check.sock`,
  owned by root, group `keybash-gateway`, mode 0660.
- Each connection starts `keybash-updates.service`: `keybash
  fetch-release-list`, as a user systemd makes for the run. It cannot read
  Keybash's data, keys, settings or backups, and the kernel refuses it every
  private, loopback, link-local and shared address but the DNS stub at
  `127.0.0.53`. It fetches the latest release's `SHA256SUMS` and
  `SHA256SUMS.sig` from GitHub, hands them to the gateway and exits within
  30 seconds.
- The gateway checks the signature with the release key built into it and
  tells administrators what it found.

Nothing is fetched until an administrator presses **Check now** or turns on
**Check daily**. To see what the checker did:

```sh
journalctl -u keybash-updates.service -u keybash-updates.socket
```

It needs:
- **DNS** through systemd-resolved (Ubuntu's default; on Debian,
  `apt-get install systemd-resolved`) or a public DNS server. Without
  systemd-resolved, a DNS server on the host's own network is refused, and
  the page says github.com could not be resolved.
- **Direct HTTPS** to `github.com` and GitHub's file hosts. It uses no proxy.

### Sending alerts

Keybash sends alerts by e-mail or Telegram (ADR 0024). The gateway does not
reach the internet, so a separate sender does it, bounded like the checker:

- `keybash-alerts.socket` listens on `/run/keybash-alerts/send.sock`, owned
  by root, group `keybash-gateway`, mode 0660.
- Each connection starts `keybash-alerts.service`: `keybash send-alert`, as
  a user systemd makes for the run, within 64 MiB, 16 tasks and 100 seconds.
  It cannot read Keybash's data, keys, settings or backups, and the kernel
  refuses it the same addresses as the checker. It sends the one message
  the gateway hands it, answers how that ended, and exits. It reads at most
  256 KiB from the mail server or Telegram. The words and the link are its own:
  the gateway says only what happened, how often and since when.
- Mail goes only to port 465 or 587, over TLS that verifies for the mail
  server's name, from the first byte or after STARTTLS, and the password
  only over that TLS. Telegram messages go only to `api.telegram.org` on
  port 443.

Nothing is sent until an administrator sets up a channel on the Alerts page
(`GUIDE.md`, "Alerts"). From then on the gateway reads Activity once a
minute and hands the sender each message, in fixed sentences with no names.
The page lists the last sends and what went wrong, in fixed words. The
sender writes nothing of its own; the journal shows when systemd started it,
and why it could not. To see it:

```sh
journalctl -u keybash-alerts.service -u keybash-alerts.socket
```

The gateway sees these two sockets because it started after them. If either was
not there yet when the gateway last started, start it and then the gateway again,
which ends the open sessions:

```sh
sudo systemctl start keybash-updates.socket keybash-alerts.socket
sudo systemctl restart keybash-gateway.service
```

It needs DNS as the checker does, and direct connections to the mail
server or to Telegram; it uses no proxy. A mail server at a private address,
such as one on the host's own network, is refused.

## Keeping the server itself current

Keybash's programs carry everything they need, so an update of Ubuntu or
Debian does not change them, and a Keybash upgrade does not update the system.
Sessions also run on the server's own kernel, systemd, Bubblewrap, `setpriv`
and C library. Those are the system's to keep current.

Ubuntu Server installs security updates by itself every day. Debian does once
you turn it on:

```sh
sudo apt-get install unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades
```

To check that it does, this must say `enabled`, and both settings must be
`"1"`:

```sh
systemctl is-enabled unattended-upgrades
cat /etc/apt/apt.conf.d/20auto-upgrades
```

- **A new library** serves the next session. An open one keeps the files it
  started with. Ubuntu's `needrestart` would restart Keybash's services after
  such an update and end every session, so the installer tells it to leave them
  alone, in `/etc/needrestart/conf.d/keybash.conf`. Each upgrade writes that
  file again.
- **A new kernel** needs a restart. `/var/run/reboot-required` exists when
  the system waits for one. A restart closes every session, and Keybash starts again
  by itself.
- **Other updates** wait for you: `sudo apt update && sudo apt upgrade`.

## When the gateway does not start

The kernel keeps the gateway to the networks you named, and the update checker
and the alert sender to the internet. Each of them tries that as it starts, and
does not start without it. The journal then says "the kernel does not keep a
service on this host from the addresses it must not reach":

```sh
sudo journalctl -u keybash-gateway -n 20
```

That happens in a container that may not load the kernel's filters, and with a
kernel built without them. The installer and the upgrade try it too, before they
change anything. Run Keybash on a machine of its own or in a virtual machine.

## When no session starts

Every session's worker runs in a sandbox that the server's own Bubblewrap
builds, and Bubblewrap changes with the server's updates. When that sandbox
does not start, the page says "Keybash could not start this session: the fault
is in Keybash itself, not in the server", Activity says so too, and a Health
alert goes out. No password or key was used. To try it on the server, as the
gateway's account:

```sh
sudo setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups \
  /usr/local/libexec/keybash/keybash check-sessions --ssh-manager=/run/keybash-manager/control.sock
```

With remote desktops, add `--rdp-manager=/run/keybash-rdp-manager/control.sock`.
What the sandbox said is in the managers' journal:

```sh
sudo journalctl -u keybash-ssh-manager -u keybash-rdp-manager | grep 'did not start'
```

## Uninstall

`uninstall.sh` stops and disables the units (the update checker's and the
alert sender's too), removes unit files, the sysusers file, the file for
`needrestart`, `/usr/local/libexec/keybash`, `/usr/local/lib/keybash`,
`/run/keybash-updates` and `/run/keybash-alerts`, and reloads systemd.

It keeps `/var/lib/keybash`, `/etc/keybash`, `/var/backups/keybash` and both
accounts. A fresh install needs the first two and the accounts removed
deliberately, after a backup if the data matters. `/var/backups/keybash` holds
the database as it was before each upgrade: the instance key opens it, and so
does the recovery code, on any machine. So a Keybash that is to be gone needs
that folder removed too, and every backup file you downloaded:

```sh
sudo sh scripts/uninstall.sh
sudo rm -rf /var/lib/keybash /etc/keybash /var/backups/keybash
sudo userdel keybash-gateway; sudo userdel keybash-worker
sudo groupdel keybash-gateway; sudo groupdel keybash-worker
```

## Evidence

On 2026-12-30 the two archives of a release build were installed on Debian 13
(Bubblewrap 0.12.0, systemd 257) and Debian 12 (Bubblewrap 0.12.0, systemd 252),
each a whole system booted in a container on an Ubuntu 24.04 machine. It was
used in a browser: the first account and its phone, a server whose key was read
and compared, a terminal ended by `exit`, Files, Activity, a backup, and the
check for a release. Both kinds of session started, the alert sender answered
the gateway and nobody else, and an upgrade, a second boot and an uninstall
passed. The units ran in their sandboxes with no setting unknown to either
systemd.

On 2026-12-25 the stage was also built from source on Debian 13, byte for byte
the one built on Ubuntu, and with the setting of ADR 0031 put back
`check-sessions` failed on both. The kernel was Ubuntu's, 6.8. Debian's own
kernels, and a desktop on a real Windows server from Debian, were not tried.

`scripts/install-lab.sh` runs in CI on a disposable systemd runner, SSH-only at
the end of `service-lab.sh` and, at the end of `native-rdp-lab.sh`, with the
RDP runtime. It checks more than 20
refusals that leave the host untouched, a non-root refusal, a host whose
Bubblewrap builds no sandbox (refused in its own words, with no data made),
and a full install:
- units active and enabled;
- `/login` over HTTPS verified through the test authority;
- the printed bootstrap code creating the first account;
- the printed recovery code's format;
- ownership and modes of every installed path.

It then upgrades that install:
- **Refusals that change nothing:** these leave every program, unit, runtime file
  and the database as they were, and the gateway running:
  - not root, an unknown option, a relative stage, a stage missing a program;
  - a stage of the other mode, a second upgrade at once;
  - a gateway unit edited by hand.
- **A real upgrade:** to a stage whose SSH worker differs only in its build ID. The
  new digest must be pinned in both units and match the installed worker. The
  account made at install still signs in, and the backup is root-only and holds
  the old worker.
- **Limits:** an upgrade that names `--cpu-percent`, `--memory-mib` and
  `--tasks` writes them into the slice and the running cgroup, and the next
  upgrade keeps them. A CPU limit below the plan's range, a memory limit with a
  unit and an empty limit are refused before any change.
- **A failed upgrade:** a stage whose gateway passes every check but never
  serves. Programs, units, runtime and database must be byte-identical
  afterwards, and the old version must serve and sign in. The same for an
  upgrade that serves, on a host whose Bubblewrap has stopped building the
  sandbox since. Links that the failed gateway leaves in its own folder lead
  root to no other file.
- **An upgrade that is cut off:**
  - its terminal closes: it goes on, and the journal says how it ended;
  - systemd ends it while Keybash is stopped: the old version is back;
  - the disk is full: it stops while the gateway still runs, and leaves
    nothing behind;
  - it is killed between two renames: the next upgrade takes that back, and
    upgrades.
- **Mutations of a copy of the upgrader:** each must fail its intended check:
  - skipping the unit check (an edited unit is upgraded over);
  - skipping the restore (a failed upgrade leaves the host down);
  - skipping the check that a session starts, and asking for it wrongly;
  - pinning the installed worker's digest (a valid upgrade no longer pins
    what it installs).

It then checks that a second install refuses before changing anything, and
that uninstall stops everything while keeping the database and key. Mutations
of a copy of the installer must fail their intended checks in both directions:
- skipping the TLS check;
- skipping `--ssh-only`;
- skipping every fresh-host check;
- skipping the check that a session starts, and asking for it wrongly;
- never finding a free ID.

Go tests: `TestExposureNeedsNetworksAndASpecificAddress`,
`TestNameIsCanonicalAndNeverAnAddress`,
`TestServicePlanListenerFollowsTheGatewayRule`,
`TestCheckTLSBeforeInstalling`, `TestTestTLSCoversOnlyItsGateway`,
`TestTestTLSAuthorityConstraints` and `TestTestTLSRefusesBadInput`.
