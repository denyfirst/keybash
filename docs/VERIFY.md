# Verifying a release

Two questions are worth asking about a release before a server runs it, and
they are different questions (ADR 0013).

- **Did it come from the maintainer?** The signature answers that.
- **Does it correspond to the source you can read?** Rebuilding it answers
  that. So does the workflow that rebuilds every release on a machine the
  maintainer does not control, if you trust it.

Downloading over HTTPS answers neither. TLS says the file came from GitHub,
and GitHub is not the party you need to trust.

## Check the signature

Every release carries these files:

- `SHA256SUMS`, which lists the SHA-256 of each file;
- `SHA256SUMS.sig`, an OpenSSH signature over that list.

Only the list is signed. One check then covers every file, and the list is the
record of what was released. `ssh-keygen` comes with OpenSSH, so you install
nothing.

```sh
# The release you are checking. Every command below reads it.
V=v0.1.0

# The public key that signs releases, from this repository.
curl -fsSLO https://raw.githubusercontent.com/denyfirst/keybash/main/.allowed_signers

# The list and its signature, from the release.
curl -fsSLO "https://github.com/denyfirst/keybash/releases/download/${V}/SHA256SUMS"
curl -fsSLO "https://github.com/denyfirst/keybash/releases/download/${V}/SHA256SUMS.sig"

ssh-keygen -Y verify -f .allowed_signers -I releases@denyfirst.dev -n file -s SHA256SUMS.sig < SHA256SUMS
```

A pass prints:

```
Good "file" signature for releases@denyfirst.dev with ED25519 key SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y
```

Anything else means stop. A missing signature, a key that does not match and
a changed list all get the same answer.

**About the key.** It is the Denyfirst release key, which also signs Porch's
and Rootwell's releases. It is not the key that pushes to GitHub, and it is
never stored there. So taking the GitHub account does not let anyone sign a
release.

## Check the archives against the list

```sh
curl -fsSLO "https://github.com/denyfirst/keybash/releases/download/${V}/keybash_${V}_linux_amd64.tar.gz"
# With RDP, the runtime too:
curl -fsSLO "https://github.com/denyfirst/keybash/releases/download/${V}/keybash-rdp-runtime_${V}_linux_amd64.tar.gz"

grep -qF "_${V}_" SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS
```

Every file it prints must say `OK`. A file it does not print was not
downloaded. The `grep` makes sure the list is this version's, so a list for an
older release cannot stand in for it.

## Install or update from it

Both archives unpack into one directory, `keybash_${V}_linux_amd64`. That
directory is a stage that `install.sh` and `upgrade.sh` take as they are. It
holds their scripts too, so the server needs no checkout. Keybash's licence is
there as `LICENSE`, and those of the work it contains are in `licences/`:

```sh
tar -xzf "keybash_${V}_linux_amd64.tar.gz"
tar -xzf "keybash-rdp-runtime_${V}_linux_amd64.tar.gz"   # with RDP
sudo sh "keybash_${V}_linux_amd64/scripts/upgrade.sh" --stage="$PWD/keybash_${V}_linux_amd64"
```

A first install runs `scripts/install.sh` from the same directory, with the
options `INSTALL.md` gives.

An installed Keybash gives these commands on its Installation page, for the
release a signed check found. It writes the signer line from the key it
carries, rather than fetching one beside the files it vouches for.

## Rebuild it yourself

The signature says the maintainer produced the file. Rebuilding says the file
is what the source produces. That is the question that matters if you worry
about the maintainer's account rather than about the download.

The build is reproducible:

- `-trimpath` removes local paths;
- `CGO_ENABLED=0` removes the host's C toolchain;
- `-buildvcs=false` keeps the version stamp from depending on the checkout;
- the archives are written the same way everywhere: sorted names, the commit's
  time, and owner root.

```sh
git clone https://github.com/denyfirst/keybash && cd keybash
git checkout "${V}"
# BUILD, from the release, records the Go and Rust toolchains, the runner and
# the build script's SHA-256. Read it before concluding anything from a
# mismatch.
sh scripts/build-release.sh "${V}" rebuilt --no-rdp
(cd rebuilt && sha256sum *)
```

Compare that line with the release's `SHA256SUMS`.

- **Without `--no-rdp`**, on Linux x86-64 with Rust 1.94.1, it also builds
  the RDP runtime.
- **The runtime** holds Keybash's RDP proxy, which the build machine's C
  compiler and linker help to make. It matches only when built on Ubuntu 24.04
  with the packages the release's runner had.

## Ask Keybash what it is

The Installation page names the release a copy runs, with its commit, for
example "v0.1.0, commit abc1234". A copy built from source says "Built from
source".

## What none of this covers

- **The first install trusts its own download.** A copy installed from a
  tampered archive trusts that archive's key. Check the first one by hand,
  as above.
- **The source itself.** A signature and a rebuild say a release is what this
  repository's tag holds, not that the code is free of mistakes.
