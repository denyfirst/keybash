# Verifying a release

Two questions are worth asking about a release before a server runs it, and
they are different questions (ADR 0013).

- **Did it come from the maintainer?** The signature answers that.
- **Does it correspond to the source you can read?** Rebuilding it answers
  that. So does the workflow that rebuilds every release on a machine the
  maintainer does not control, if you trust it.

Downloading over HTTPS answers neither. TLS says the file came from GitHub,
and GitHub is not the party you need to trust.

## Check it and unpack it

Every release carries these files:

- `SHA256SUMS`, which lists the SHA-256 of each file;
- `SHA256SUMS.sig`, an OpenSSH signature over that list.

Only the list is signed. One check then covers every file, and the list is the
record of what was released. `ssh-keygen` comes with OpenSSH, so you install
nothing.

Set `V` to the release you chose, and paste the lines on the server, as your
usual user. For a Keybash without remote desktops (RDP):

<!-- scripts/release-lines-test.sh runs these lines as they are, without RDP. -->
```sh
V=v0.1.0
mkdir -p ~/keybash-releases/"${V}" && cd ~/keybash-releases/"${V}"
for f in SHA256SUMS SHA256SUMS.sig "keybash_${V}_linux_amd64.tar.gz"; do
  for try in 1 2 3; do
    curl -fsSLO "https://github.com/denyfirst/keybash/releases/download/${V}/${f}" && break
    sleep 2
  done
done
echo 'releases@denyfirst.dev namespaces="keybash-release@denyfirst.dev" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR denyfirst releases' > allowed_signers
{
  ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n keybash-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS &&
  awk -v v="${V}" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 { n[$2]++ } END { exit !(n["keybash_" v "_linux_amd64.tar.gz"] == 1) }' SHA256SUMS &&
  sha256sum --ignore-missing -c SHA256SUMS &&
  rm -rf "keybash_${V}_linux_amd64" &&
  tar -xzf "keybash_${V}_linux_amd64.tar.gz"
} || {
  rm -rf "keybash_${V}_linux_amd64" "keybash_${V}_linux_amd64.tar.gz" SHA256SUMS SHA256SUMS.sig
  echo 'STOP: the release did not verify, and was removed'
}
```

For a Keybash with them, whose runtime is an archive of its own:

<!-- scripts/release-lines-test.sh runs these lines as they are, with RDP. -->
```sh
V=v0.1.0
mkdir -p ~/keybash-releases/"${V}" && cd ~/keybash-releases/"${V}"
for f in SHA256SUMS SHA256SUMS.sig "keybash_${V}_linux_amd64.tar.gz" "keybash-rdp-runtime_${V}_linux_amd64.tar.gz"; do
  for try in 1 2 3; do
    curl -fsSLO "https://github.com/denyfirst/keybash/releases/download/${V}/${f}" && break
    sleep 2
  done
done
echo 'releases@denyfirst.dev namespaces="keybash-release@denyfirst.dev" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR denyfirst releases' > allowed_signers
{
  ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n keybash-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS &&
  awk -v v="${V}" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 { n[$2]++ } END { exit !(n["keybash_" v "_linux_amd64.tar.gz"] == 1 && n["keybash-rdp-runtime_" v "_linux_amd64.tar.gz"] == 1) }' SHA256SUMS &&
  sha256sum --ignore-missing -c SHA256SUMS &&
  rm -rf "keybash_${V}_linux_amd64" &&
  tar -xzf "keybash_${V}_linux_amd64.tar.gz" && tar -xzf "keybash-rdp-runtime_${V}_linux_amd64.tar.gz"
} || {
  rm -rf "keybash_${V}_linux_amd64" "keybash_${V}_linux_amd64.tar.gz" "keybash-rdp-runtime_${V}_linux_amd64.tar.gz" SHA256SUMS SHA256SUMS.sig
  echo 'STOP: the release did not verify, and was removed'
}
```

A pass prints this, and then `OK` beside each archive:

```
Good "keybash-release@denyfirst.dev" signature for releases@denyfirst.dev with ED25519 key SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y
```

Anything else ends in `STOP`, and what was downloaded is removed. A missing
signature, a key that does not match and a changed list all get the same
answer. Each file is asked for three times: a `curl:` error above a good check
is a try that was repeated. `STOP` below such errors means that a download kept
failing, or that `V` names no release.

- **The key is written out, not fetched.** A key fetched from GitHub comes from
  the same place as the release, and whoever could replace one could replace
  the other. An installed Keybash gives these same lines on its Installation
  page, for the release a signed check found, with the key it carries.
- **The release is named, not GitHub's "latest".** A signature says who made a
  release, not that it is the newest.
- **The `awk` line** makes sure that the signed list names each archive of this
  version exactly once, as a whole line, compared as plain text. A list that
  does not name a file cannot vouch for it, and `sha256sum` alone would pass
  over it without a word.
- **The files are yours until root copies them.** A program that runs under
  your account on the server could change them before that, as it could change
  what you type.

**About the key.** It is the Denyfirst release key, which also signs Porch's
and Rootwell's releases. Each product signs for itself: Keybash's lists are
signed for `keybash-release@denyfirst.dev` alone, so another product's list
does not pass here. The same key is in `.allowed_signers` in this repository.
It is not the key that pushes to GitHub, and it is never stored there. So
taking the GitHub account does not let anyone sign a release.

## Install or update from it

The archives unpack into one directory, `keybash_${V}_linux_amd64`. That
directory is a stage that `install.sh` and `upgrade.sh` take as they are. It
holds their scripts too, so the server needs no checkout. Keybash's licence is
there as `LICENSE`, and those of the work it contains are in `licences/`.

To update, with the same `V`:

<!-- scripts/release-lines-test.sh runs these lines after each of the two above. -->
```sh
V=v0.1.0
cd ~/keybash-releases/"${V}" && sudo sh "keybash_${V}_linux_amd64/scripts/upgrade.sh" --stage="${PWD}/keybash_${V}_linux_amd64"
```

After `STOP` there is no such directory, so this line has nothing to run.

A first install runs `scripts/install.sh` from the same directory, with the
options `INSTALL.md` gives.

## Rebuild it yourself

The signature says the maintainer produced the file. Rebuilding says the file
is what the source produces. That is the question that matters if you worry
about the maintainer's account rather than about the download.

The build is reproducible:

- `-trimpath` removes local paths;
- `CGO_ENABLED=0` keeps a C compiler out of the Go programs, and the RDP
  proxy's is pinned by hash (`scripts/pinned-cc.sh`);
- the machine's own Go, cargo and compiler settings are not read;
- `-buildvcs=false` keeps the version stamp from depending on the checkout;
- the archives are written the same way everywhere: sorted names, the commit's
  time, and owner root.

```sh
git clone https://github.com/denyfirst/keybash && cd keybash
git checkout "${V}"
sh scripts/build-release.sh "${V}" rebuilt --no-rdp
```

It ends with the archive's SHA-256. Compare that line with the release's
`SHA256SUMS`. If they differ, `BUILD`, from the release, records the Go and Rust
toolchains, the commit and the build script's SHA-256. Read it before
concluding anything.

- **It needs** Git and Go, any version from 1.21: the build fetches the one
  `go.mod` names. Windows, in Git's Bash, gives the same bytes as Linux.
- **Without `--no-rdp`** it also builds the RDP runtime, on Linux x86-64 with
  `curl`, `dpkg-deb`, `python3` and Rust 1.94.1 from `rustup`. It fetches the
  C compiler it uses, so your own does not matter.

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
