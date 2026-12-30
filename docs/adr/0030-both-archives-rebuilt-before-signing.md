# 0030 — Both archives are rebuilt before a release is signed

Date: 2026-12-25. Status: accepted and built. It amends ADR 0013's releases,
before the first one is made. The maintainer gave every Denyfirst product one
release standard (22 December) and asked for its checks here (24 December).

## Context

ADR 0013 splits a release between two parties: a workflow builds in public and
cannot sign, and the maintainer compares and signs. Read again against the
standard, it left these open:

- **One archive was never rebuilt by the maintainer.** The RDP runtime holds a
  program that Ubuntu's C compiler helps to make. The maintainer took the
  runner's word that it had built the same bytes twice.
- **That archive could not be rebuilt later either.** The compiler was whatever
  the machine had. Ubuntu published gcc 13.3.0-6ubuntu2~24.04.2 between 11 and
  17 December; the same source gave one program on a machine with it and
  another on GitHub's image, which still had the one before. Once GitHub
  renewed its image, an honest release would have failed its reproduction and
  looked tampered with.
- **A tag was not checked.** Whoever could push a tag could have any commit
  built, and nothing asked who had signed it, or whether it was on `main`.
- **The comparison could be left out**, by leaving out `-Compare`.
- **Settings of the machine could change the bytes:** `go env -w`, a `go.work`
  above the folder, cargo's settings, compiler flags in the environment.
- **A draft can change between the signature and the publish**, and the publish
  step looked only at the signature.

## Decision

**The C compiler is pinned like every other tool.** `scripts/pinned-cc.sh` names
19 packages of Ubuntu 24.04 by version and SHA-256, fetches them from
Launchpad, which keeps every version, and lays them out in a folder of the
build's own. The proxy is compiled, assembled and linked by them, against their
C library. Nothing is installed, and a server that builds Keybash from source
needs no compiler of its own any more.

**Nothing of the machine reaches a build.** The proxy is built with an
environment that holds only what the script names, and not at all where a
`.cargo` folder above it could speak. The Go programs are built with Go's own
settings file, workspaces, experiments and processor level fixed, and only from
a checkout with nothing changed or added.

**The maintainer rebuilds both archives, on machines of their own.** Windows,
where the key is, rebuilds the programs. A Linux machine that holds no key
rebuilds the runtime, because cargo runs code of every crate it compiles, and
that must not happen beside the key. `release.ps1` prints the line for it, with
the tag's commit written into it, asks for the hash that line prints, and signs
only if the release's runtime has it. Neither can be skipped.

**A tag is checked three times**, by `scripts/check-release-tag.sh`: annotated,
carrying its own name, signed by a key `main` trusts, on `main`, and named by its
own `docs/VERIFY.md`.

- Before the build and again on reproduction, `main`'s copy of the check runs,
  in a job without a token that gives the other job nothing but the commit.
- Before the signature, the tag's own copy runs. On the machine that holds the
  key nothing of `main` runs, only what is about to be signed for: a change
  merged after the tag must not reach it.

**The list says exactly what the release holds.** `scripts/check-release-list.sh`
reads it before the signature and after the publish: both archives and `BUILD`,
once each, with their hashes, nothing else on the list and nothing beside it, and
`BUILD` exactly the lines the workflow writes.

**The maintainer signs in a folder that holds the tag and nothing else.** Files
git ignores, and files git was told not to look at, stop it, before anything
runs and again before the rebuild.

**What goes public is what was signed.** The publish step downloads the whole
draft back and compares every file with the ones `release.ps1` left.

**The tag is pushed only from this repository, on the commit GitHub's `main` is
on** at that moment. A pushed tag stays for ever, and one meant for another
product went into the wrong repository on 22 December.

**CI does all of it on every change**, with throwaway keys and a stand-in for
GitHub: the tag and list checks against what they must refuse, `release.ps1` on
Windows from the download to the signature, and the documented lines that push,
sign and publish, pasted as they stand. It also builds the programs on Linux, on
Linux with other Go settings, and on Windows, and requires one answer.

**The build runs as an account that can do nothing else** (since 30 December
2026). cargo runs code of every crate it compiles here too, and the workflow's
token can write to the repository: the release API offers no narrower one that
stages a draft. As the runner's own account, which may use sudo, such code could
read the token out of the runner's memory. `scripts/build-apart.sh` has systemd
make an account for one build: without rights, seeing no process but its own,
and ended with everything it started. The source goes in and the archives come
out through a pipe. It could still give wrong bytes. That is what the
maintainer's own two rebuilds are for.

Handing the build to a job without the token was turned down. What one job gives
another is an artifact, which everybody signed in to GitHub can download, and
nothing unsigned is public here.

**The newest release is scanned every night**, like `main`. A release keeps the
modules, crates and Go it was built with, and `main` moving on fixes nothing on
a server that runs it.

## Tests

- `scripts/test-build-apart.sh`: what a build may not do, tried from inside one.
- `scripts/test-release-tag.sh`, `scripts/test-release-list.sh`: every way to be
  a wrong tag or a wrong list, and the good ones.
- `scripts/test-release-script.sh`, `scripts/test-publish-block.sh`,
  `scripts/test-tag-push.sh`: the scripts and the lines of `docs/RELEASING.md`.
- `TestOnlyATagMainVouchesForIsBuiltOrReproduced`,
  `TestATagsCharactersAreReadBeforeItsForm`,
  `TestAReleaseIsBuiltTheSameEverywhere`,
  `TestTheNewestReleaseIsScannedEveryNight`: what only GitHub can run.
- On one machine the proxy came out the same three times: from two folders, one
  of them with another compiler, flags, a wrapper and an optimisation level set
  in the environment, and where every compiler and linker of the machine's own
  had been replaced by one that only fails. With the packages Ubuntu had before December it came out
  otherwise, which is what the pin is for.

## Limits

- **The Linux machine is trusted for what it prints.** Whoever holds both it and
  the build workflow could give the same wrong answer twice.
  `reproduce.yml` is a third, public one, and anybody can be a fourth.
- **One more step for the maintainer**, about five minutes for each release.
- **The compiler's packages age.** Nothing watches them; a written decision
  brings them back every hundred days at most (`docs/STAYING-CURRENT.md`).
- **The packages are fetched from one place.** If Launchpad does not answer, the
  runtime cannot be built that day. Their hashes are in the script, so any
  other copy would do.

## Rejected alternatives

- **Building the runtime on the signing computer**, in Windows' Linux
  subsystem: one step less, and third-party build code beside the key.
- **Trusting two builds on the runner:** they show that the build does not
  depend on its folder, not that the runner was honest.
- **A container image as the compiler:** one digest instead of 19 lines, but it
  needs Docker on the maintainer's machine and trusts whoever made the image.
- **Building without a C compiler:** ring's cryptography is C and assembly, and
  every Linux program needs the C library's start-up code.
