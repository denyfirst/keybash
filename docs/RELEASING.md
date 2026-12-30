# Cutting a release

The maintainer's procedure (ADR 0013, ADR 0030), the same for every Denyfirst
product. A workflow builds from a signed tag in public and cannot sign. The
maintainer rebuilds both archives, compares, and signs. Another workflow
rebuilds once more after publishing. Nothing reaches a user unsigned.

`docs/VERIFY.md` is the other side: how anyone checks a release.

## Before the first time

- **The signing key**, separate from the key that pushes to GitHub, at
  `%USERPROFILE%\.ssh\id_ed25519_denyfirst_release`, or wherever
  `-SigningKey` points. Its public half is in `.allowed_signers`. It is the
  Denyfirst release key that Porch and Rootwell use. It is never a GitHub
  secret, it has a passphrase, and it is never added to `ssh-agent`: any
  program that runs as the same user could sign with a key loaded there.
- **`gh`**, signed in as somebody who can edit releases.
- **Go**, any version from 1.21: the build fetches exactly the one `go.mod`
  names.
- **`bash`**: the script checks the tag and the list, and rebuilds, with it.
  Git for Windows ships one.
- **A Linux machine of your own**, for the RDP runtime: x86-64, Ubuntu 24.04 or
  another system with `dpkg-deb`, with `git`, `curl`, `python3`, Go, and
  `rustup` with the toolchain the build names
  (`rustup toolchain install 1.94.1 --profile minimal`). It holds no key. The
  signing computer never builds that archive: `cargo` runs code of every crate
  it compiles.
- **The repository's settings** (see "Repository settings this depends on").
- **A way to run the script.** Windows refuses script files by default. Every
  line below runs it in a child process, which changes nothing on the machine.

## The dry run

Once, on a tag you are not releasing, before the first release and after any
change to `release.ps1`, `build-release.sh`, the scripts it calls, the
`check-release-*.sh` scripts or the workflows. In the folder you work in:

```powershell
git checkout main
git pull
git tag -s v0.1.0-rc1 -m "Dry run of the release procedure. Not a release."
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/keybash(\.git)?$') {
Write-Host "STOP: this is not keybash's repository; nothing was pushed. Take the tag away here: git tag -d v0.1.0-rc1"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.1.0-rc1^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.1.0-rc1 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.1.0-rc1"
} else { git push origin v0.1.0-rc1 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0-rc1 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

After a `STOP`, end the wait for a build with Ctrl+C: there will be none.

Then sign, as under "Sign" below:

```powershell
git worktree add --detach ..\keybash-release v0.1.0-rc1
Set-Location ..\keybash-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0-rc1
```

Stop there: do not upload or publish. The `-rc1` tag stays for ever; that is
the tag rule working, and the next dry run takes the next number in every line
above. Delete the draft, without `--cleanup-tag`, and the folder:

```powershell
Set-Location ..\keybash
gh release delete v0.1.0-rc1 --yes
git worktree remove ..\keybash-release
```

## The release

First a pull request that names the release on the page people paste from: every
`V=` line of `docs/VERIFY.md`. The tag check refuses a release whose own page
names another one, or none; a dry run's tag may stand on any. Between that
merge and the publish, the lines on `main` print `STOP`: there is nothing to
download yet.

```powershell
git checkout main
git pull

# Every line here has to say V=v0.1.0. Another number is a stop: the tag check
# would refuse the tag, and the tag exists for ever.
Select-String -Path docs\VERIFY.md -Pattern '^V=' | ForEach-Object { $_.Line }

# Nothing may be waiting. Any output here is a stop: a release cut one merge
# early holds none of that change. The build workflow refuses such a tag too,
# but by then the tag exists for ever and the cure is the next number.
gh pr list --state open

# Scan what this will ship. An open "Nightly ..." or "A project Keybash ships
# ..." issue is a stop until it is fixed or decided (STAYING-CURRENT.md). So is
# a run that failed. "Pinned versions behind upstream" is not.
gh workflow run freshness.yml
do { Start-Sleep 5; $id = gh run list --workflow=freshness.yml --event workflow_dispatch --status in_progress --limit 1 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
gh issue list --state open

git log --oneline -1              # the commit this will release

git tag -s v0.1.0 -m "keybash v0.1.0"

# Pushed only from this repository, and only on the commit GitHub's main is on,
# asked at this moment: a pushed tag stays for ever. The local main is not
# asked, because a commit made on it by mistake is on no branch of GitHub.
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/keybash(\.git)?$') {
Write-Host "STOP: this is not keybash's repository; nothing was pushed. Take the tag away here: git tag -d v0.1.0"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.1.0^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.1.0 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.1.0"
} else { git push origin v0.1.0 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

Always give `gh run watch` the run's id; without one it opens a menu.

The workflow does the following, and leaves a **draft** release nobody else
can see:

- checks the tag, in a job that holds no token: signed by a key `main` trusts,
  carrying its own name, on `main`, and named by its own `docs/VERIFY.md`;
- runs `go vet`, `go test`, `govulncheck` and the Rust advisory check against
  the tagged source, on another machine;
- builds both archives as an account that can do nothing else, then builds them
  again in other directories and requires the same bytes;
- writes `SHA256SUMS` and `BUILD`.

To rebuild after a failure:

```powershell
gh workflow run build-release.yml -f tag=v0.1.0
```

### If the build stopped

If it stopped because a pull request was open against `main`, read which one:

- **One this release needs:** merge it, then cut the next number. The tag holds
  none of it, and it cannot be moved.
- **One it does not need,** such as one somebody opened after you looked: the
  tag is on the source you meant. Close it if it is not wanted, and start the
  build by hand as above. A build started by hand skips only that check.

### Sign

In a folder of its own, beside the one you work in:

```powershell
git worktree add --detach ..\keybash-release v0.1.0
Set-Location ..\keybash-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0
```

A folder somebody works in gathers files git ignores, such as old builds, and
the script refuses it. This one holds the tag and nothing else. If it is there
already, from another tag, the script refuses that too: remove it with the
lines under "Publish" and begin again.

1. **It checks the tag**, with the tag's own `scripts/check-release-tag.sh`.
   `main` is fetched and read as data, for its signers and its history. None of
   its files runs here, on the machine that holds the key.
2. **It prints one line for your Linux machine**, with the tag's commit written
   into it, and waits. Paste that line there. It builds both archives in about
   five minutes and prints their hashes. Paste the line of the RDP runtime back
   into the waiting window. You can start this while the workflow is still
   building.
3. **It downloads the draft** and reads `SHA256SUMS` line by line against its
   files: each listed once with its hash, both archives named, nothing off the
   list, and `BUILD` exactly the ten lines the workflow writes.
4. **It requires the runtime to be the one your Linux machine built**, rebuilds
   the programs from the checked-out tag, and requires the same bytes. All of
   this always runs. `-Compare`, which made it optional, is accepted and
   changes nothing.
5. **It signs** the list, and verifies the signature as a user would.

The script refuses to sign over any difference, or anything else it does not
accept. It says why and signs nothing. Do not work around it.

### Publish

The notes go on before the release is published, or the draft's "no signature
yet" text goes public. Still in `..\keybash-release`, write them to `NOTES.md`,
then paste this block whole. It is one statement, so no step that fails can be
followed by the publish:

```powershell
$dir = 'dist\v0.1.0'; $sig = 'dist\v0.1.0\SHA256SUMS.sig'; $got = Join-Path $env:TEMP ('release-' + [guid]::NewGuid())
if (-not (Test-Path NOTES.md)) { Write-Host 'STOP: NOTES.md does not exist; nothing was uploaded' } elseif (Test-Path $sig) {
gh release upload v0.1.0 dist\v0.1.0\SHA256SUMS.sig --clobber
gh release edit v0.1.0 --notes-file NOTES.md
$body = (gh release view v0.1.0 --json body --jq .body) -join "`n"
$noted = ($body.Length -gt 0) -and ($body -notmatch 'no signature yet')
gh release download v0.1.0 --dir $got
$mine = @(Get-ChildItem -Force -File $dir | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$theirs = @(Get-ChildItem -Force -File $got -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$ok = ($mine -match 'SHA256SUMS\.sig ') -and ($theirs -ceq $mine)
Remove-Item -Recurse -Force $got -ErrorAction SilentlyContinue
if ($ok -and $noted) {
gh release edit v0.1.0 --draft=false
Remove-Item NOTES.md
} elseif (-not $noted) { Write-Host 'STOP: the notes are not on the release; it stays a draft' } else { Write-Host 'STOP: the draft does not hold exactly the files release.ps1 checked and signed; it stays a draft' }
} else { Write-Host "STOP: $sig does not exist, so release.ps1 signed nothing; nothing was uploaded" }
```

It publishes only once everything downloaded back from the draft is, by name
and hash, exactly what `release.ps1` left in `dist\v0.1.0`. Until then a draft
can still change: the build workflow run again, or anyone who can write to the
repository, can replace a file on it.

Keep every `elseif` and `else` on the line its brace closes. An `elseif` on a
new line runs as a command of its own.

Publication starts `reproduce.yml`. It checks the tag again, holds every
published file against the list, verifies the signature, checks that the tag
and `main` trust the same keys, rebuilds on a runner and compares. Watch the
run for this tag:

```powershell
do { Start-Sleep 5; $id = gh run list --workflow=reproduce.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

Nobody is told of a release, and no server gets it, before that run is green.
Then the folder can go:

```powershell
Set-Location ..\keybash
git worktree remove ..\keybash-release
```

`Permission denied` means that a window was opened in that folder. Close it, and
delete the empty folder that is left.

If something is wrong after publishing, make the next number. A published
release and its tag never change.

## What each step is for

| Step | What it establishes |
|---|---|
| Signed tag | Which commit is being released, and by whom |
| Public build | The archives correspond to that commit, in a log anyone can read |
| Two builds on the runner | Neither archive depends on where it was built |
| Gates in the workflow | That commit passes its own tests and carries no known vulnerability. They run before the build, on a machine of their own that can change nothing |
| `release.ps1` checks | It runs only the tag's own files, from a checkout with nothing changed or added; the tag is the maintainer's; the build record names this tag, this commit and the tag's own build script; the list says exactly what the draft holds |
| The two rebuilds | Machines of the maintainer's own build the same bytes: Linux the RDP runtime, Windows the programs |
| The signature | The list of hashes came from the key in `.allowed_signers` |
| The publish block | What goes public is exactly what `release.ps1` checked and signed |
| `reproduce.yml` | A runner other than the one that built it rebuilds the same bytes, and the release is signed |

No one of these is enough alone. CI runs `release.ps1` on every pull request,
with throwaway keys and a stand-in for GitHub, and pastes the lines of this page
that push a tag, sign and publish
(`scripts/test-release-script.sh`, `scripts/test-tag-push.sh`,
`scripts/test-publish-block.sh`).

## Repository settings this depends on

- **Merge commits only.** A rebase or squash cannot keep a commit signature.
- **Release tags cannot be deleted or moved, and only an administrator can
  create one**, in two separate rulesets, because a bypass applies to every rule
  in its ruleset. Otherwise a signature over a tag says nothing about what was
  released, and anybody able to push could start a release build.
- **Immutable releases.** Once published, a release's files and tag never
  change, so the signature covers exactly what users download.
