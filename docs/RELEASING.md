# Cutting a release

The maintainer's procedure (ADR 0013), the same as Porch's. A workflow builds
from a signed tag in public and cannot sign; the maintainer rebuilds what a
Windows computer can, compares, and signs; another workflow rebuilds once
more after publishing. Nothing reaches a user unsigned.

`docs/VERIFY.md` is the other side: how anyone checks a release.

## Before the first time

- **The signing key**, separate from the key that pushes to GitHub, at
  `%USERPROFILE%\.ssh\id_ed25519_denyfirst_release`, or wherever
  `-SigningKey` points. Its public half is in `.allowed_signers`. It is the
  Denyfirst release key that Porch and Rootwell use, and it is never a GitHub
  secret.
- **`gh`**, signed in as somebody who can edit releases.
- **Go**, any version: the build fetches exactly the one `go.mod` names.
- **`bash`**, for `-Compare`. Git for Windows ships one.
- **The repository's tag rule.** Release tags cannot be deleted or moved
  (see "Repository settings this depends on").
- **A way to run the script.** Windows refuses script files by default. Run
  it in a child process rather than changing the machine's policy:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0 -Compare
```

## The dry run

Once, on a tag you are not releasing, before the first release and after any
change to `release.ps1`, `build-release.sh` or the workflows:

```powershell
git checkout main
git pull
git tag -s v0.1.0-rc1 -m "Dry run of the release procedure. Not a release."
git push origin v0.1.0-rc1
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0-rc1 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
git checkout v0.1.0-rc1
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0-rc1 -Compare
git checkout main
```

Stop there: do not upload or publish. The `-rc1` tag stays for ever; that is
the tag rule working. Delete the draft, without `--cleanup-tag`:

```powershell
gh release delete v0.1.0-rc1 --yes
```

## The release

```powershell
git checkout main
git pull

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

# The tag has to be new, and on the commit just read. Quoted, or PowerShell
# eats {commit}.
git rev-parse "v0.1.0^{commit}"
git rev-parse main

git push origin v0.1.0
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

Always give `gh run watch` the run's id; without one it opens a menu.

The workflow does the following, and leaves a **draft** release nobody else
can see:

- builds both archives, then builds them again in other directories and
  requires the same bytes;
- runs `go vet`, `go test`, `govulncheck` and the Rust advisory check against
  the tagged source;
- writes `SHA256SUMS` and `BUILD`.

To rebuild after a failure:

```powershell
gh workflow run build-release.yml -f tag=v0.1.0
```

### Sign

```powershell
git checkout v0.1.0
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0 -Compare
git checkout main
```

**`-Compare` rebuilds the programs' archive** from the checked-out tag, and
requires it to be identical, on Windows too. **The RDP runtime's archive** is
not rebuilt here: its proxy is made with Ubuntu 24.04's compiler and linker.
The script requires `BUILD` to record that the runner built it twice with identical bytes.

The script refuses to sign over any difference, or anything else it does not
accept. It says why and signs nothing. Do not work around it.

### Publish

The notes go on before the release is published, or the draft's "no
signature yet" text goes public. Write them to `NOTES.md` outside the commit,
then paste this block whole. It is one statement, so no step that fails can be
followed by the publish:

```powershell
$sig = 'dist\v0.1.0\SHA256SUMS.sig'; $got = Join-Path $env:TEMP ('sig-' + [guid]::NewGuid())
if (-not (Test-Path NOTES.md)) { Write-Host 'STOP: NOTES.md does not exist; nothing was uploaded' } elseif (Test-Path $sig) {
gh release upload v0.1.0 dist\v0.1.0\SHA256SUMS.sig --clobber
gh release edit v0.1.0 --notes-file NOTES.md
$body = (gh release view v0.1.0 --json body --jq .body) -join "`n"
$noted = ($body.Length -gt 0) -and ($body -notmatch 'no signature yet')
gh release download v0.1.0 --pattern SHA256SUMS.sig --dir $got
$ok = (Test-Path "$got\SHA256SUMS.sig") -and ((Get-FileHash "$got\SHA256SUMS.sig").Hash -eq (Get-FileHash $sig).Hash)
Remove-Item -Recurse -Force $got -ErrorAction SilentlyContinue
if ($ok -and $noted) {
gh release edit v0.1.0 --draft=false
Remove-Item NOTES.md
} elseif (-not $noted) { Write-Host 'STOP: the notes are not on the release; it stays a draft' } else { Write-Host 'STOP: the release does not carry the signature release.ps1 made; it stays a draft' }
} else { Write-Host "STOP: $sig does not exist, so release.ps1 signed nothing; nothing was uploaded" }
```

Keep every `elseif` and `else` on the line its brace closes. An `elseif` on a
new line runs as a command of its own.

Publication starts `reproduce.yml`. It verifies the signature, checks that the
tag and the default branch trust the same keys, rebuilds on a runner and
compares. Watch the run for this tag:

```powershell
do { Start-Sleep 5; $id = gh run list --workflow=reproduce.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

## What each step is for

| Step | What it establishes |
|---|---|
| Signed tag | Which commit is being released, and by whom |
| Public build | The archives correspond to that commit, in a log anyone can read |
| Two builds on the runner | The RDP runtime does not depend on where it was built |
| Gates in the workflow | That commit passes its own tests and carries no known vulnerability |
| `release.ps1` checks | The build record names this tag, this commit, and a build script this history holds |
| `-Compare` | The maintainer's own computer builds the same programs |
| The signature | The list of hashes came from the key in `.allowed_signers` |
| `reproduce.yml` | A runner other than the one that built it rebuilds the same bytes, and the release is signed |

No one of these is enough alone.

## Repository settings this depends on

- **Merge commits only.** A rebase or squash cannot keep a commit signature.
- **Release tags cannot be deleted or moved.** Otherwise a signature over a
  tag says nothing about what was released. This is a rule on the
  repository, set by its owner before the first release.
