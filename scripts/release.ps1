<#
.SYNOPSIS
    Signs a Keybash release that was built in public (ADR 0013, ADR 0030).

.DESCRIPTION
    The archives are not built here. build-release.yml builds them from the
    tagged source on a machine nobody controls, in a log anyone can read; this
    downloads that draft, checks it, rebuilds what this computer can, compares,
    and signs SHA256SUMS with the release key.

    A signature says the archives came from whoever holds the key; it says
    nothing about whether they correspond to the source. Building and signing
    on one machine means one compromise produces both a bad program and a good
    signature for it. Split, a workflow builds but cannot sign, and this
    machine signs but does not build: compromising either alone yields nothing.

    Before it signs, it checks the tag (signed by a key main trusts, on main,
    named as it was made), reads the list line by line against the draft's
    files, rebuilds the programs' archive from the tag and requires the same
    bytes, and requires the RDP runtime's archive to be the one your own Linux
    machine built. Each of these always runs.

    It runs nothing but the tag's own files. main is fetched and read as data,
    for its signers and its history: a change merged after the tag must not
    run on the machine that holds the key.

    It needs the tag checked out, with nothing changed or added, and bash (Git
    for Windows has one).

.PARAMETER Tag
    The version being released, such as v0.1.0, or a dry run such as
    v0.1.0-rc1.

.PARAMETER RuntimeSha256
    The SHA-256 of keybash-rdp-runtime_TAG_linux_amd64.tar.gz as a Linux
    machine of yours built it from the tag's commit. That archive's program is
    built by cargo, which runs code of every crate it compiles, so it is never
    built here, beside the key. Left out, this prints the line that builds it
    there, for this tag's commit, and asks for the hash.

.PARAMETER SigningKey
    The private release key. Separate from the GitHub key on purpose: losing
    one must not cost the other.

.PARAMETER Compare
    Accepted, and changes nothing: the comparison always runs.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0 -RuntimeSha256 0123...

    A default Windows installation refuses to run a script file directly; the
    child process above is allowed to and changes nothing outside itself.

.NOTES
    The whole procedure, including the dry run before a first release and
    after any change to this script, is docs/RELEASING.md.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('\Av[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-rc[0-9]{1,4})?\z')]
    [string]$Tag,

    [string]$RuntimeSha256 = '',

    [string]$SigningKey = "$env:USERPROFILE\.ssh\id_ed25519_denyfirst_release",

    [switch]$Compare
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# What the signature is for, and whose it is. The release key signs every
# Denyfirst product, so this name is what keeps another product's list from
# passing as Keybash's. Constants, not parameters: a list signed for another
# use is one nobody takes.
$Namespace = 'keybash-release@denyfirst.dev'
$Identity = 'releases@denyfirst.dev'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    # Cleared before anything can stop this script, and kept per tag: the
    # upload reads only a signature this run made for this tag.
    $distRoot = Join-Path $repoRoot 'dist'
    if (Test-Path $distRoot) { Remove-Item -Recurse -Force $distRoot }
    $dist = Join-Path $distRoot $Tag
    $local = Join-Path $repoRoot 'dist-local'
    if (Test-Path $local) { Remove-Item -Recurse -Force $local }

    $programs = "keybash_${Tag}_linux_amd64.tar.gz"
    $runtime = "keybash-rdp-runtime_${Tag}_linux_amd64.tar.gz"

    if (-not (Test-Path $SigningKey)) { throw "No signing key at $SigningKey." }
    if ($RuntimeSha256 -and $RuntimeSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw '-RuntimeSha256 takes 64 lowercase hexadecimal digits. Nothing was signed.'
    }

    # ── The checkout, bash and the tag, before anything is downloaded ──────
    # cmd, used below for its redirection, looks for a program in the current
    # folder before it looks on PATH, and the current folder is the checkout.
    $env:NoDefaultCurrentDirectoryInExePath = '1'

    $tagged = "$(git rev-parse --verify --quiet "refs/tags/$Tag^{commit}")".Trim()
    if (-not $tagged) {
        throw "Tag $Tag does not exist here. Create and push it first (docs/RELEASING.md). Nothing was signed."
    }
    $head = "$(git rev-parse HEAD)".Trim()
    if ($head -cne $tagged) {
        throw "HEAD is $head but $Tag points at $tagged. Sign in a folder that holds the tag and nothing else:`n  git worktree add --detach ..\keybash-release $Tag`n  Set-Location ..\keybash-release`nNothing was signed."
    }

    # The checks and the build below are read from this checkout, so it has to
    # hold the tag and nothing else. git diff sees only the files git tracks,
    # and the build compiles or embeds an added one as readily, also one that
    # .gitignore hides. The two folders are this script's own, by exact name.
    # A tracked file that git was told not to look at is refused as well.
    function Assert-TagCheckout([string]$when) {
        $changes = @(git status --porcelain --untracked-files=all --ignored=matching)
        if ($LASTEXITCODE -ne 0) { throw "git status could not read the checkout $when. Nothing was signed." }
        $changes = @($changes | Where-Object { $_ -cnotmatch '\A!! dist(-local)?/\z' })
        $unwatched = @(git ls-files -v)
        if ($LASTEXITCODE -ne 0 -or $unwatched.Count -eq 0) { throw "git could not list the checkout's files $when. Nothing was signed." }
        $changes += @($unwatched | Where-Object { $_ -cnotmatch '\AH ' })
        if ($changes.Count -gt 0) {
            throw "The checkout of $Tag has changes $($when):`n  $($changes -join "`n  ")`nThe checks and the build are read from it, so it has to hold the tag and nothing else. A line with !! is a file git ignores and the build may not. Sign in a folder of its own (docs/RELEASING.md). Nothing was signed."
        }
    }
    Assert-TagCheckout 'before anything runs'

    # Git for Windows puts only cmd\ on PATH, not bin\, where its bash lives.
    # Looked for there first: a bash.exe on PATH may be the one that starts
    # Windows' Linux subsystem.
    $bash = $null
    foreach ($candidate in @(
            "$env:ProgramFiles\Git\bin\bash.exe",
            "${env:ProgramFiles(x86)}\Git\bin\bash.exe",
            "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe")) {
        if (Test-Path $candidate) { $bash = $candidate; break }
    }
    if (-not $bash) {
        $found = Get-Command bash -ErrorAction SilentlyContinue
        if ($found) { $bash = $found.Source }
    }
    if (-not $bash) {
        throw 'This script needs bash (Git for Windows has one) to check the tag and the list and to rebuild, and none was found. Nothing was signed.'
    }

    # By main's full name: "main" alone would fetch a tag of that name if the
    # server had one, and check against signers main no longer trusts.
    Write-Host 'Checking the tag' -ForegroundColor Cyan
    git fetch --quiet --no-tags origin '+refs/heads/main:refs/remotes/origin/main'
    if ($LASTEXITCODE -ne 0) { throw "Could not fetch main to check $Tag against. Nothing was signed." }
    & $bash scripts/check-release-tag.sh $Tag refs/remotes/origin/main
    if ($LASTEXITCODE -ne 0) { throw "$Tag is not a tag this script signs for, as said above. Nothing was signed." }

    # Asked only now, for a tag that passed: the other machine runs what it holds.
    # By its commit, which git checks the source against, whoever serves it.
    if (-not $RuntimeSha256) {
        Write-Host "`nBuild the RDP runtime on a Linux machine of yours (docs/RELEASING.md):" -ForegroundColor Cyan
        Write-Host "git clone -q https://github.com/denyfirst/keybash.git keybash-$Tag && cd keybash-$Tag && git checkout -q --detach $tagged && sh scripts/build-release.sh $Tag ../keybash-$Tag-out"
        try { $answer = "$(Read-Host "Paste what it prints for $runtime")".Trim() } catch { $answer = '' }
        if ($answer -cnotmatch "\A([0-9a-f]{64})(  $([regex]::Escape($runtime)))?\z") {
            throw "That is not the hash of $runtime. Run this again once the other machine has printed it. Nothing was signed."
        }
        $RuntimeSha256 = $Matches[1]
    }

    # ── Fetch what the workflow built ──────────────────────────────────────
    Write-Host "Downloading the draft release for $Tag" -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $dist -Force | Out-Null
    gh release download $Tag --dir $dist --clobber
    if ($LASTEXITCODE -ne 0) {
        $exists = $false
        try {
            $null = gh release view $Tag --json tagName 2>$null
            $exists = ($LASTEXITCODE -eq 0)
        } catch {
            $exists = $false
        }
        if ($exists) {
            throw "The release for $Tag is there, but downloading it failed, usually a dropped connection. Run this script again."
        }
        throw "No release found for $Tag. Push the tag and wait for build-release.yml, or start it with:`n  gh workflow run build-release.yml -f tag=$Tag"
    }

    $published = Join-Path $dist 'SHA256SUMS.sig'
    if (Test-Path $published) {
        # Removed now, so the only signature this folder can hold is one this
        # run made, also when the run stops before it signs.
        Write-Warning 'This release already carries a signature. Signing again replaces it.'
        Remove-Item -Force $published
    }
    $checksums = Join-Path $dist 'SHA256SUMS'
    $buildInfo = Join-Path $dist 'BUILD'

    # ── Check what is about to be signed ───────────────────────────────────
    # Every line of the list, every file of the draft, and BUILD's ten lines,
    # by the script reproduce.yml runs on the published release too. Only then
    # is BUILD printed and read by field.
    Write-Host "`nChecking the list against the draft's files" -ForegroundColor Cyan
    & $bash scripts/check-release-list.sh "dist/$Tag" $Tag
    if ($LASTEXITCODE -ne 0) { throw "The draft's list does not say exactly what the draft holds, as said above. Nothing was signed." }

    Write-Host "`nBuild record" -ForegroundColor Cyan
    Get-Content $buildInfo | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }

    function Read-BuildField([string]$name) {
        $match = @(Select-String -Path $buildInfo -CaseSensitive -Pattern "^$name (\S+)")
        if ($match.Count -ne 1) { throw "The build record does not name one '$name'. Nothing was signed." }
        return $match[0].Matches.Groups[1].Value
    }
    # Read from the list, as check-release-list.sh has already required it: two
    # spaces, a plain name, nothing to trim.
    $listed = @{}
    foreach ($line in Get-Content $checksums) {
        if ($line -cnotmatch '\A([0-9a-f]{64})  (.+)\z') { throw 'SHA256SUMS changed while this script read it. Nothing was signed.' }
        $listed[$Matches[2]] = $Matches[1]
    }

    $recordedCommit = Read-BuildField 'commit'
    if ($recordedCommit -cne $tagged) {
        throw "The build records commit $recordedCommit but $Tag points at $tagged. Nothing was signed."
    }

    # The build script decides the flags, and so the bytes. The tag's own, and
    # only that: a second accepted source is a second answer to what built it.
    $recordedScript = Read-BuildField 'buildscript'
    $scriptRev = "refs/tags/${Tag}:scripts/build-release.sh"
    $buildScript = Join-Path ([System.IO.Path]::GetTempPath()) "keybash-build-$([System.IO.Path]::GetRandomFileName()).sh"
    try {
        # Through a file, not a pipeline: PowerShell re-encodes text. What is
        # hashed here is what runs below.
        cmd /c "git show `"$scriptRev`" > `"$buildScript`" 2>nul" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not read $scriptRev. Nothing was signed." }
        if ((Get-FileHash -Algorithm SHA256 $buildScript).Hash.ToLower() -cne $recordedScript) {
            throw "The release was not built by $Tag's own scripts/build-release.sh (BUILD names $recordedScript). Nothing was signed."
        }
        Write-Host "  build script matches the tag's" -ForegroundColor DarkGray

        # ── The runtime, against your own build ────────────────────────────
        # Before the rebuild: the quick comparison first.
        if ($listed[$runtime] -cne $RuntimeSha256) {
            throw "The release's $runtime is $($listed[$runtime]), and the one your Linux machine built is $RuntimeSha256. Check that it built $Tag at $tagged before reading this as tampering. Nothing was signed."
        }
        Write-Host "  $runtime is the one your Linux machine built" -ForegroundColor DarkGray

        # ── Rebuild the programs and compare, always ───────────────────────
        Assert-TagCheckout 'after the checks, before the rebuild'
        Write-Host "`nRebuilding the programs here to compare" -ForegroundColor Cyan
        & $bash $buildScript $Tag 'dist-local' --no-rdp
        if ($LASTEXITCODE -ne 0) { throw 'The local rebuild failed. Nothing was signed.' }
    }
    finally {
        Remove-Item $buildScript -ErrorAction SilentlyContinue
    }

    $different = @()
    $rebuilt = @(Get-ChildItem -Force $local | ForEach-Object { $_.Name })
    foreach ($name in $rebuilt) {
        if (-not $listed.ContainsKey($name)) { $different += "$name (not in the release)"; continue }
        if ((Get-FileHash -Algorithm SHA256 (Join-Path $local $name)).Hash.ToLower() -cne $listed[$name]) { $different += $name }
    }
    # And the other way round: nothing on the list was left without a look.
    # BUILD is a record, read above, and the runtime was compared above.
    foreach ($name in $listed.Keys) {
        if ($name -cnotin @('BUILD', $runtime) -and $rebuilt -cnotcontains $name) { $different += "$name (not rebuilt here)" }
    }
    Remove-Item -Recurse -Force $local
    if ($different.Count -gt 0) {
        foreach ($name in $different) { Write-Host "    differs: $name" -ForegroundColor Yellow }
        throw "$($different.Count) difference(s) between this rebuild and the release. Compare the goroot line in BUILD with go env GOROOT here before reading this as tampering. Nothing was signed."
    }
    Write-Host "  $programs is identical" -ForegroundColor DarkGray

    # ── Sign ───────────────────────────────────────────────────────────────
    # Only SHA256SUMS: one verification then covers every archive. A signature
    # nobody could check the way a user would is not one to make.
    $allowed = Join-Path $repoRoot '.allowed_signers'
    if (-not (Test-Path $allowed)) { throw '.allowed_signers is missing from the tag, so nobody could check a signature. Nothing was signed.' }
    Write-Host "`nSigning SHA256SUMS" -ForegroundColor Cyan
    ssh-keygen -Y sign -f $SigningKey -n $Namespace $checksums
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw 'Signing failed. Nothing was signed.'
    }

    Write-Host 'Verifying the signature as a user would' -ForegroundColor Cyan
    # cmd's redirection, not a PowerShell pipeline, which would turn LF into
    # CRLF and change the bytes the signature covers. Every value is quoted.
    cmd /c "ssh-keygen -Y verify -f `"$allowed`" -I `"$Identity`" -n `"$Namespace`" -s `"$checksums.sig`" < `"$checksums`""
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw 'The signature did not verify against .allowed_signers. It was removed, so there is nothing to upload.'
    }

    Write-Host "`nSigned." -ForegroundColor Green
    Write-Host 'Publish with the block in docs/RELEASING.md, "Publish". It uploads the' -ForegroundColor Green
    Write-Host 'signature and the notes, and publishes only if the draft still holds' -ForegroundColor Green
    Write-Host "exactly the files in dist\$Tag, the ones checked and signed here." -ForegroundColor Green
}
finally {
    Pop-Location
}
