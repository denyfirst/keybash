<#
.SYNOPSIS
    Signs a Keybash release that was built in public (ADR 0013).

.DESCRIPTION
    The archives are not built here. build-release.yml builds them from the
    tagged source on a machine nobody controls, in a log anyone can read; this
    downloads that draft, checks it, rebuilds what this computer can, compares,
    and signs SHA256SUMS with the release key. Porch's method.

    A signature says the archives came from whoever holds the key; it says
    nothing about whether they correspond to the source. Building and signing
    on one machine means one compromise produces both a bad program and a good
    signature for it. Split, a workflow builds but cannot sign, and this
    machine signs but does not build: compromising either alone yields nothing.

.PARAMETER Tag
    The version being released, such as v0.1.0, or a dry run such as
    v0.1.0-rc1.

.PARAMETER SigningKey
    The private release key. Separate from the GitHub key on purpose: losing
    one must not cost the other.

.PARAMETER Compare
    Rebuild the programs' archive here and require the same bytes. The tag
    must be checked out. It runs the build script BUILD names, taken from the
    repository's history, through Git for Windows' bash.

    The RDP runtime archive's proxy is made with Ubuntu 24.04's compiler and
    linker, which a Windows computer does not have, so it is not rebuilt here. BUILD must record that
    the runner built it twice with identical bytes, or nothing is signed;
    reproduce.yml builds it once more after publishing.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0 -Compare

    A default Windows installation refuses to run a script file directly; the
    child process above is allowed to and changes nothing outside itself.

.NOTES
    The whole procedure, including the dry run before a first release and
    after any change to this script, is docs/RELEASING.md.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^v\d{1,4}\.\d{1,4}\.\d{1,4}(-rc\d{1,4})?$')]
    [string]$Tag,

    [string]$SigningKey = "$env:USERPROFILE\.ssh\id_ed25519_denyfirst_release",

    [string]$Identity = 'releases@denyfirst.dev',

    [switch]$Compare
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# What the signature is for. The release key signs every Denyfirst product, so
# this name is what keeps another product's list from passing as Keybash's. A
# constant, not a parameter: a list signed for another use is one nobody takes.
$Namespace = 'keybash-release@denyfirst.dev'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    # Cleared before anything can stop this script, and kept per tag: the
    # upload reads only a signature this run made for this tag.
    $distRoot = Join-Path $repoRoot 'dist'
    if (Test-Path $distRoot) { Remove-Item -Recurse -Force $distRoot }
    $dist = Join-Path $distRoot $Tag

    if (-not (Test-Path $SigningKey)) {
        throw "No signing key at $SigningKey."
    }

    $tagged = (git rev-list -n 1 $Tag 2>$null)
    if (-not $tagged) {
        throw "Tag $Tag does not exist locally. Create and push it first (docs/RELEASING.md)."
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
        Write-Warning "This release already carries a signature. Signing again replaces it."
        Remove-Item -Force $published
    }

    $checksums = Join-Path $dist 'SHA256SUMS'
    $buildInfo = Join-Path $dist 'BUILD'
    if (-not (Test-Path $checksums)) { throw "The draft has no SHA256SUMS." }
    if (-not (Test-Path $buildInfo)) { throw "The draft has no BUILD record." }

    # ── Check what is about to be signed ───────────────────────────────────
    Write-Host "`nBuild record" -ForegroundColor Cyan
    Get-Content $buildInfo | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }

    function Read-BuildField([string]$name) {
        $match = Select-String -Path $buildInfo -Pattern "^$name\s+(\S+)"
        if (-not $match) {
            throw "The build record has no '$name' field. Nothing was signed."
        }
        return $match.Matches.Groups[1].Value
    }

    $recordedCommit = Read-BuildField 'commit'
    if ($recordedCommit -ne $tagged.Trim()) {
        throw "The build records commit $recordedCommit but $Tag points at $($tagged.Trim())."
    }
    $recordedTag = Read-BuildField 'tag'
    if ($recordedTag -ne $Tag) {
        throw "The build records tag $recordedTag rather than $Tag."
    }
    # The runtime is not rebuilt here, so the runner's own comparison must
    # have held.
    if ((Read-BuildField 'runtime') -ne 'built-twice-identical') {
        throw "BUILD does not record two identical builds of the RDP runtime. Nothing was signed."
    }

    # ── The procedure, not only the source ─────────────────────────────────
    # The build script decides the flags, and so the bytes. It must be one
    # this repository's history holds.
    $recordedScript = Read-BuildField 'buildscript'

    function Get-BlobSha256([string]$rev) {
        # Through a file rather than a pipeline: PowerShell re-encodes text.
        $temporary = [System.IO.Path]::GetTempFileName()
        try {
            cmd /c "git show `"$rev`" > `"$temporary`" 2>nul" | Out-Null
            if ($LASTEXITCODE -ne 0) { return $null }
            if ((Get-Item $temporary).Length -eq 0) { return $null }
            return (Get-FileHash -Algorithm SHA256 $temporary).Hash.ToLower()
        }
        finally {
            Remove-Item $temporary -ErrorAction SilentlyContinue
        }
    }

    $scriptSources = [ordered]@{
        "the tag $Tag" = @{ Rev = "${Tag}:scripts/build-release.sh";     Hash = Get-BlobSha256 "${Tag}:scripts/build-release.sh" }
        'origin/main'  = @{ Rev = 'origin/main:scripts/build-release.sh'; Hash = Get-BlobSha256 'origin/main:scripts/build-release.sh' }
    }
    $scriptRev = $null
    $scriptSource = $null
    foreach ($candidate in $scriptSources.GetEnumerator()) {
        if ($candidate.Value.Hash -and $candidate.Value.Hash -eq $recordedScript) {
            $scriptSource = $candidate.Key
            $scriptRev = $candidate.Value.Rev
            break
        }
    }
    if (-not $scriptSource) {
        throw "The release was built by a script this repository does not contain (BUILD names $recordedScript). Fetch origin, read the diff, and sign only once the hash is in the history. Nothing was signed."
    }
    Write-Host "  build script matches $scriptSource" -ForegroundColor DarkGray

    Write-Host "`nVerifying every hash in the list" -ForegroundColor Cyan
    $bad = 0
    foreach ($line in Get-Content $checksums) {
        if ($line -notmatch '^([0-9a-f]{64})\s+(.+)$') { continue }
        $want = $Matches[1]
        $name = $Matches[2].Trim()
        $file = Join-Path $dist $name
        if (-not (Test-Path $file)) {
            Write-Host "  missing: $name" -ForegroundColor Red
            $bad++
            continue
        }
        if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLower() -ne $want) {
            Write-Host "  mismatch: $name" -ForegroundColor Red
            $bad++
        }
    }
    if ($bad -gt 0) { throw "$bad file(s) do not match the checksum list. Nothing was signed." }
    Write-Host "  every file matches" -ForegroundColor DarkGray

    # ── Rebuild the programs and compare ───────────────────────────────────
    if ($Compare) {
        Write-Host "`nRebuilding the programs here to compare" -ForegroundColor Cyan
        $head = (git rev-parse HEAD).Trim()
        if ($head -ne $tagged.Trim()) {
            throw "HEAD is $head but $Tag points at $($tagged.Trim()). Check out the tag before comparing:`n  git checkout $Tag"
        }

        # Git for Windows puts only cmd\ on PATH, not bin\, where bash lives.
        $bash = Get-Command bash -ErrorAction SilentlyContinue
        if (-not $bash) {
            foreach ($candidate in @(
                    "$env:ProgramFiles\Git\bin\bash.exe",
                    "${env:ProgramFiles(x86)}\Git\bin\bash.exe",
                    "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe")) {
                if (Test-Path $candidate) {
                    $bash = Get-Command $candidate
                    break
                }
            }
        }
        if (-not $bash) {
            throw "-Compare needs bash (Git for Windows) to run scripts/build-release.sh, and none was found. Nothing was signed."
        }

        $local = Join-Path $repoRoot 'dist-local'
        if (Test-Path $local) { Remove-Item -Recurse -Force $local }
        $buildScript = Join-Path ([System.IO.Path]::GetTempPath()) "keybash-build-$([System.IO.Path]::GetRandomFileName()).sh"
        try {
            cmd /c "git show `"$scriptRev`" > `"$buildScript`" 2>nul" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Could not read $scriptRev. Nothing was signed." }
            # The bytes about to run are the blob BUILD names.
            $extracted = (Get-FileHash -Algorithm SHA256 $buildScript).Hash.ToLower()
            if ($extracted -ne $recordedScript) {
                throw "The extracted build script hashes $extracted, not the $recordedScript in BUILD. Nothing was signed."
            }
            & $bash.Source $buildScript $Tag 'dist-local' --no-rdp
            if ($LASTEXITCODE -ne 0) { throw 'The local rebuild failed. Nothing was signed.' }
        }
        finally {
            Remove-Item $buildScript -ErrorAction SilentlyContinue
        }

        $programs = "keybash_${Tag}_linux_amd64.tar.gz"
        $runtime = "keybash-rdp-runtime_${Tag}_linux_amd64.tar.gz"
        $different = @()
        $rebuilt = @(Get-ChildItem $local -File | ForEach-Object { $_.Name })
        if ($rebuilt.Count -ne 1 -or $rebuilt[0] -ne $programs) { $different += "the rebuild made: $($rebuilt -join ', ')" }
        $mine = Join-Path $local $programs
        $theirs = Join-Path $dist $programs
        if (-not (Test-Path $theirs)) { $different += "$programs (not in the release)" }
        elseif (-not (Test-Path $mine) -or (Get-FileHash -Algorithm SHA256 $mine).Hash -ne (Get-FileHash -Algorithm SHA256 $theirs).Hash) { $different += $programs }
        # Everything the list names was rebuilt here, except BUILD, which is a
        # record, and the runtime, which the runner built twice.
        foreach ($line in Get-Content $checksums) {
            if ($line -notmatch '^[0-9a-f]{64}\s+(.+)$') { continue }
            $name = $Matches[1].Trim()
            if ($name -notin @('BUILD', $programs, $runtime)) { $different += "$name (not rebuilt here)" }
        }
        Remove-Item -Recurse -Force $local
        if ($different.Count -gt 0) {
            foreach ($name in $different) { Write-Host "    differs: $name" -ForegroundColor Yellow }
            throw "$($different.Count) difference(s) between this rebuild and the release. Compare BUILD's toolchain and goroot with go env here before reading this as tampering. Nothing was signed."
        }
        Write-Host "  $programs is identical" -ForegroundColor DarkGray
        Write-Host "  $runtime was built twice on the runner and compared there; it is not rebuilt here" -ForegroundColor DarkGray
    }

    # ── Sign ───────────────────────────────────────────────────────────────
    # Only SHA256SUMS: one verification then covers every archive.
    Write-Host "`nSigning SHA256SUMS" -ForegroundColor Cyan
    ssh-keygen -Y sign -f $SigningKey -n $Namespace $checksums
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw 'Signing failed.'
    }

    $allowed = Join-Path $repoRoot '.allowed_signers'
    Write-Host 'Verifying the signature as a user would' -ForegroundColor Cyan
    # cmd's redirection, not a PowerShell pipeline, which would turn LF into
    # CRLF and change the bytes the signature covers. Every value is quoted.
    cmd /c "ssh-keygen -Y verify -f `"$allowed`" -I `"$Identity`" -n `"$Namespace`" -s `"$checksums.sig`" < `"$checksums`""
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw 'The signature did not verify against .allowed_signers. It was removed, so there is nothing to upload.'
    }

    Write-Host "`nSigned." -ForegroundColor Green
    Write-Host "Upload the signature, then the notes, then publish (docs/RELEASING.md):" -ForegroundColor Green
    Write-Host "  gh release upload $Tag dist\$Tag\SHA256SUMS.sig --clobber" -ForegroundColor DarkGray
    Write-Host "  gh release edit $Tag --notes-file NOTES.md" -ForegroundColor DarkGray
    Write-Host "  gh release edit $Tag --draft=false" -ForegroundColor DarkGray
}
finally {
    Pop-Location
}
