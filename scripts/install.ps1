<#
.SYNOPSIS
  Install SearchSploit for Windows: deps, Exploit-DB download, RC, optional PATH.
.DESCRIPTION
  Source checkout:
    - pip install the local package
    - download Exploit-DB (git clone if available, otherwise GitLab zip)
    - write %USERPROFILE%\.searchsploit_rc
    - optionally add scripts\ to user PATH

  Portable / winget zip (searchsploit.exe next to this script):
    - skip pip
    - download Exploit-DB (git optional — zip fallback)
    - write RC next to searchsploit.exe AND %USERPROFILE%\.searchsploit_rc
    - optionally add the portable folder to user PATH

  Note: winget/portable packages ship the CLI only (like a search front-end).
  The multi-GB Exploit-DB dataset is fetched separately — same idea as Linux
  where distro packages (e.g. Kali `exploitdb`) install the DB for you.
.PARAMETER ExploitDbPath
  Destination for the exploitdb tree. Default: C:\exploitdb
.PARAMETER Papers
  Also download exploitdb-papers.
.PARAMETER SkipClone
  Only install the tool and write RC (assumes DB already present).
.PARAMETER AddToPath
  Prepend scripts\ (source) or this portable folder to the user PATH.
.PARAMETER PreferZip
  Force GitLab zip download even when git is available.
#>
[CmdletBinding()]
param(
    [string]$ExploitDbPath = "C:\exploitdb",
    [string]$PapersPath = "C:\exploitdb-papers",
    [switch]$Papers,
    [switch]$SkipClone,
    [switch]$AddToPath,
    [switch]$PreferZip
)

$ErrorActionPreference = "Stop"
$ScriptDir = $PSScriptRoot
$RepoRoot = Split-Path -Parent $ScriptDir
$PortableExe = Join-Path $ScriptDir "searchsploit.exe"
$IsPortable = Test-Path $PortableExe

$ExploitDbGit = "https://gitlab.com/exploit-database/exploitdb.git"
$ExploitDbZip = "https://gitlab.com/exploit-database/exploitdb/-/archive/main/exploitdb-main.zip"
$PapersGit = "https://gitlab.com/exploit-database/exploitdb-papers.git"
$PapersZip = "https://gitlab.com/exploit-database/exploitdb-papers/-/archive/main/exploitdb-papers-main.zip"

function Test-Command($Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Find-GitExe {
    $cmd = Get-Command git -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        (Join-Path ${env:ProgramFiles} "Git\cmd\git.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Git\cmd\git.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Git\cmd\git.exe")
    ) | Where-Object { $_ }

    foreach ($path in $candidates) {
        if (Test-Path $path) { return $path }
    }
    return $null
}

function Get-Downloader {
    if (Test-Command "curl.exe") { return "curl" }
    return "iwr"
}

function Download-File([string]$Url, [string]$OutFile) {
    Write-Host "    Downloading: $Url"
    $dl = Get-Downloader
    if ($dl -eq "curl") {
        & curl.exe -L --fail --retry 3 --retry-delay 2 -o $OutFile $Url
        if ($LASTEXITCODE -ne 0) { throw "Download failed: $Url" }
    }
    else {
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
    }
}

function Install-RepoTree {
    param(
        [string]$DestPath,
        [string]$GitUrl,
        [string]$ZipUrl,
        [string]$Label,
        [string]$GitExe
    )

    if (Test-Path (Join-Path $DestPath "files_exploits.csv")) {
        Write-Host "    Already present: $DestPath"
        return
    }
    if (Test-Path (Join-Path $DestPath ".git")) {
        Write-Host "    Already cloned: $DestPath (run searchsploit -u to update)"
        return
    }

    # Ensure parent exists, but never try to create a drive root (e.g. "C:\"),
    # which New-Item rejects as an invalid path format on Windows.
    $parent = Split-Path -Parent $DestPath
    if ($parent -and $parent -notmatch '^[A-Za-z]:\\?$') {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }

    $useGit = (-not $PreferZip) -and $GitExe
    if ($useGit) {
        Write-Host "    Cloning $Label via git (depth 1)..."
        & $GitExe clone --depth 1 $GitUrl $DestPath
        if ($LASTEXITCODE -ne 0) { throw "git clone failed for $Label" }
        return
    }

    Write-Host "    Fetching $Label via zip (git not required)..."
    $tmpRoot = Join-Path $env:TEMP ("searchsploit-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null
    try {
        $zipPath = Join-Path $tmpRoot "repo.zip"
        Download-File $ZipUrl $zipPath
        Expand-Archive -Path $zipPath -DestinationPath $tmpRoot -Force
        $extracted = Get-ChildItem -Path $tmpRoot -Directory | Select-Object -First 1
        if (-not $extracted) { throw "Zip extract produced no folder for $Label" }
        if (Test-Path $DestPath) { Remove-Item -Recurse -Force $DestPath }
        Move-Item -Path $extracted.FullName -Destination $DestPath
    }
    finally {
        Remove-Item -Recurse -Force $tmpRoot -ErrorAction SilentlyContinue
    }
}

Write-Host "==> SearchSploit for Windows installer" -ForegroundColor Cyan
if ($IsPortable) {
    Write-Host "    Mode: portable/winget (CLI + Exploit-DB download in this step)"
}
else {
    Write-Host "    Mode: source (pip editable install + Exploit-DB download)"
}

if (-not $IsPortable -and -not (Test-Command "python")) {
    Write-Error "Python is not on PATH. Install Python 3.9+ from https://www.python.org/ or winget install Python.Python.3.12"
}

if (-not $IsPortable) {
    Write-Host "==> Installing Python package (editable)" -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        python -m pip install --upgrade pip
        python -m pip install -e .
    }
    finally {
        Pop-Location
    }
}

$dbReady = $false
if (-not $SkipClone) {
    Write-Host "==> Fetching Exploit-DB (large download; several GB possible)" -ForegroundColor Cyan
    $git = Find-GitExe
    if ($git) {
        Write-Host "    git available: $git (preferred for smaller/faster clone)"
    }
    else {
        Write-Host "    git not found — using GitLab zip download instead (OK)"
    }

    Install-RepoTree -DestPath $ExploitDbPath -GitUrl $ExploitDbGit -ZipUrl $ExploitDbZip -Label "exploitdb" -GitExe $git
    if ($Papers) {
        Install-RepoTree -DestPath $PapersPath -GitUrl $PapersGit -ZipUrl $PapersZip -Label "exploitdb-papers" -GitExe $git
    }
    $dbReady = Test-Path (Join-Path $ExploitDbPath "files_exploits.csv")
}
else {
    $dbReady = Test-Path (Join-Path $ExploitDbPath "files_exploits.csv")
}

$edbPosix = ($ExploitDbPath -replace "\\", "/")
$papersPosix = ($PapersPath -replace "\\", "/")
$rc = @"
##-- Program Settings
progname=`$( basename "`$0" )

##-- Exploits
files_array+=("files_exploits.csv")
path_array+=("$edbPosix")
name_array+=("Exploit")
git_array+=("https://gitlab.com/exploit-database/exploitdb.git")
package_array+=("exploitdb")

##-- Shellcodes
files_array+=("files_shellcodes.csv")
path_array+=("$edbPosix")
name_array+=("Shellcode")
git_array+=("https://gitlab.com/exploit-database/exploitdb.git")
package_array+=("exploitdb")

##-- Papers
files_array+=("files_papers.csv")
path_array+=("$papersPosix")
name_array+=("Paper")
git_array+=("https://gitlab.com/exploit-database/exploitdb-papers.git")
package_array+=("exploitdb-papers")
"@

$userRc = Join-Path $env:USERPROFILE ".searchsploit_rc"
Write-Host "==> Writing $userRc" -ForegroundColor Cyan
Set-Content -Path $userRc -Value $rc -Encoding UTF8

if ($IsPortable) {
    $sidecarRc = Join-Path $ScriptDir ".searchsploit_rc"
    Write-Host "==> Writing portable sidecar $sidecarRc" -ForegroundColor Cyan
    Set-Content -Path $sidecarRc -Value $rc -Encoding UTF8
}

if ($AddToPath) {
    $pathDir = if ($IsPortable) { $ScriptDir } else { Join-Path $RepoRoot "scripts" }
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($userPath -notlike "*$pathDir*") {
        [Environment]::SetEnvironmentVariable("Path", "$pathDir;$userPath", "User")
        $env:Path = "$pathDir;$env:Path"
        Write-Host "==> Added to user PATH: $pathDir" -ForegroundColor Cyan
        Write-Host "    Open a new terminal for PATH changes to apply everywhere."
    }
}

Write-Host ""
Write-Host "Install complete." -ForegroundColor Green
if ($dbReady) {
    Write-Host "Try:  searchsploit afd windows local"
}
else {
    Write-Host "DB not ready at $ExploitDbPath yet." -ForegroundColor Yellow
    Write-Host "Re-run without -SkipClone, or place files_exploits.csv under that path."
}
Write-Host "Help: searchsploit -h"
Write-Host "Update DB: searchsploit -u"
Write-Host "Re-setup:  searchsploit --setup"
