<#
.SYNOPSIS
  Install SearchSploit for Windows: deps, Exploit-DB clone, RC, optional PATH.
.DESCRIPTION
  Source checkout:
    - pip install the local package
    - clone https://gitlab.com/exploit-database/exploitdb.git (large!)
    - write %USERPROFILE%\.searchsploit_rc
    - optionally add scripts\ to user PATH

  Portable / winget zip (searchsploit.exe next to this script):
    - skip pip
    - clone Exploit-DB (unless -SkipClone)
    - write RC next to searchsploit.exe AND %USERPROFILE%\.searchsploit_rc
    - optionally add the portable folder to user PATH
.PARAMETER ExploitDbPath
  Destination for the exploitdb git clone. Default: C:\exploitdb
.PARAMETER Papers
  Also clone exploitdb-papers.
.PARAMETER SkipClone
  Only install the tool and write RC (assumes DB already present).
.PARAMETER AddToPath
  Prepend scripts\ (source) or this portable folder to the user PATH.
#>
[CmdletBinding()]
param(
    [string]$ExploitDbPath = "C:\exploitdb",
    [string]$PapersPath = "C:\exploitdb-papers",
    [switch]$Papers,
    [switch]$SkipClone,
    [switch]$AddToPath
)

$ErrorActionPreference = "Stop"
$ScriptDir = $PSScriptRoot
$RepoRoot = Split-Path -Parent $ScriptDir
$PortableExe = Join-Path $ScriptDir "searchsploit.exe"
$IsPortable = Test-Path $PortableExe

function Test-Command($Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

Write-Host "==> SearchSploit for Windows installer" -ForegroundColor Cyan
if ($IsPortable) {
    Write-Host "    Mode: portable (found searchsploit.exe)"
}
else {
    Write-Host "    Mode: source (pip editable install)"
}

if (-not $IsPortable -and -not (Test-Command "python")) {
    Write-Error "Python is not on PATH. Install Python 3.9+ from https://www.python.org/ or winget install Python.Python.3.12"
}

if (-not $SkipClone -and -not (Test-Command "git")) {
    Write-Error "git is not on PATH. Install Git for Windows or use -SkipClone if the DB already exists."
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
if (-not $SkipClone) {
    Write-Host "==> Cloning Exploit-DB (this can take a long time / several GB)" -ForegroundColor Cyan
    if (-not (Test-Path (Join-Path $ExploitDbPath ".git"))) {
        New-Item -ItemType Directory -Force -Path (Split-Path $ExploitDbPath) | Out-Null
        git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git $ExploitDbPath
    }
    else {
        Write-Host "    Already cloned: $ExploitDbPath (run searchsploit -u to update)"
    }

    if ($Papers) {
        if (-not (Test-Path (Join-Path $PapersPath ".git"))) {
            git clone --depth 1 https://gitlab.com/exploit-database/exploitdb-papers.git $PapersPath
        }
        else {
            Write-Host "    Already cloned: $PapersPath"
        }
    }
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

# Always write the user RC. Frozen/portable EXE also reads the sidecar next to
# searchsploit.exe (zip ships a template with C:/exploitdb), so overwrite that too.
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
Write-Host "Try:  searchsploit afd windows local"
Write-Host "Help: searchsploit -h"
Write-Host "Update DB: searchsploit -u"
if ($IsPortable) {
    Write-Host "Winget users: after 'winget install KaiHT-Ladiant.SearchSploit', still run this script (or clone + write RC) once."
}
