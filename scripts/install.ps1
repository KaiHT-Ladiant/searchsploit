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
.PARAMETER InstallGit
  If git is missing, try `winget install Git.Git` before cloning.
#>
[CmdletBinding()]
param(
    [string]$ExploitDbPath = "C:\exploitdb",
    [string]$PapersPath = "C:\exploitdb-papers",
    [switch]$Papers,
    [switch]$SkipClone,
    [switch]$AddToPath,
    [switch]$InstallGit
)

$ErrorActionPreference = "Stop"
$ScriptDir = $PSScriptRoot
$RepoRoot = Split-Path -Parent $ScriptDir
$PortableExe = Join-Path $ScriptDir "searchsploit.exe"
$IsPortable = Test-Path $PortableExe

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

function Refresh-PathFromMachine {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = @($machine, $user) -join ";"
}

function Ensure-Git {
    param([switch]$TryWinget)

    $git = Find-GitExe
    if ($git) {
        $dir = Split-Path $git
        if ($env:Path -notlike "*$dir*") {
            $env:Path = "$dir;$env:Path"
        }
        return $git
    }

    if ($TryWinget -and (Test-Command "winget")) {
        Write-Host "==> git not found; installing Git for Windows via winget" -ForegroundColor Cyan
        winget install --id Git.Git -e --source winget --accept-package-agreements --accept-source-agreements
        Refresh-PathFromMachine
        $git = Find-GitExe
        if ($git) {
            $dir = Split-Path $git
            $env:Path = "$dir;$env:Path"
            return $git
        }
    }

    return $null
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

$cloned = $false
if (-not $SkipClone) {
    $tryWinget = $InstallGit -or $IsPortable
    $gitExe = Ensure-Git -TryWinget:$tryWinget
    if (-not $gitExe) {
        Write-Host "[!] git is not available." -ForegroundColor Yellow
        Write-Host "    Install Git for Windows, then re-run this script," -ForegroundColor Yellow
        Write-Host "    or: winget install --id Git.Git -e" -ForegroundColor Yellow
        Write-Host "    or: .\install.ps1 -SkipClone -ExploitDbPath $ExploitDbPath" -ForegroundColor Yellow
        Write-Host "    Continuing without cloning Exploit-DB (RC will still be written)." -ForegroundColor Yellow
    }
    else {
        Write-Host "==> Cloning Exploit-DB (this can take a long time / several GB)" -ForegroundColor Cyan
        Write-Host "    Using git: $gitExe"
        if (-not (Test-Path (Join-Path $ExploitDbPath ".git"))) {
            $parent = Split-Path $ExploitDbPath
            if ($parent) {
                New-Item -ItemType Directory -Force -Path $parent | Out-Null
            }
            & $gitExe clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git $ExploitDbPath
            if ($LASTEXITCODE -ne 0) { throw "git clone failed with exit code $LASTEXITCODE" }
            $cloned = $true
        }
        else {
            Write-Host "    Already cloned: $ExploitDbPath (run searchsploit -u to update)"
            $cloned = $true
        }

        if ($Papers) {
            if (-not (Test-Path (Join-Path $PapersPath ".git"))) {
                & $gitExe clone --depth 1 https://gitlab.com/exploit-database/exploitdb-papers.git $PapersPath
                if ($LASTEXITCODE -ne 0) { throw "git clone (papers) failed with exit code $LASTEXITCODE" }
            }
            else {
                Write-Host "    Already cloned: $PapersPath"
            }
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
if (-not $SkipClone -and -not $cloned) {
    Write-Host ""
    Write-Host "DB not cloned yet. After installing Git:" -ForegroundColor Yellow
    Write-Host "  .\install.ps1 -ExploitDbPath $ExploitDbPath"
}
if ($IsPortable) {
    Write-Host "Winget users: after 'winget install KaiHT-Ladiant.SearchSploit', still run this script (or clone + write RC) once."
}
