<#
.SYNOPSIS
  Install SearchSploit for Windows: deps, Exploit-DB download, RC, optional PATH.
.DESCRIPTION
  Downloads Exploit-DB during setup (Git preferred; zip/BITS fallback — Git not required).
.PARAMETER ExploitDbPath
  Destination for the exploitdb tree. Default: C:\exploitdb
.PARAMETER Papers
  Also download exploitdb-papers.
.PARAMETER SkipClone
  Only install the tool and write RC (assumes DB already present).
.PARAMETER AddToPath
  Prepend scripts\ (source) or this portable folder to the user PATH.
.PARAMETER PreferZip
  Force zip/BITS download even when git is available.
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
    [switch]$PreferZip,
    [switch]$InstallGit
)

$ErrorActionPreference = "Stop"
$ScriptDir = $PSScriptRoot
$RepoRoot = Split-Path -Parent $ScriptDir
$PortableExe = Join-Path $ScriptDir "searchsploit.exe"
$IsPortable = Test-Path $PortableExe

$ExploitDbGit = "https://gitlab.com/exploit-database/exploitdb.git"
# Numeric project ids. GitLab's group%2Fproject form is decoded by BITS and
# Invoke-WebRequest (only curl.exe keeps the slash), so those clients 404.
$ExploitDbZips = @(
    "https://gitlab.com/api/v4/projects/40927511/repository/archive.zip?sha=main",
    "https://gitlab.com/exploit-database/exploitdb/-/archive/main/exploitdb-main.zip"
)
$PapersGit = "https://gitlab.com/exploit-database/exploitdb-papers.git"
$PapersZips = @(
    "https://gitlab.com/api/v4/projects/40927563/repository/archive.zip?sha=main",
    "https://gitlab.com/exploit-database/exploitdb-papers/-/archive/main/exploitdb-papers-main.zip"
)

function Test-Command([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Find-GitExe {
    $cmd = Get-Command git -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notmatch '\\Windows\\System32\\') {
        return $cmd.Source
    }

    $candidates = @(
        (Join-Path ${env:ProgramFiles} "Git\cmd\git.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Git\cmd\git.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Git\cmd\git.exe")
    ) | Where-Object { $_ }

    foreach ($path in $candidates) {
        if (Test-Path -LiteralPath $path) { return $path }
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
    if ($git) { return $git }

    if ($TryWinget -and (Test-Command "winget")) {
        Write-Host "==> git not found; installing Git for Windows via winget" -ForegroundColor Cyan
        winget install --id Git.Git -e --source winget --accept-package-agreements --accept-source-agreements
        Refresh-PathFromMachine
        $git = Find-GitExe
        if ($git) { return $git }
    }
    return $null
}

function Test-IsZipFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $b0 = $fs.ReadByte(); $b1 = $fs.ReadByte()
        return ($b0 -eq 0x50 -and $b1 -eq 0x4B) # PK
    }
    finally { $fs.Dispose() }
}

function Download-File {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile
    )

    Write-Host "    Downloading:"
    Write-Host "      $Url"
    Write-Host "      -> $OutFile"

    $dir = Split-Path -Parent $OutFile
    if ($dir) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    if (Test-Path -LiteralPath $OutFile) {
        Remove-Item -LiteralPath $OutFile -Force
    }

    $errors = New-Object System.Collections.Generic.List[string]

    # 1) BITS — best for large transfers on Windows
    try {
        if (Get-Command Start-BitsTransfer -ErrorAction SilentlyContinue) {
            Write-Host "    method: BitsTransfer"
            Start-BitsTransfer -Source $Url -Destination $OutFile -ErrorAction Stop
            if (Test-IsZipFile $OutFile) { return }
            $errors.Add("BitsTransfer finished but file is not a zip")
        }
    }
    catch {
        $errors.Add("BitsTransfer: $($_.Exception.Message)")
        if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue }
    }

    # 2) curl.exe — avoid $ErrorActionPreference interacting with native stderr
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        Write-Host "    method: curl.exe"
        $stderrFile = Join-Path $env:TEMP ("searchsploit-curl-" + [guid]::NewGuid().ToString("N") + ".err")
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $args = @(
                "-L", "--fail", "--retry", "3", "--retry-delay", "2",
                "--connect-timeout", "30", "--max-time", "0",
                "--http1.1", "--progress-bar",
                "-o", $OutFile, $Url
            )
            & $curl.Source @args 2>$stderrFile
            $code = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevEap
        }

        $stderrText = ""
        if (Test-Path -LiteralPath $stderrFile) {
            $stderrText = (Get-Content -LiteralPath $stderrFile -Raw -ErrorAction SilentlyContinue)
            Remove-Item -LiteralPath $stderrFile -Force -ErrorAction SilentlyContinue
        }

        if ($code -eq 0 -and (Test-IsZipFile $OutFile)) { return }
        $errors.Add("curl exit=$code stderr=$stderrText")
        if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue }
    }

    # 3) Invoke-WebRequest fallback
    try {
        Write-Host "    method: Invoke-WebRequest"
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 0
        if (Test-IsZipFile $OutFile) { return }
        $errors.Add("Invoke-WebRequest finished but file is not a zip")
    }
    catch {
        $errors.Add("Invoke-WebRequest: $($_.Exception.Message)")
        if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue }
    }

    $detail = ($errors -join " | ")
    throw "Download failed for '$Url' -> '$OutFile'. Attempts: $detail"
}

function Test-InstalledTree([string]$DestPath) {
    # Papers only has files_papers.csv. Treating every tree as exploitdb made
    # install.ps1 -Papers delete and re-download that folder every run.
    foreach ($name in @("files_exploits.csv", "files_shellcodes.csv", "files_papers.csv", ".git")) {
        if (Test-Path -LiteralPath (Join-Path $DestPath $name)) {
            return $true
        }
    }
    return $false
}

function Install-RepoTree {
    param(
        [string]$DestPath,
        [string]$GitUrl,
        [string[]]$ZipUrls,
        [string]$Label,
        [string]$GitExe
    )

    if (Test-InstalledTree $DestPath) {
        if (Test-Path -LiteralPath (Join-Path $DestPath ".git")) {
            Write-Host "    Already cloned: $DestPath (run searchsploit -u to update)"
        }
        else {
            Write-Host "    Already present: $DestPath"
        }
        return
    }

    # Never try to create a drive root (e.g. "C:\") — New-Item rejects it.
    $parent = Split-Path -Parent $DestPath
    if ($parent -and $parent -notmatch '^[A-Za-z]:\\?$') {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }

    if (Test-Path -LiteralPath $DestPath) {
        $existing = @(Get-ChildItem -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue)
        if ($existing.Count -gt 0) {
            throw "Refusing to overwrite non-empty path '$DestPath'. It is not an Exploit-DB or papers tree."
        }
    }

    $useGit = (-not $PreferZip) -and $GitExe
    if ($useGit) {
        Write-Host "    Cloning $Label via git (depth 1)..."
        & $GitExe clone --depth 1 $GitUrl $DestPath
        if ($LASTEXITCODE -ne 0) { throw "git clone failed for $Label (exit $LASTEXITCODE)" }
        return
    }

    Write-Host "    Fetching $Label via zip (git not required)..."
    $tmpRoot = Join-Path $env:TEMP ("searchsploit-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null
    try {
        $zipPath = Join-Path $tmpRoot "repo.zip"
        $lastError = $null
        foreach ($url in $ZipUrls) {
            try {
                Download-File -Url $url -OutFile $zipPath
                $lastError = $null
                break
            }
            catch {
                $lastError = $_
                Write-Host "    [!] $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
        if ($lastError) { throw $lastError }

        Expand-Archive -Path $zipPath -DestinationPath $tmpRoot -Force
        $extracted = Get-ChildItem -Path $tmpRoot -Directory | Select-Object -First 1
        if (-not $extracted) { throw "Zip extract produced no folder for $Label" }
        if (Test-Path -LiteralPath $DestPath) {
            $children = @(Get-ChildItem -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue)
            if ($children.Count -gt 0) {
                throw "Refusing to overwrite non-empty path '$DestPath'. It is not an Exploit-DB or papers tree."
            }
            Remove-Item -LiteralPath $DestPath -Force
        }
        Move-Item -LiteralPath $extracted.FullName -Destination $DestPath
    }
    finally {
        Remove-Item -Recurse -Force -LiteralPath $tmpRoot -ErrorAction SilentlyContinue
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
    Write-Host "==> Fetching Exploit-DB (about ~70MB zip, or git shallow clone)" -ForegroundColor Cyan
    $tryWinget = $InstallGit -or (-not $PreferZip)
    $git = Ensure-Git -TryWinget:$tryWinget
    if ($git) {
        Write-Host "    git: $git"
    }
    else {
        Write-Host "    git not found — using zip/BITS download instead"
    }

    Install-RepoTree -DestPath $ExploitDbPath -GitUrl $ExploitDbGit -ZipUrls $ExploitDbZips -Label "exploitdb" -GitExe $git
    if ($Papers) {
        Install-RepoTree -DestPath $PapersPath -GitUrl $PapersGit -ZipUrls $PapersZips -Label "exploitdb-papers" -GitExe $git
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
