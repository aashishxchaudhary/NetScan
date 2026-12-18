# NetScan - one-step setup for Windows (PowerShell 5.1 or newer).
#
#   setup.bat                 (easiest: double-click it)
#   .\setup.ps1 -Yes          no questions, install everything that is missing
#
# It will: find/install Python 3.8+, create a virtual environment (.venv),
# install the Python dependency, install nmap, and run a self-test.
# Safe to run again at any time.
param(
    [switch]$Yes,       # do not ask questions
    [switch]$NoNmap,    # do not check / install nmap
    [switch]$Dev,       # also install pytest
    [switch]$Recreate   # delete and rebuild .venv
)

$ErrorActionPreference = 'Continue'   # native-command failures are checked with $LASTEXITCODE
Set-Location -Path $PSScriptRoot

function Say($m)  { Write-Host "[*] $m" -ForegroundColor Magenta }
function Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Die($m)  { Write-Host "[x] $m" -ForegroundColor Red; exit 1 }

function Confirm-Step($q) {
    if ($Yes) { return $true }
    $a = Read-Host "    $q [Y/n]"
    return ($a -eq '' -or $a -match '^[Yy]')
}

# After winget installs something, the current window does not know the new PATH yet.
function Update-SessionPath {
    $m = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $u = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$m;$u"
}

function Test-Winget { return [bool](Get-Command winget -ErrorAction SilentlyContinue) }

Write-Host ""
Write-Host "  NetScan setup" -ForegroundColor Magenta
Write-Host ""

# ------------------------------------------------------------- Python ---
$script:PyExe = $null
$script:PyArgs = @()

function Find-Python {
    $candidates = @(
        @{ Exe = 'py';      Args = @('-3') },
        @{ Exe = 'python';  Args = @() },
        @{ Exe = 'python3'; Args = @() }
    )
    foreach ($c in $candidates) {
        if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) { continue }
        try {
            # The Microsoft Store "python.exe" stub fails here, which is what we want.
            $out = & $c.Exe @($c.Args) -c "import sys; print(sys.version_info >= (3, 8))" 2>$null
            if ("$out".Trim() -eq 'True') {
                $script:PyExe = $c.Exe
                $script:PyArgs = $c.Args
                return $true
            }
        } catch { }
    }
    return $false
}

if (Find-Python) {
    $v = & $script:PyExe @($script:PyArgs) --version 2>&1
    Ok "Python found: $v"
} else {
    Warn "Python 3.8 or newer was not found."
    if ((Test-Winget) -and (Confirm-Step "Install Python 3.12 now with winget?")) {
        winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
        Update-SessionPath
    }
    if (-not (Find-Python)) {
        Die ("Python 3.8+ is required. Download it from https://www.python.org/downloads/ " +
             "(tick 'Add python.exe to PATH' in the installer), then run setup.bat again.")
    }
    Ok "Python ready"
}

# --------------------------------------------------------------- venv ---
if ($Recreate -and (Test-Path .venv)) {
    Say "Removing old virtual environment (-Recreate)"
    Remove-Item -Recurse -Force .venv
}

$venvPy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$venvOk = $false
if (Test-Path $venvPy) {
    try { & $venvPy -c "pass" 2>$null; $venvOk = ($LASTEXITCODE -eq 0) } catch { $venvOk = $false }
}
if ($venvOk) {
    Ok "Virtual environment already exists (.venv) - reusing it"
} else {
    Say "Creating virtual environment in .venv ..."
    if (Test-Path .venv) { Remove-Item -Recurse -Force .venv }
    & $script:PyExe @($script:PyArgs) -m venv .venv
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $venvPy)) { Die "Could not create the virtual environment." }
    Ok "Virtual environment created"
}

# ------------------------------------------------------- dependencies ---
Say "Installing Python packages ..."
& $venvPy -m pip install --disable-pip-version-check -q --upgrade pip 2>$null
$req = if ($Dev) { 'requirements-dev.txt' } else { 'requirements.txt' }
& $venvPy -m pip install --disable-pip-version-check -q -r $req
if ($LASTEXITCODE -ne 0) { Die "pip could not install the packages. Check your internet connection and run setup again." }
& $venvPy -c "import nmap" 2>$null
if ($LASTEXITCODE -ne 0) { Die "python-nmap did not install correctly." }
Ok "python-nmap installed"

# --------------------------------------------------------------- nmap ---
function Find-Nmap {
    if (Get-Command nmap -ErrorAction SilentlyContinue) { return $true }
    foreach ($p in @("$env:ProgramFiles\Nmap", "${env:ProgramFiles(x86)}\Nmap")) {
        if (Test-Path (Join-Path $p 'nmap.exe')) {
            $env:Path = "$env:Path;$p"   # this window only; python-nmap also looks here by itself
            return $true
        }
    }
    return $false
}

$nmapOk = $false
if ($NoNmap) {
    Warn "Skipping nmap check (-NoNmap). Real scans will not work until nmap is installed."
} elseif (Find-Nmap) {
    $nv = (& nmap --version 2>$null | Select-Object -First 1)
    Ok "nmap found: $nv"
    $nmapOk = $true
} else {
    Warn "nmap is not installed (NetScan needs it for real scans)."
    if ((Test-Winget) -and (Confirm-Step "Install nmap now with winget? (its installer may also ask to install Npcap - say yes)")) {
        winget install -e --id Insecure.Nmap --accept-source-agreements --accept-package-agreements
        Update-SessionPath
        if (Find-Nmap) { Ok "nmap installed"; $nmapOk = $true }
        else { Warn "nmap install did not finish. Get it from https://nmap.org/download and tick 'add to PATH'." }
    } else {
        Warn "Install it yourself from https://nmap.org/download (keep the Npcap option ticked)."
    }
}

# ---------------------------------------------------------- self-test ---
Say "Running self-test ..."
$env:PYTHONUTF8 = '1'
& $venvPy netscan.py --demo --no-banner --no-color *> $null
if ($LASTEXITCODE -ne 0) { Die "Self-test failed. Run:  .venv\Scripts\python.exe netscan.py --demo   to see the error." }
Ok "Self-test passed"

# -------------------------------------------------------------- done ---
Write-Host ""
Write-Host "  All set!" -ForegroundColor Magenta
Write-Host ""
Write-Host "  Try the demo (no network touched):   run.bat --demo"
Write-Host "  Scan your own network:               run.bat"
Write-Host "  Also show MAC addresses:             open the terminal as Administrator, then run.bat"
Write-Host "  See all options:                     run.bat --help"
if (-not $nmapOk -and -not $NoNmap) {
    Write-Host ""
    Write-Host "  Note: demo mode works now, but install nmap before scanning for real." -ForegroundColor Yellow
}
Write-Host ""
