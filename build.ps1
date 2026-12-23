#Requires -Version 5.1
<#
.SYNOPSIS
  Build PangolinNewtInstaller.exe reproducibly.

.DESCRIPTION
  Creates (or reuses) a Python 3.11 virtual environment, installs PyInstaller
  and Pillow, regenerates the icon and version resource, then produces a
  single-file console exe in dist\.

  No UPX, no obfuscation, no encryption: those are what make an unsigned exe
  look like malware to Windows Defender. The exe carries a real version
  resource and manifest instead.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\build.ps1
#>
[CmdletBinding()]
param(
    [string]$Python = "",
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Resolve-Python {
    if ($Python) { return $Python }

    $uv = Get-Command uv -ErrorAction SilentlyContinue
    if ($uv) { return $uv.Source }

    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) { return 'py -3.11' }

    $python = Get-Command python -ErrorAction SilentlyContinue
    if ($python) { return 'python' }

    throw "No Python found. Install Python 3.11 or pass -Python <path>."
}

$pythonCmd = Resolve-Python
$venv = Join-Path $root '.venv-build'
$venvPython = Join-Path $venv 'Scripts\python.exe'

if ($Clean -and (Test-Path $venv)) {
    Remove-Item $venv -Recurse -Force
}

if (-not (Test-Path $venvPython)) {
    Write-Host "Creating build environment..." -ForegroundColor Cyan
    if ($pythonCmd -like '*uv.exe') {
        & $pythonCmd venv --python 3.11 $venv
    }
    else {
        $parts = $pythonCmd -split ' '
        $exe = $parts[0]
        $args = @()
        if ($parts.Count -gt 1) { $args = $parts[1..($parts.Count - 1)] }
        & $exe @args -m venv $venv
    }
}

Write-Host "Installing build tools..." -ForegroundColor Cyan
if ($pythonCmd -like '*uv.exe') {
    & $pythonCmd pip install --python $venvPython --quiet pyinstaller pillow
}
else {
    & $venvPython -m ensurepip --upgrade | Out-Null
    & $venvPython -m pip install --disable-pip-version-check --quiet --upgrade pip
    & $venvPython -m pip install --disable-pip-version-check --quiet pyinstaller pillow
}

Write-Host "Generating icon..." -ForegroundColor Cyan
& $venvPython tools\make_icon.py

Write-Host "Building the exe..." -ForegroundColor Cyan
$buildConfig = if (Test-Path 'local\build_config.json') { 'local\build_config.json' } else { 'src\build_config.json' }
Write-Host "Build config: $buildConfig" -ForegroundColor DarkGray
& $venvPython -m PyInstaller `
    --noconfirm --clean --onefile --console --noupx `
    --name PangolinNewtInstaller `
    --icon assets\app.ico `
    --version-file version_info.txt `
    --add-data "$buildConfig;." `
    --distpath dist --workpath build `
    src\pangolin_newt_installer.py

$exe = Join-Path $root 'dist\PangolinNewtInstaller.exe'
if (-not (Test-Path $exe)) { throw "Build finished but $exe is missing." }

$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLower()
$size = [Math]::Round((Get-Item -LiteralPath $exe).Length / 1MB, 1)
Write-Host ""
Write-Host "Built: $exe" -ForegroundColor Green
Write-Host "Size : $size MB"
Write-Host "SHA256: $hash"
Write-Host ""
Write-Host "Smoke test:" -ForegroundColor Cyan
& $exe --version
