# Pack 密信 SecureDM from the working installed tree + newest repo modules.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File deploy\pack-securedm-from-install.ps1
# Output: dist\securedm-win\  + dist\securedm-win.zip + dist\securedm-setup-win.exe
#
# Why stage from the installed tree: it is already a proven dependency set
# (Python 3.12 embed + cryptography/websockets/tzdata + libsimplex + simplex_chat).
# The repo .py modules are then overlaid so the package carries the newest code.

param(
    [string]$Source = (Join-Path $env:LOCALAPPDATA "Programs\Mixin"),
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Repo "dist\securedm-win"
$Zip = Join-Path $Repo "dist\securedm-win.zip"
$SetupOut = Join-Path $Repo "dist\securedm-setup-win.exe"
$SetupTmp = "$SetupOut.tmp"
$Nsi = Join-Path $Repo "deploy\securedm-setup.nsi"
$Nsis = "C:\Program Files (x86)\NSIS\makensis.exe"

if (-not (Test-Path (Join-Path $Source "securedm-shell.exe"))) {
    throw "Source install not found or incomplete: $Source"
}

# Modules the app imports at runtime (securedm_web lazily imports seat_presets / lead_loop).
$Modules = @(
    "securedm_web.py",
    "securedm_i18n_pack.py",
    "securedm_collab_bus.py",
    "securedm_local_collab.py",
    "securedm_lead_loop.py",
    "securedm_seat_presets.py",
    "chatroom_client.py",
    "chatroom_relay.py",
    "ws_signal_server.py",
    "voice_billing.py",
    "simplex_tools.py",
    "simplex_files.py",
    "simplex_integrity.py",
    "simplex_a2h.py",
    "simplex_totp.py",
    "simplex_runtime.py"
)
foreach ($m in $Modules) {
    if (-not (Test-Path (Join-Path $Repo $m))) { throw "missing repo module: $m" }
}

Write-Host "== staging from $Source"
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Copy-Item -Path (Join-Path $Source "*") -Destination $Out -Recurse -Force

# Drop build junk / previous uninstaller
Get-ChildItem $Out -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem $Out -Recurse -File -Include *.pyc, *.pyo -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $Out "Uninstall.exe") -Force -ErrorAction SilentlyContinue

# Never ship local user data
$dirty = @(Get-ChildItem $Out -Recurse -File -Include *.db, *.db-wal, *.db-shm, l4_token, chatroom_state*.json, *.log -ErrorAction SilentlyContinue)
if ($dirty.Count -gt 0) {
    throw ("staged tree contains user data: " + (($dirty | ForEach-Object { $_.FullName }) -join "; "))
}

Write-Host "== overlay newest modules"
foreach ($m in $Modules) { Copy-Item (Join-Path $Repo $m) (Join-Path $Out $m) -Force }

# Docs: canonical open-api from deploy source
if (Test-Path (Join-Path $Repo "deploy\mixin-open-api.md")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Out "docs") | Out-Null
    Copy-Item (Join-Path $Repo "deploy\mixin-open-api.md") (Join-Path $Out "docs\open-api.md") -Force
}

if (-not (Test-Path (Join-Path $Out "start.cmd"))) { throw "start.cmd missing in staged tree" }

$Required = @(
    "securedm-shell.exe",
    "start.cmd",
    "icons\icon.ico",
    "runtime\python\python.exe",
    "runtime\python\pythonw.exe",
    "runtime\python\python312._pth",
    "runtime\python\Lib\site-packages\cryptography",
    "runtime\python\Lib\site-packages\websockets",
    "runtime\python\Lib\site-packages\websocket",
    "runtime\python\Lib\site-packages\tzdata",
    "libs\libsimplex.dll",
    "libs\libcrypto-3-x64.dll",
    "vendor\simplex_chat\__init__.py",
    "vendor\websocket\__init__.py",
    "packs\default-kazike-v0\pack.json"
)
foreach ($r in $Required) {
    if (-not (Test-Path (Join-Path $Out $r))) { throw "staged tree missing required path: $r" }
}

Write-Host "== smoke test with staged embedded python"
$py = Join-Path $Out "runtime\python\python.exe"
$env:PYTHONNOUSERSITE = "1"
# Keep bytecode out of the shipped tree (compile/import caches go to temp)
$env:PYTHONPYCACHEPREFIX = Join-Path $env:TEMP "securedm-pycache"
$env:SIMPLEX_LIBS_DIR = (Join-Path $Out "libs")
$env:PYTHONPATH = ((Join-Path $Out "vendor") + ";" + $Out)

# 1) every shipped module compiles
$mods = ($Modules | ForEach-Object { Join-Path $Out $_ })
& $py -s -m py_compile @mods
if ($LASTEXITCODE -ne 0) { throw "py_compile failed on staged modules" }

# 2) third-party deps import, 3) every shipped module resolves (no execution)
$smoke = @"
import importlib.util, sys, os
root = r'$Out'
sys.path[:0] = [os.path.join(root, 'vendor'), root]
import websockets, websocket, cryptography
from zoneinfo import ZoneInfo
ZoneInfo('Asia/Shanghai')
import simplex_chat, simplex_integrity
mods = '''$($Modules -join ' ')'''
for m in mods.split():
    name = m[:-3]
    if importlib.util.find_spec(name) is None:
        raise SystemExit('unresolvable module: ' + name)
print('smoke_ok', websockets.__version__, 'websocket', websocket.__version__, 'cryptography', cryptography.__version__)
"@
& $py -s -c $smoke
if ($LASTEXITCODE -ne 0) { throw "staged import smoke failed" }

# Drop any bytecode cache the smoke run produced, then confirm tree is clean
Get-ChildItem $Out -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem $Out -Recurse -File -Include *.pyc, *.pyo -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
$leftover = @(Get-ChildItem $Out -Recurse -File -Include *.pyc, *.pyo -ErrorAction SilentlyContinue)
if ($leftover.Count -gt 0) { throw "bytecode still staged: $($leftover.Count) files" }

if (-not $Version) {
    $vf = Join-Path $Out "VERSION.txt"
    if (Test-Path $vf) { $Version = (Get-Content $vf -Raw).Trim() }
    if (-not $Version) { $Version = "0.1.0" }
}
Set-Content -Encoding ASCII -Path (Join-Path $Out "VERSION.txt") -Value $Version

Write-Host "== zip"
if (Test-Path $Zip) { Remove-Item -Force $Zip }
# Windows bsdtar only (Git Bash tar cannot handle C:\ paths); else Compress-Archive
$tar = Join-Path $env:SystemRoot "System32\tar.exe"
if (Test-Path $tar) {
    Push-Location (Split-Path $Out)
    & $tar -a -c -f $Zip (Split-Path $Out -Leaf)
    $tarExit = $LASTEXITCODE
    Pop-Location
    if ($tarExit -ne 0 -or -not (Test-Path $Zip)) { throw "zip failed (tar exit $tarExit)" }
} else {
    Compress-Archive -Path $Out -DestinationPath $Zip -Force
    if (-not (Test-Path $Zip)) { throw "zip failed" }
}

Write-Host "== NSIS installer"
if (-not (Test-Path $Nsis)) { throw "makensis not found: $Nsis" }
if (Test-Path $SetupTmp) { Remove-Item -Force $SetupTmp }
& $Nsis /V2 "/DVERSION=$Version" "/DOUT_DIR=$Out" "/DSETUP_OUT=$SetupTmp" $Nsi
if ($LASTEXITCODE -ne 0) { throw "NSIS build failed" }
if (-not (Test-Path $SetupTmp)) { throw "setup exe missing after NSIS" }
Move-Item -Force $SetupTmp $SetupOut

$ssize = [math]::Round((Get-Item $SetupOut).Length / 1MB, 1)
$zsize = [math]::Round((Get-Item $Zip).Length / 1MB, 1)
$tsize = [math]::Round((Get-ChildItem $Out -Recurse -File | Measure-Object Length -Sum).Sum / 1MB, 1)
Write-Host "OK: $Out ($tsize MB)"
Write-Host "OK: $Zip ($zsize MB)"
Write-Host "OK: $SetupOut ($ssize MB) v$Version"
