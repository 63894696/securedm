# Pack SecureDM Win: portable tree + zip + NSIS installer
# Usage: powershell -NoProfile -File deploy\pack-securedm-portable.ps1
# Output: dist\securedm-win\  + dist\securedm-win.zip + dist\securedm-setup-win.exe
# Goal: install Setup → Desktop/Start Menu 「Mixin」 → chat (no system Python)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $Root "securedm_web.py"))) {
    $Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
}
$Out = Join-Path $Root "dist\securedm-win"
$Cache = Join-Path $Root "dist\cache"
$ExeSrc = Join-Path $Root "securedm-shell\src-tauri\target\release\securedm-shell.exe"
$IcoSrc = Join-Path $Root "securedm-shell\src-tauri\icons\icon.ico"
$LibsSrc = $env:SIMPLEX_LIBS_DIR
$SimplexChatSrc = $env:SIMPLEX_CHAT_SRC
$PyEmbedZip = Join-Path $Cache "python-3.12.9-embed-amd64.zip"
$GetPip = Join-Path $Cache "get-pip.py"

function Stop-LockedShell {
    Get-Process securedm-shell -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

if (-not (Test-Path $ExeSrc)) {
    throw "Missing release exe. Build first: cd securedm-shell\src-tauri; cargo build --release"
}
if (-not (Test-Path $LibsSrc)) {
    throw "Missing SimpleX libs: $LibsSrc (set SIMPLEX_LIBS_DIR)"
}
if (-not (Test-Path $SimplexChatSrc)) {
    throw "Missing simplex_chat sources: $SimplexChatSrc (set SIMPLEX_CHAT_SRC to the simplex-chat-python src/simplex_chat directory)"
}

New-Item -ItemType Directory -Force -Path $Cache | Out-Null
if (-not (Test-Path $PyEmbedZip)) {
    Write-Host "Downloading embeddable Python..."
    & curl.exe -L --retry 3 -o $PyEmbedZip "https://www.python.org/ftp/python/3.12.9/python-3.12.9-embed-amd64.zip"
    if (-not (Test-Path $PyEmbedZip)) { throw "Failed to download embeddable Python" }
}
if (-not (Test-Path $GetPip)) {
    & curl.exe -L --retry 3 -o $GetPip "https://bootstrap.pypa.io/get-pip.py"
}

Stop-LockedShell
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Out "icons") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Out "libs") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Out "vendor") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Out "runtime\python") | Out-Null

Copy-Item $ExeSrc (Join-Path $Out "securedm-shell.exe")
if (Test-Path $IcoSrc) { Copy-Item $IcoSrc (Join-Path $Out "icons\icon.ico") }

$pyFiles = @(
    "securedm_web.py",
    "securedm_i18n_pack.py",
    "securedm_collab_bus.py",
    "securedm_local_collab.py",
    "chatroom_client.py",
    "ws_signal_server.py",
    "chatroom_relay.py",
    "relay_tokens.py",
    "relay_ratelimit.py",
    "voice_billing.py",
    "simplex_tools.py",
    "simplex_files.py",
    "simplex_integrity.py",
    "simplex_a2h.py",
    "simplex_totp.py",
    "simplex_runtime.py"
)
foreach ($f in $pyFiles) {
    $src = Join-Path $Root $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $Out $f) }
    else { Write-Warning "skip missing $f" }
}

# 默认编排卡 Pack（P1）
$packsSrc = Join-Path $Root "packs"
if (Test-Path $packsSrc) {
    Copy-Item -Recurse -Force $packsSrc (Join-Path $Out "packs")
}

# SimpleX FFI libs
Copy-Item (Join-Path $LibsSrc "*") (Join-Path $Out "libs") -Force

# Vendor simplex_chat (exclude __pycache__)
$vendorDst = Join-Path $Out "vendor\simplex_chat"
New-Item -ItemType Directory -Force -Path $vendorDst | Out-Null
Copy-Item -Path (Join-Path $SimplexChatSrc "*") -Destination $vendorDst -Recurse -Force
$vendorPyCache = Join-Path $vendorDst "__pycache__"
if (Test-Path -LiteralPath $vendorPyCache) {
    Remove-Item -LiteralPath $vendorPyCache -Recurse -Force -ErrorAction SilentlyContinue
}

# Embeddable Python
$PyDir = Join-Path $Out "runtime\python"
Expand-Archive -Path $PyEmbedZip -DestinationPath $PyDir -Force
# Enable site / import path
$pth = Get-ChildItem $PyDir -Filter "python*._pth" | Select-Object -First 1
if ($pth) {
    $lines = @(
        "python312.zip",
        ".",
        "..\..\vendor",
        "..\..",
        "Lib\site-packages",
        "import site"
    )
    Set-Content -Path $pth.FullName -Value ($lines -join "`r`n") -Encoding ASCII
}

# get-pip + websockets into embed
$pyExe = Join-Path $PyDir "python.exe"
if (-not (Test-Path $pyExe)) { throw "embed python.exe missing" }
& $pyExe $GetPip --no-warn-script-location
if ($LASTEXITCODE -ne 0) { throw "get-pip failed" }
# websockets + tzdata (Windows embed has no IANA TZ DB; voice_billing needs Asia/Shanghai)
# cryptography: simplex_integrity Ed25519 — 缺则 securedm_web 顶层 import 直接崩，pythonw 静默 → 18801 永不监听
# embed Python 的 pip 默认会装到 Roaming\Python；必须 --target 打进包内 site-packages
$SitePkgs = Join-Path $PyDir "Lib\site-packages"
New-Item -ItemType Directory -Force -Path $SitePkgs | Out-Null
$env:PYTHONNOUSERSITE = "1"
# websocket-client：群 oneshot / 席位自动回帖用同步 WS；websockets：chatroom 异步中继
& $pyExe -m pip install --no-warn-script-location --upgrade --target $SitePkgs websockets websocket-client tzdata cryptography
if ($LASTEXITCODE -ne 0) { throw "pip install websockets/websocket-client/tzdata/cryptography failed" }

# sqlcipher3: chat-history password (api_db_set_password -> SQLCipher migration).
# 它只在设口令时才 import；PyPI 上只有 sdist(编译需 SQLCipher + C 工具链)，
# 所以从预编译好的 cp312-win_amd64 site-packages 复制 —— 不打包则便携包设口令直接 ModuleNotFoundError。
$SqlcipherDst = Join-Path $SitePkgs "sqlcipher3"
if (-not (Test-Path (Join-Path $SqlcipherDst "__init__.py"))) {
    $cand = $env:SECUREDM_SQLCIPHER3_DIR
    if ($cand) {
        $src = Join-Path $cand "sqlcipher3"
        if (-not (Test-Path $src)) { $src = $cand }
        if (Test-Path (Join-Path $src "__init__.py")) {
            Copy-Item $src $SitePkgs -Recurse -Force
        }
    }
    if (-not (Test-Path (Join-Path $SqlcipherDst "__init__.py"))) {
        Write-Warning "sqlcipher3 not bundled: set SECUREDM_SQLCIPHER3_DIR to a site-packages dir containing sqlcipher3 (cp312-win_amd64). Chat-history password will fail in this package."
    }
}
$sqlcipherPyCache = Join-Path $SqlcipherDst "__pycache__"
if (Test-Path -LiteralPath $sqlcipherPyCache) {
    Remove-Item -LiteralPath $sqlcipherPyCache -Recurse -Force -ErrorAction SilentlyContinue
}

# Smoke: import chain（-s 禁用户 site，避免本机 Roaming\Python 假绿）
$env:SIMPLEX_LIBS_DIR = (Join-Path $Out "libs")
$env:PYTHONPATH = ((Join-Path $Out "vendor") + ";" + $Out)
& $pyExe -s -c @"
import sys
sys.path[:0] = [r'$Out\vendor', r'$Out']
import websockets
import websocket
from zoneinfo import ZoneInfo
ZoneInfo('Asia/Shanghai')
import cryptography
import sqlcipher3
from sqlcipher3 import dbapi2 as sqlcipher_dbapi
import simplex_chat
import simplex_integrity
assert 'Roaming' not in (cryptography.__file__ or ''), cryptography.__file__
assert 'Roaming' not in (sqlcipher3.__file__ or ''), sqlcipher3.__file__
print('imports_ok', websockets.__version__, 'websocket_client', websocket.__version__, 'tzdata_ok', 'cryptography_ok', cryptography.__version__, 'sqlcipher_ok', sqlcipher_dbapi.sqlite_version)
"@
if ($LASTEXITCODE -ne 0) { throw "portable import smoke failed" }

# Docs
$docs = @(
    @{ Src = "deploy\mixin-open-api.md"; Dst = "docs\open-api.md" }
)
foreach ($d in $docs) {
    $src = Join-Path $Root $d.Src
    if (Test-Path $src) {
        $dst = Join-Path $Out $d.Dst
        New-Item -ItemType Directory -Path (Split-Path $dst) -Force | Out-Null
        Copy-Item $src $dst
    }
}

$startCmd = @'
@echo off
REM SecureDM portable client - double click to start, no console, X = tray
setlocal EnableExtensions
cd /d "%~dp0"

set "SECUREDM_ROOT=%~dp0"
if "%SECUREDM_ROOT:~-1%"=="\" set "SECUREDM_ROOT=%SECUREDM_ROOT:~0,-1%"

set "SECUREDM_PYTHON=%SECUREDM_ROOT%\runtime\python\pythonw.exe"
if not exist "%SECUREDM_PYTHON%" set "SECUREDM_PYTHON=%SECUREDM_ROOT%\runtime\python\python.exe"
set "SIMPLEX_LIBS_DIR=%SECUREDM_ROOT%\libs"
set "PYTHONPATH=%SECUREDM_ROOT%\vendor;%SECUREDM_ROOT%"
set "PATH=%SECUREDM_ROOT%\libs;%SECUREDM_ROOT%\runtime\python;%PATH%"
set "PYTHONNOUSERSITE=1"

REM Data dir (multi-instance): default is the old shared aureon folder, so an
REM existing install keeps its data. To run a second instance, copy this file to
REM start-b.cmd and set SECUREDM_INSTANCE + SECUREDM_DATA_DIR before the vars
REM below; every state/config file then follows that folder. Each variable can
REM also be overridden on its own (if not defined ...).
if not defined SECUREDM_INSTANCE set "SECUREDM_INSTANCE=mixin-client"
if not defined SECUREDM_DATA_DIR set "SECUREDM_DATA_DIR=%USERPROFILE%\.local\share\aureon"

set DM_HOST=127.0.0.1
set DM_PORT=18801
set DM_IDENTITY=mixin
set WS_SIGNAL_HOST=127.0.0.1
set WS_SIGNAL_PORT=18810
REM Remote chat/voice signaling goes through the public relay. Local 18810/18811
REM still run as fallback, but the UI connects to the public host.
set WS_SIGNAL_PUBLIC_HOST=wss://signal.dreamproject.qzz.io/ws
set SECUREDM_BASE=http://127.0.0.1:18801
set SECUREDM_HOSTED=0
set SECUREDM_ALLOW_FILES=1
set SECUREDM_MAX_UPLOAD_BYTES=10485760
set SECUREDM_KILL_BACKEND=0
set CHATROOM_HOST=127.0.0.1
set CHATROOM_PORT=18811
set CHATROOM_PUBLIC_HOST=wss://signal.dreamproject.qzz.io/chat
set CHATROOM_MAX_MEMBERS=30
set CHATROOM_MAX_HISTORY=500
if not defined CHATROOM_STATE set "CHATROOM_STATE=%SECUREDM_DATA_DIR%\chatroom_state_%SECUREDM_INSTANCE%.json"
set VOICE_BILLING_ENABLED=1
set VOICE_TRIAL_MINUTES=120
set VOICE_BILLING_TICK_SEC=60
if not defined VOICE_BILLING_PATH set "VOICE_BILLING_PATH=%SECUREDM_DATA_DIR%\voice_billing.json"
if not defined VOICE_BILLING_AUDIT set "VOICE_BILLING_AUDIT=%SECUREDM_DATA_DIR%\voice_billing_audit.jsonl"
set VOICE_REDEEM_REMOTE_URL=https://www.babelspan.com/voice-pay
set VOICE_CAMPAIGN_END=2026-12-31
if not defined DM_DB_PREFIX set "DM_DB_PREFIX=%SECUREDM_DATA_DIR%\securedm-db\%SECUREDM_INSTANCE%"
if not defined TOKEN_FILE set "TOKEN_FILE=%SECUREDM_DATA_DIR%\l4_token"
if not defined SECUREDM_TOKEN_FILE set "SECUREDM_TOKEN_FILE=%SECUREDM_DATA_DIR%\l4_token"

REM State/config files (same env-first rule as the Python side; unset falls back
REM to the shared aureon folder, so multi-instance must point them elsewhere).
if not defined SECUREDM_OPEN_API_FILE set "SECUREDM_OPEN_API_FILE=%SECUREDM_DATA_DIR%\securedm_open_api.json"
if not defined SECUREDM_NOTIFY_FILE set "SECUREDM_NOTIFY_FILE=%SECUREDM_DATA_DIR%\securedm_notify.json"
if not defined SECUREDM_NETWORK_FILE set "SECUREDM_NETWORK_FILE=%SECUREDM_DATA_DIR%\securedm_network.json"
if not defined SECUREDM_PREFS_FILE set "SECUREDM_PREFS_FILE=%SECUREDM_DATA_DIR%\securedm_prefs.json"
if not defined SECUREDM_GROUP_AGENT_KEY_FILE set "SECUREDM_GROUP_AGENT_KEY_FILE=%SECUREDM_DATA_DIR%\securedm_group_agent.key"
if not defined SECUREDM_SEATS_FILE set "SECUREDM_SEATS_FILE=%SECUREDM_DATA_DIR%\securedm_seats.json"
if not defined SECUREDM_SEAT_SECRETS_FILE set "SECUREDM_SEAT_SECRETS_FILE=%SECUREDM_DATA_DIR%\securedm_seat_secrets.json"
if not defined SECUREDM_ROOM_POLICY_FILE set "SECUREDM_ROOM_POLICY_FILE=%SECUREDM_DATA_DIR%\securedm_room_policy.json"
if not defined SECUREDM_TASKS_FILE set "SECUREDM_TASKS_FILE=%SECUREDM_DATA_DIR%\securedm_tasks.json"
if not defined SECUREDM_PACK_EXPORTS_DIR set "SECUREDM_PACK_EXPORTS_DIR=%SECUREDM_DATA_DIR%\pack_exports"
if not defined SECUREDM_INTEGRITY_TRUST_FILE set "SECUREDM_INTEGRITY_TRUST_FILE=%SECUREDM_DATA_DIR%\simplex\integrity_trust.json"

set "EXE=%~dp0securedm-shell.exe"
if not exist "%EXE%" (
  echo Missing securedm-shell.exe
  pause
  exit /b 1
)
if not exist "%SECUREDM_PYTHON%" (
  echo Missing embedded Python under runtime\python
  pause
  exit /b 1
)

start "" "%EXE%"
endlocal
exit /b 0
'@
# ASCII + explicit CRLF: cmd misparses LF-only batch files, and non-ASCII text
# becomes '?' under ASCII encoding (a mangled REM line broke the launcher once).
[IO.File]::WriteAllText(
    (Join-Path $Out "start.cmd"),
    ($startCmd -replace "`r?`n", "`r`n"),
    [Text.Encoding]::ASCII
)

$Version = "0.1.0"
$tauriConf = Join-Path $Root "securedm-shell\src-tauri\tauri.conf.json"
if (Test-Path $tauriConf) {
    $m = Select-String -Path $tauriConf -Pattern '"version"\s*:\s*"([^"]+)"' | Select-Object -First 1
    if ($m) { $Version = $m.Matches[0].Groups[1].Value }
}
Set-Content -Encoding ASCII -Path (Join-Path $Out "VERSION.txt") -Value $Version

@'
密信 SecureDM（Windows）
========================

推荐：运行 securedm-setup-win.exe 安装后，从桌面或开始菜单点「密信」图标。

便携用法（高级）
----------------
1. 解压到任意目录（勿只在压缩包里打开）
2. 双击 securedm-shell.exe 或 start.cmd
3. 首次会自动生成本机访问令牌与干净聊天库

本包已内嵌
----------
- 桌面壳 securedm-shell.exe（托盘 / 原生选文件）
- Python 3.12 embed + websockets + tzdata（无需系统 Python）
- SimpleX libsimplex 等 libs
- simplex_chat Python 绑定

数据位置（本机，不含在安装包内）
--------------------------------
%USERPROFILE%\.local\share\aureon\securedm-db\mixin-client\
%USERPROFILE%\.local\share\aureon\l4_token
（聊天历史 / 语音账本 / 席位 / 任务 / 信任根等同在 %USERPROFILE%\.local\share\aureon\）

多实例（高级）
--------------
第二个实例：复制 start.cmd 为 start-b.cmd，在文件开头先设
  set "SECUREDM_INSTANCE=mixin-b"
  set "SECUREDM_DATA_DIR=%USERPROFILE%\.local\share\aureon\instances\mixin-b"
再运行。start.cmd 里所有状态/配置文件都跟着这两个变量走；
不设则仍用上面的共享目录（老数据原地不动）。

托盘
----
点窗口 X = 隐藏到托盘（后端继续收信）
托盘左键 = 打开窗口；右键「退出」= 结束

说明
----
网站 https://dm.babelspan.com/ 只提供下载与充值，不存你的会话。
群语音中继/信令可走公网服务；私信 E2E 密钥在本机。
'@ | Set-Content -Encoding UTF8 -Path (Join-Path $Out "README.txt")

# Assert: package must not ship user DB / tokens
$dirty = @()
$dirty += Get-ChildItem $Out -Recurse -Include *.db,*.db-wal,*.db-shm,l4_token,chatroom_state*.json -File -ErrorAction SilentlyContinue
if ($dirty.Count -gt 0) {
    throw ("Package contains user data files (refuse ship): " + (($dirty | ForEach-Object { $_.FullName }) -join "; "))
}

$Zip = Join-Path $Root "dist\securedm-win.zip"
if (Test-Path -LiteralPath $Zip) { Remove-Item -LiteralPath $Zip -Force }
# 必须用 Windows 自带 bsdtar：PATH 里的 Git Bash tar 是 GNU tar，会把 "D:\\..."
# 当成远程主机（tar: Cannot connect to D: resolve failed），zip 静默缺包。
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

# NSIS installer (desktop + Start Menu shortcut → securedm-shell.exe)
$Nsis = "C:\Program Files (x86)\NSIS\makensis.exe"
$SetupOut = Join-Path $Root "dist\securedm-setup-win.exe"
$Nsi = Join-Path $Root "deploy\securedm-setup.nsi"
if (-not (Test-Path $Nsis)) { throw "makensis not found: $Nsis" }
if (-not (Test-Path $Nsi)) { throw "missing $Nsi" }
& $Nsis /V2 "/DVERSION=$Version" "/DOUT_DIR=$Out" "/DSETUP_OUT=$SetupOut" $Nsi
if ($LASTEXITCODE -ne 0) { throw "NSIS build failed" }
if (-not (Test-Path $SetupOut)) { throw "Setup exe missing after NSIS" }

$size = [math]::Round((Get-Item $Zip).Length / 1MB, 1)
$ssize = [math]::Round((Get-Item $SetupOut).Length / 1MB, 1)
Write-Host "OK: $Out"
Write-Host "OK: $Zip ($size MB)"
Write-Host "OK: $SetupOut ($ssize MB) v$Version"
Get-ChildItem $Out | Format-Table Name, Length -AutoSize
