# B1：Windows 常驻 collab peer（登录时启动 / 立即跑一次）。
# 用法（管理员 PowerShell 更稳）：
#   .\deploy\install-securedm-remote-peer.ps1 -Base http://100.x.x.x:18891 -Token $env:L4_TOKEN
# 卸载：
#   .\deploy\install-securedm-remote-peer.ps1 -Uninstall
param(
  [string]$Base = $env:SECUREDM_HUB_BASE,
  [string]$Token = $(if ($env:SECUREDM_PEER_TOKEN) { $env:SECUREDM_PEER_TOKEN } else { $env:L4_TOKEN }),
  [string]$Seat = $(if ($env:SECUREDM_PEER_SEAT) { $env:SECUREDM_PEER_SEAT } else { "worker-glm" }),
  [string]$Room = $(if ($env:SECUREDM_PEER_ROOM) { $env:SECUREDM_PEER_ROOM } else { "ops" }),
  [string]$Python = "",
  [switch]$Live,
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "SecureDM-RemotePeer"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$PeerPy = Join-Path $Root "e2e\securedm_remote_peer.py"
$StateDir = Join-Path $env:LOCALAPPDATA "SecureDM\peer"
$EnvFile = Join-Path $StateDir "peer.env.cmd"
$LogFile = Join-Path $StateDir "peer.jsonl"
$Wrapper = Join-Path $StateDir "run-peer.cmd"

if ($Uninstall) {
  schtasks /Delete /TN $TaskName /F 2>$null | Out-Null
  Write-Host "removed scheduled task $TaskName"
  exit 0
}

if (-not $Base -or -not $Token) {
  throw "need -Base and -Token (or SECUREDM_HUB_BASE + L4_TOKEN)"
}
if (-not (Test-Path $PeerPy)) { throw "missing $PeerPy" }

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
if (-not $Python) {
  $Python = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
  if (-not $Python) { $Python = (Get-Command py -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source) }
  if (-not $Python) { throw "python not on PATH" }
}

$liveFlag = if ($Live) { "--live" } else { "" }
@"
@echo off
set SECUREDM_HUB_BASE=$Base
set L4_TOKEN=$Token
set SECUREDM_PEER_SEAT=$Seat
set SECUREDM_PEER_ROOM=$Room
set SECUREDM_PEER_LOG=$LogFile
"$Python" "$PeerPy" --daemon $liveFlag
"@ | Set-Content -Encoding ASCII -Path $Wrapper

# 环境旁路文件（人工调试用）
@"
set SECUREDM_HUB_BASE=$Base
set L4_TOKEN=$Token
set SECUREDM_PEER_SEAT=$Seat
set SECUREDM_PEER_ROOM=$Room
"@ | Set-Content -Encoding ASCII -Path $EnvFile

schtasks /Delete /TN $TaskName /F 2>$null | Out-Null
schtasks /Create /TN $TaskName /SC ONLOGON /RL LIMITED /TR "`"$Wrapper`"" /F | Out-Null
schtasks /Run /TN $TaskName | Out-Null
Write-Host "installed $TaskName → $Base seat=$Seat"
Write-Host "wrapper=$Wrapper log=$LogFile"
