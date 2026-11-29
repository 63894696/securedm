@echo off
REM SecureDM 启动模板：按需修改下面的变量，或复制成自己的 .cmd 后本地保管。
REM 只启动本机 Web 服务；群聊中继 / 语音信令请按 README 另行启动。
setlocal EnableExtensions

REM libsimplex 所在目录（含 libsimplex.dll/.so）
if not defined SIMPLEX_LIBS_DIR set "SIMPLEX_LIBS_DIR="

REM 本机监听：默认只回环。手机经 LAN 访问时才改为 0.0.0.0
if not defined DM_HOST set "DM_HOST=127.0.0.1"
if not defined DM_PORT set "DM_PORT=18801"
if not defined DM_IDENTITY set "DM_IDENTITY=win-dm"
if not defined DM_DB_PREFIX set "DM_DB_PREFIX=%~dp0data\win"

REM 访问令牌（可选）。不设置时本机接口不做令牌校验。
if not defined TOKEN_FILE set "TOKEN_FILE=%USERPROFILE%\.local\share\aureon\l4_token"

REM 自建服务器（可选）
REM set "SECUREDM_SMP_SERVER=smp://your-smp.example.com"
REM set "SECUREDM_XFTP_SERVER=xftp://your-xftp.example.com"

cd /d "%~dp0"

netstat -ano | findstr ":%DM_PORT% " | findstr LISTENING >nul
if errorlevel 1 (
  start "" /B pythonw "%~dp0securedm_web.py" %DM_PORT% %DM_IDENTITY% "%DM_DB_PREFIX%"
  timeout /t 2 /nobreak >nul
)

set "TOKEN="
if exist "%TOKEN_FILE%" set /p TOKEN=<"%TOKEN_FILE%"

if defined TOKEN (
  set "UI=http://127.0.0.1:%DM_PORT%/?token=%TOKEN%"
) else (
  set "UI=http://127.0.0.1:%DM_PORT%/"
)

echo SecureDM ready: %UI%
start "" "%UI%"
endlocal
