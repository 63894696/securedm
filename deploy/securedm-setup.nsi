; SecureDM / Mixin Windows installer (ASCII script; Unicode UI via MUI languages)
; Build: makensis /DVERSION=0.1.0 /DOUT_DIR=...\dist\securedm-win /DSETUP_OUT=...\securedm-setup-win.exe securedm-setup.nsi

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef OUT_DIR
  !error "OUT_DIR must be set (portable tree path)"
!endif
!ifndef SETUP_OUT
  !define SETUP_OUT "securedm-setup-win.exe"
!endif

!define PRODUCT_NAME "Mixin"
!define PRODUCT_NAME_CN "密信 SecureDM"
!define PUBLISHER "Babelspan"
!define APP_EXE "securedm-shell.exe"
!define REG_KEY "Software\Babelspan\Mixin"

Unicode true
SetCompressor /SOLID lzma
Name "${PRODUCT_NAME_CN}"
OutFile "${SETUP_OUT}"
InstallDir "$LOCALAPPDATA\Programs\Mixin"
RequestExecutionLevel user
ShowInstDetails show
ShowUnInstDetails show

!include "MUI2.nsh"
!include "nsDialogs.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "${OUT_DIR}\icons\icon.ico"
!define MUI_UNICON "${OUT_DIR}\icons\icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\start.cmd"
!define MUI_FINISHPAGE_RUN_TEXT "立即启动密信"
!define MUI_FINISHPAGE_TEXT "安装完成。桌面和开始菜单已创建「${PRODUCT_NAME}」图标，双击即可使用（无需系统 Python）。"
!define MUI_WELCOMEPAGE_TITLE "安装 ${PRODUCT_NAME_CN} ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "本程序将把密信客户端（含内置运行环境与全部依赖）安装到此电脑。$\r$\n$\r$\n装好后从桌面或开始菜单点「${PRODUCT_NAME}」即可使用；聊天记录与密钥保存在本机用户目录。"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=0 "ProductName" "${PRODUCT_NAME_CN}"
VIAddVersionKey /LANG=0 "FileDescription" "${PRODUCT_NAME_CN}"
VIAddVersionKey /LANG=0 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "CompanyName" "${PUBLISHER}"

Section "Install"
  ; Upgrade: stop a running instance so files are not locked (no-op if not running)
  nsExec::ExecToLog 'taskkill /IM ${APP_EXE} /F'
  Pop $0

  SetOutPath "$INSTDIR"
  File /r "${OUT_DIR}\*.*"

  CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
  ; Launch via start.cmd so public chat/ws hosts are injected
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk" "$INSTDIR\start.cmd" "" "$INSTDIR\icons\icon.ico" 0
  CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortCut "$DESKTOP\${PRODUCT_NAME}.lnk" "$INSTDIR\start.cmd" "" "$INSTDIR\icons\icon.ico" 0

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${REG_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${REG_KEY}" "Version" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "DisplayName" "${PRODUCT_NAME_CN} ${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "DisplayIcon" "$INSTDIR\icons\icon.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'taskkill /IM ${APP_EXE} /F'
  Pop $0

  Delete "$DESKTOP\${PRODUCT_NAME}.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
  Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall.lnk"
  RMDir "$SMPROGRAMS\${PRODUCT_NAME}"

  ; Remove app files only; user chat DB under aureon is kept
  RMDir /r "$INSTDIR"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
  DeleteRegKey HKCU "${REG_KEY}"
SectionEnd
