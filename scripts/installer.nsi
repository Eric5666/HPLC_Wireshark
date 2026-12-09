; BPLC STA Monitor 安装器(NSIS 3.x)
; 特性:关闭运行中的程序 → 覆盖安装 → 开始菜单/桌面快捷方式 → 卸载器 → 界面语言跟随系统(中/英文)
; 用法:makensis /DVERSION=1.0.1 /DSRC=release\app installer.nsi
;       产物 BPLC_STA_Monitor_Setup_v<VERSION>.exe
;
; [修正] 来源分支 fix/nsis-installer-lang-select 的逻辑:
;   1) System::Call 返回值落在 $0，原脚本误读 $R0(未赋值恒 0)，改为 IntOp $R1 $0 & 1023;
;   2) 语言口径改为「中文系统 → 简体中文，其余(英/法/德/日…) → 英文」。

!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "1.0.1"
!endif
!ifndef SRC
  !define SRC "..\release"
!endif

Name "BPLC STA Monitor v${VERSION}"
OutFile "..\dist\BPLC_STA_Monitor_Setup_v${VERSION}.exe"
; per-user 安装:无需管理员,UAC 不打扰,静默升级(/S)可全自动
InstallDir "$LOCALAPPDATA\Programs\BPLC_STA_Monitor"
InstallDirRegKey HKCU "Software\BPLC_STA_Monitor" "InstallDir"
RequestExecutionLevel user
Unicode true
SetCompressor /SOLID lzma
CRCCheck on
XPStyle on

!define MUI_ICON "..\icons\app.ico"
!define MUI_UNICON "..\icons\app.ico"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

; 自定义文字按语言两套:语言选定后自动取对应文字
LangString SEC_MAIN_NAME ${LANG_SIMPCHINESE} "主程序"
LangString SEC_MAIN_NAME ${LANG_ENGLISH} "Main Program"
LangString UNINSTALL_SHORTCUT ${LANG_SIMPCHINESE} "卸载"
LangString UNINSTALL_SHORTCUT ${LANG_ENGLISH} "Uninstall"
; [补充] 卸载段名也本地化(原分支 Section "Uninstall" 写死英文,中文卸载页会露英文)
LangString UNINST_SECTION_NAME ${LANG_SIMPCHINESE} "卸载"
LangString UNINST_SECTION_NAME ${LANG_ENGLISH} "Uninstall"

; 按系统界面语言选安装语言:中文系统用简体中文,其余(英/法/德/日…)用英文;不弹选择框
!macro SET_LANG_FROM_SYSTEM
  System::Call 'kernel32::GetUserDefaultUILanguage() i .r0'
  IntOp $R1 $0 & 1023
  ${If} $R1 == 4
    StrCpy $LANGUAGE ${LANG_SIMPCHINESE}
  ${Else}
    StrCpy $LANGUAGE ${LANG_ENGLISH}
  ${EndIf}
!macroend

; 卸载运行中的程序(先尝试优雅退出;失败强制结束)
Function .onInit
  ; 默认跟随系统语言:中文系统用简体中文,其余(英/法/德/日…)用英文;不弹选择框
  !insertmacro SET_LANG_FROM_SYSTEM
  nsExec::ExecToStack 'tasklist /FI "IMAGENAME eq BPLC_STA_Monitor.exe" /NH'
  Pop $0
  Pop $1
  ${If} $1 != ""
    nsExec::Exec 'taskkill /IM BPLC_STA_Monitor.exe /F'
    Sleep 500
  ${EndIf}
FunctionEnd

Section "$(SEC_MAIN_NAME)" SEC_MAIN
  SetOutPath "$INSTDIR"
  ; 升级时先清理旧版可能遗留的文件(.o/.obj 等编译产物与旧 DLL 一律不带入)
  ; 注意:绝不能删 "$INSTDIR\plugins" —— 那是插件包总目录,用户从市场安装的
  ; 插件须跨升级保留(加载时按 ABI 过滤,不兼容的自然拒绝,不崩溃)。
  RMDir /r "$INSTDIR\platforms"
  RMDir /r "$INSTDIR\styles"
  RMDir /r "$INSTDIR\tls"
  RMDir /r "$INSTDIR\iconengines"
  RMDir /r "$INSTDIR\imageformats"
  ; 用户自己的 config.ini 与示范模板都【不入包】: 配置文件由程序首次启动时
  ; 自动生成(带中文注释的完整模板), 升级时用户已有配置原样保留。
  File /r /x "*.o" /x "*.obj" /x "*.res" /x "*.cpp" /x "*.h" /x "mocinclude.opt" /x "object_script*" /x "Makefile*" /x ".qmake.stash" /x "*.pdf" /x "*.pcap" /x "*.pcapng" /x "*.bin" /x "*.ini" /x "*.example" /x "*.log" /x "*.dmp" /x "*.txt" /x "gen_*.py" /x "DESIGN.md" /x "test_2026" "${SRC}\*.*"
  File /oname=docs\BPLC_STA_Monitor使用说明书.pdf "${SRC}\docs\BPLC_STA_Monitor使用说明书.pdf"
  File /oname=docs\BPLC_STA_Monitor_User_Manual_EN.pdf "${SRC}\docs\BPLC_STA_Monitor_User_Manual_EN.pdf"
  File /oname=wireshark_support_plugins\Wireshark插件使用说明.pdf "${SRC}\wireshark_support_plugins\Wireshark插件使用说明.pdf"
  File /oname=wireshark_support_plugins\Wireshark_Plugin_Manual_EN.pdf "${SRC}\wireshark_support_plugins\Wireshark_Plugin_Manual_EN.pdf"
  WriteRegStr HKCU "Software\BPLC_STA_Monitor" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\BPLC_STA_Monitor" \
    "DisplayName" "BPLC STA Monitor"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\BPLC_STA_Monitor" \
    "DisplayIcon" "$INSTDIR\BPLC_STA_Monitor.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\BPLC_STA_Monitor" \
    "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\BPLC_STA_Monitor" \
    "Publisher" "aron566"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\BPLC_STA_Monitor" \
    "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateDirectory "$SMPROGRAMS\BPLC STA Monitor"
  CreateShortcut "$SMPROGRAMS\BPLC STA Monitor\BPLC STA Monitor.lnk" \
    "$INSTDIR\BPLC_STA_Monitor.exe" "" "$INSTDIR\BPLC_STA_Monitor.exe" 0
  CreateShortcut "$SMPROGRAMS\BPLC STA Monitor\$(UNINSTALL_SHORTCUT).lnk" \
    "$INSTDIR\uninstall.exe"
  CreateShortcut "$DESKTOP\BPLC STA Monitor.lnk" \
    "$INSTDIR\BPLC_STA_Monitor.exe" "" "$INSTDIR\BPLC_STA_Monitor.exe" 0
SectionEnd

Function un.onInit
  ; 卸载向导同样默认跟随系统语言
  !insertmacro SET_LANG_FROM_SYSTEM
FunctionEnd

Section "$(UNINST_SECTION_NAME)"
  nsExec::Exec 'taskkill /IM BPLC_STA_Monitor.exe /F'
  Sleep 300
  Delete "$DESKTOP\BPLC STA Monitor.lnk"
  RMDir /r "$SMPROGRAMS\BPLC STA Monitor"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\BPLC_STA_Monitor"
  DeleteRegKey HKCU "Software\BPLC_STA_Monitor"
SectionEnd