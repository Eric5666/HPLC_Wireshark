; BPLC STA Monitor 安装器(NSIS 3.x)
; 特性:关闭运行中的程序 → 覆盖安装 → 开始菜单/桌面快捷方式 → 卸载器 → 界面语言跟随系统(中/英文)
; 用法:makensis /DVERSION=1.0.1 /DSRC=..\release installer.nsi
;       (SRC 相对路径以本 .nsi 所在目录为基;产物 BPLC_STA_Monitor_Setup_v<VERSION>.exe)
;
; [修正] 来源分支 fix/nsis-installer-lang-select 的逻辑:
;   1) System::Call 返回值落在 $0，原脚本误读 $R0(未赋值恒 0)，改为 IntOp $R1 $0 & 1023;
; 中文系统(含繁体 zh-TW/zh-HK/zh-MO)一律简体中文,其余(英/法/德/日…) → 英文
; [口径] 主语言 ID = GetUserDefaultUILanguage() & 0x3FF,==4 即中文族(简繁主 ID 同为 4)

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "StrFunc.nsh"
${StrStr}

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
; 安装向导左下角显示产品名,不用默认的安装器品牌字样
BrandingText "BPLC STA Monitor"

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
; 说明: 主语言 ID==4 覆盖全部中文 locale(zh-CN 0x0804/zh-SG 0x1004/zh-TW 0x0404/
; zh-HK 0x0c04/zh-MO 0x1404),即繁体用户也会看到简体 —— 这是本安装器的既定口径

; 停本产品全部进程:主程序退出后 MCP 小工具/插件宿主/崩溃转储进程仍持有
; Qt 库文件,只杀主程序升级覆盖/卸载删除会报文件占用。MCP 小工具可独立
; 运行(主程序不在时也在),故无条件停。必须按路径过滤:只停可执行文件
; 位于 $INSTDIR 下的本产品四个进程——crashpad_handler.exe 是通用进程名,
; 按名全系统 taskkill 会误杀其他应用自带的同名进程,装在别处的另一份
; 本产品也不应被停。实现:把 PowerShell 脚本写到 $PLUGINSDIR 再 -File
; 执行,$INSTDIR 经环境变量传入。旧写法用 Get-Process 的 Path:32 位
; 安装器拉起的 32 位 PowerShell 读不到 64 位进程的 Path(为 null 被过滤),
; CI 实测一个进程都没停。改 WMI 跨位数取 ExecutablePath,路径斜杠归一化。
; 脚本用 Get-CimInstance 按 ExecutablePath 前缀 + 进程名双重过滤,并把
; 目录与命中数打到安装日志(nsExec::ExecToLog),失效时能从日志定位
; (环境变量没传到时 dir 为空,一眼可见)。杀完等片刻让句柄释放再
; 覆盖/删除。
!macro KILL_PRODUCT_PROCESSES
  Push $0
  InitPluginsDir
  System::Call 'kernel32::SetEnvironmentVariable(t "HPLC_INSTDIR", t "$INSTDIR") i .r0'
  FileOpen $0 "$PLUGINSDIR\kill_product_processes.ps1" w
  FileWrite $0 "$$dir = $$env:HPLC_INSTDIR$\r$\n"
  FileWrite $0 "if (-not $$dir) { Write-Host 'KILL_PRODUCT_PROCESSES dir empty, skip'; exit 0 }$\r$\n"
  FileWrite $0 "$$dir = $$dir.Replace('/', '\').TrimEnd('\')$\r$\n"
  FileWrite $0 "$$names = @('BPLC_STA_Monitor.exe','hplc_mcp_server.exe','bplc-plugin-host.exe','crashpad_handler.exe')$\r$\n"
  FileWrite $0 "$$procs = @(Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.Replace('/', '\').StartsWith($$dir + '\', [System.StringComparison]::OrdinalIgnoreCase) -and $$names -contains $$_.Name })$\r$\n"
  FileWrite $0 "Write-Host ('KILL_PRODUCT_PROCESSES dir=' + $$dir + ' matched=' + $$procs.Count)$\r$\n"
  FileWrite $0 "$$procs | ForEach-Object { Write-Host ('  stop ' + $$_.Name + ' pid=' + $$_.ProcessId + ' path=' + $$_.ExecutablePath); Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }$\r$\n"
  FileClose $0
  nsExec::ExecToLog `powershell -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\kill_product_processes.ps1"`
  Pop $0 ; nsExec 退出码
  Pop $0 ; 恢复调用前 $0
  Sleep 800
!macroend

Function .onInit
  ; 默认跟随系统语言:中文系统用简体中文,其余(英/法/德/日…)用英文;不弹选择框
  !insertmacro SET_LANG_FROM_SYSTEM
  ; 不在此杀进程:用户在向导里点取消时不应已把正在服务的 MCP 小工具停掉;
  ; 杀进程挪到主 Section 真正覆盖文件之前
FunctionEnd

Section "$(SEC_MAIN_NAME)" SEC_MAIN
  ; 已确认安装才停进程(取消向导不误停),且在删旧目录/覆盖文件之前
  !insertmacro KILL_PRODUCT_PROCESSES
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
  ; 下面的 /x "*.ini" 是防泄漏的第二道闸(File /r 递归匹配, *.ini 也会被 *.* 命中)。
  ; 清旧版残留 DLL(升级时旧 DLL 可能多余;先删后写保证新包干净)
  ; 注意: "${SRC}\*.*" 这类通配对**非 ASCII 文件名会漏项** —— 实测中文名 PDF
  ; (BPLC_STA_Monitor使用说明书.pdf / Wireshark插件使用说明.pdf)根本没进包,
  ; 中文用户装完看不到中文使用手册。故这里 /x "*.pdf" 排除通配, 再显式列出 4 份。
  ; 本脚本为 UTF-8 with BOM, NSIS 3 Unicode 模式支持中文路径。
  ; 注意: /x 只过滤上面那条通配 File; NSIS 按**文件名**匹配, 所以 *.ini 挡不住
  ; "config.ini.example" 这种以 .example 结尾的文件 ⇒ 另加 /x "*.example"。
  ; 同样地, 运行期日志/崩溃转储(debug.log / BPLC_STA_Monitor.log / *.dmp)也一律挡掉
  ; ⇒ 即便有人跳过 package.sh 的清理直接跑 NSIS, 这些也不会进包(第二道闸)。
  ; 另注: NSIS 的 File 指令**不支持 "source destination" 双参数**(第二个参数会被当 source),
  ; 且省略 destination 时 destination = source 的**文件名**(不含目录) —— 会把 PDF 装到安装根目录。
  ; 故用 /oname=<目标路径> 单文件形式(注意 /oname 后的值**不能加引号**, 否则引号会被当名字的一部分)。
  ; 纵深防御: 打包脚本已按**白名单**只拷 12 个分发件 + 2 份 PDF(见 scripts/package.sh / package_ci.sh),
  ; 但万一有人把拷贝逻辑改回 cp -r 整目录, 这里的 /x 是最后一道闸 —— 开发期回归样本与调试产物
  ; (pcap/bin/txt/生成器/DESIGN.md/test_2026)绝不能进安装包。
  ; (NSIS 安装器自身的 $PLUGINSDIR/ 资源不在 ${SRC} 下, 不会被这里影响)
  File /r /x "*.o" /x "*.obj" /x "*.res" /x "*.cpp" /x "*.h" /x "mocinclude.opt" /x "object_script*" /x "Makefile*" /x ".qmake.stash" /x "*.pdf" /x "*.pcap" /x "*.pcapng" /x "*.bin" /x "*.ini" /x "*.example" /x "*.log" /x "*.dmp" /x "*.txt" /x "gen_*.py" /x "DESIGN.md" /x "test_2026" "${SRC}\*.*"
  File /oname=docs\BPLC_STA_Monitor使用说明书.pdf "${SRC}\docs\BPLC_STA_Monitor使用说明书.pdf"
  File /oname=docs\BPLC_STA_Monitor_User_Manual_EN.pdf "${SRC}\docs\BPLC_STA_Monitor_User_Manual_EN.pdf"
  File /oname=wireshark_support_plugins\Wireshark插件使用说明.pdf "${SRC}\wireshark_support_plugins\Wireshark插件使用说明.pdf"
  File /oname=wireshark_support_plugins\Wireshark_Plugin_Manual_EN.pdf "${SRC}\wireshark_support_plugins\Wireshark_Plugin_Manual_EN.pdf"
  ; 插件 SDK(sdk/):上面的通配 File 排除 *.h/*.cpp(防开发产物入包),
  ; SDK 的 plugin_api 头与 native 示例源码须显式列出,否则装完只有
  ; .proto/文档/脚本示例、native 开发件缺失(.proto/.md/.json/.js/.lua/
  ; .pro 不在排除表,已随通配入包)。package_ci.sh/package.sh 经
  ; scripts/package_sdk.sh 生成 release/sdk,缺失时 makensis 直接失败。
  SetOutPath "$INSTDIR\sdk\plugin_api"
  File "${SRC}\sdk\plugin_api\*.h"
  SetOutPath "$INSTDIR\sdk\examples\echo_parser"
  File "${SRC}\sdk\examples\echo_parser\*.cpp"
  SetOutPath "$INSTDIR\sdk\examples\cpp_coverage"
  File "${SRC}\sdk\examples\cpp_coverage\*.cpp"
  SetOutPath "$INSTDIR"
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
  ; 卸载快捷方式固定英文名 Uninstall.lnk:不随安装语言变化,避免中英两机升级后残留两个;
  ; 兼容旧版:先删历史中文"卸载.lnk"(本分支早期版本创建过)
  Delete "$SMPROGRAMS\BPLC STA Monitor\卸载.lnk"
  CreateShortcut "$SMPROGRAMS\BPLC STA Monitor\Uninstall.lnk" \
    "$INSTDIR\uninstall.exe"
  CreateShortcut "$DESKTOP\BPLC STA Monitor.lnk" \
    "$INSTDIR\BPLC_STA_Monitor.exe" "" "$INSTDIR\BPLC_STA_Monitor.exe" 0
SectionEnd

Function un.onInit
  ; 卸载向导同样默认跟随系统语言
  !insertmacro SET_LANG_FROM_SYSTEM
FunctionEnd

Section "un.Uninstall"
  !insertmacro KILL_PRODUCT_PROCESSES
  Delete "$DESKTOP\BPLC STA Monitor.lnk"
  RMDir /r "$SMPROGRAMS\BPLC STA Monitor"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\BPLC_STA_Monitor"
  DeleteRegKey HKCU "Software\BPLC_STA_Monitor"
SectionEnd
