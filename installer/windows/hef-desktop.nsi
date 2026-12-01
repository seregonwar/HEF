; HEF Desktop Runtime & File Association Installer (Windows 10/11 x64)
; Per-user install (no UAC elevation required) into %LOCALAPPDATA%\HEF.
; Registers .hef and .self file icons, double-click native execution, and
; right-click "Inspect HEF Container" context menu.
;
; Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only

Unicode true
!include "MUI2.nsh"
!include "WinMessages.nsh"

!ifndef HEF_VERSION
  !define HEF_VERSION "0.2.0"
!endif
!ifndef HEF_STAGE_DIR
  !define HEF_STAGE_DIR "."
!endif
!ifndef HEF_OUT_FILE
  !define HEF_OUT_FILE "HEF-Desktop-${HEF_VERSION}-windows-x64-setup.exe"
!endif

Name "HEF Desktop Runtime ${HEF_VERSION}"
OutFile "${HEF_OUT_FILE}"
InstallDir "$LOCALAPPDATA\HEF"
InstallDirRegKey HKCU "Software\Seregon\HEF" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ABORTWARNING
!define MUI_ICON "${HEF_STAGE_DIR}\hef.ico"
!define MUI_UNICON "${HEF_STAGE_DIR}\hef.ico"
!define MUI_WELCOMEPAGE_TITLE "HEF Desktop Runtime ${HEF_VERSION}"
!define MUI_WELCOMEPAGE_TEXT "This installs the HEF Desktop Runtime (hef-launcher), CLI toolchain (hef), and native Windows Explorer associations so you can double-click .hef and .self executables directly like any native .exe.$\r$\n$\r$\nAlso includes the portable GUI sample (hef-showcase.hef)."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchShowcase
!define MUI_FINISHPAGE_RUN_TEXT "Launch HEF Portable Showcase (hef-showcase.hef) now"

Function LaunchShowcase
  Exec '"$INSTDIR\hef-launcher.exe" "$INSTDIR\samples\hef-showcase.hef"'
FunctionEnd

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

; ---- Add/Remove user PATH helper using PowerShell-free registry append ----
Section "HEF Desktop Runtime & .hef Associations (Required)" SecCore
  SectionIn RO

  SetOutPath "$INSTDIR"
  File "${HEF_STAGE_DIR}\hef-launcher.exe"
  File "${HEF_STAGE_DIR}\hef.exe"
  File "${HEF_STAGE_DIR}\hef.ico"

  SetOutPath "$INSTDIR\samples"
  File "${HEF_STAGE_DIR}\hef-showcase.hef"

  ; Persist install directory
  WriteRegStr HKCU "Software\Seregon\HEF" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Seregon\HEF" "Version" "${HEF_VERSION}"

  ; Register .hef extension & ProgID (per-user HKCU\Software\Classes)
  WriteRegStr HKCU "Software\Classes\.hef" "" "HEF.Executable"
  WriteRegStr HKCU "Software\Classes\.hef" "Content Type" "application/x-hef-executable"
  WriteRegStr HKCU "Software\Classes\.hef" "PerceivedType" "application"

  WriteRegStr HKCU "Software\Classes\HEF.Executable" "" "HEF Portable Executable"
  WriteRegStr HKCU "Software\Classes\HEF.Executable\DefaultIcon" "" "$INSTDIR\hef.ico,0"
  WriteRegStr HKCU "Software\Classes\HEF.Executable\shell" "" "open"
  WriteRegStr HKCU "Software\Classes\HEF.Executable\shell\open" "" "Run with HEF"
  WriteRegStr HKCU "Software\Classes\HEF.Executable\shell\open\command" "" '"$INSTDIR\hef-launcher.exe" "%1"'
  WriteRegStr HKCU "Software\Classes\HEF.Executable\shell\inspect" "" "Inspect HEF Container"
  WriteRegStr HKCU "Software\Classes\HEF.Executable\shell\inspect" "Icon" "$INSTDIR\hef.ico,0"
  WriteRegStr HKCU "Software\Classes\HEF.Executable\shell\inspect\command" "" '"$INSTDIR\hef-launcher.exe" --inspect "%1"'

  ; Register .self wrapped HEF extension & ProgID
  WriteRegStr HKCU "Software\Classes\.self" "" "HEF.SelfExecutable"
  WriteRegStr HKCU "Software\Classes\.self" "Content Type" "application/x-hef-self"
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable" "" "HEF Self-Wrapped Executable"
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable\DefaultIcon" "" "$INSTDIR\hef.ico,0"
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable\shell" "" "open"
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable\shell\open" "" "Run with HEF"
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable\shell\open\command" "" '"$INSTDIR\hef-launcher.exe" "%1"'
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable\shell\inspect" "" "Inspect HEF Container"
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable\shell\inspect" "Icon" "$INSTDIR\hef.ico,0"
  WriteRegStr HKCU "Software\Classes\HEF.SelfExecutable\shell\inspect\command" "" '"$INSTDIR\hef-launcher.exe" --inspect "%1"'

  ; Register Application entry for Windows "Open With" dialog
  WriteRegStr HKCU "Software\Classes\Applications\hef-launcher.exe" "FriendlyAppName" "HEF Desktop Runtime"
  WriteRegStr HKCU "Software\Classes\Applications\hef-launcher.exe\DefaultIcon" "" "$INSTDIR\hef.ico,0"
  WriteRegStr HKCU "Software\Classes\Applications\hef-launcher.exe\shell\open\command" "" '"$INSTDIR\hef-launcher.exe" "%1"'
  WriteRegStr HKCU "Software\Classes\Applications\hef-launcher.exe\SupportedTypes" ".hef" ""
  WriteRegStr HKCU "Software\Classes\Applications\hef-launcher.exe\SupportedTypes" ".self" ""

  ; Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\HEF"
  CreateShortcut "$SMPROGRAMS\HEF\HEF Portable Showcase.lnk" "$INSTDIR\samples\hef-showcase.hef" "" "$INSTDIR\hef.ico" 0
  CreateShortcut "$SMPROGRAMS\HEF\Open HEF File.lnk" "$INSTDIR\hef-launcher.exe" "" "$INSTDIR\hef.ico" 0
  CreateShortcut "$SMPROGRAMS\HEF\Uninstall HEF Desktop Runtime.lnk" "$INSTDIR\Uninstall.exe"

  ; Uninstaller & Add/Remove Programs registration
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "DisplayName" "HEF Desktop Runtime ${HEF_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "DisplayVersion" "${HEF_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "Publisher" "Seregon"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "DisplayIcon" "$INSTDIR\hef.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop" "NoRepair" 1

  ; Notify Windows Shell immediately so .hef icons update without restart
  System::Call 'shell32.dll::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
SectionEnd

Section "Copy hef-showcase.hef to Desktop (ready to double-click)" SecDesktopSample
  CopyFiles /SILENT "$INSTDIR\samples\hef-showcase.hef" "$DESKTOP\hef-showcase.hef"
  System::Call 'shell32.dll::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
SectionEnd

Section "Add HEF CLI (hef.exe) to User PATH" SecPath
  ReadRegStr $0 HKCU "Environment" "Path"
  StrCmp $0 "" path_empty
  StrCpy $1 "$0"
  ; Append only if not already present (simple substring check via StrStr-free NSIS loop)
  Push $0
  Push "$INSTDIR"
  Call StrContains
  Pop $2
  StrCmp $2 "" 0 path_done
  WriteRegExpandStr HKCU "Environment" "Path" "$0;$INSTDIR"
  Goto path_broadcast
path_empty:
  WriteRegExpandStr HKCU "Environment" "Path" "$INSTDIR"
path_broadcast:
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
path_done:
SectionEnd

; Minimal substring search helper (stack: haystack, needle -> result "" if not found)
Function StrContains
  Exch $R1 ; needle
  Exch
  Exch $R2 ; haystack
  Push $R3
  Push $R4
  Push $R5
  StrLen $R3 $R1
  StrCpy $R4 0
loop:
  StrCpy $R5 $R2 $R3 $R4
  StrCmp $R5 $R1 found
  StrCmp $R5 "" notfound
  IntOp $R4 $R4 + 1
  Goto loop
found:
  StrCpy $R1 $R5
  Goto done
notfound:
  StrCpy $R1 ""
done:
  Pop $R5
  Pop $R4
  Pop $R3
  Pop $R2
  Exch $R1
FunctionEnd

Section "Uninstall"
  Delete "$DESKTOP\hef-showcase.hef"
  Delete "$SMPROGRAMS\HEF\HEF Portable Showcase.lnk"
  Delete "$SMPROGRAMS\HEF\Open HEF File.lnk"
  Delete "$SMPROGRAMS\HEF\Uninstall HEF Desktop Runtime.lnk"
  RMDir "$SMPROGRAMS\HEF"

  Delete "$INSTDIR\samples\hef-showcase.hef"
  RMDir "$INSTDIR\samples"
  Delete "$INSTDIR\hef-launcher.exe"
  Delete "$INSTDIR\hef.exe"
  Delete "$INSTDIR\hef.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\cache"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "Software\Classes\.hef"
  DeleteRegKey HKCU "Software\Classes\.self"
  DeleteRegKey HKCU "Software\Classes\HEF.Executable"
  DeleteRegKey HKCU "Software\Classes\HEF.SelfExecutable"
  DeleteRegKey HKCU "Software\Classes\Applications\hef-launcher.exe"
  DeleteRegKey HKCU "Software\Seregon\HEF"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\HEFDesktop"

  System::Call 'shell32.dll::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
SectionEnd
