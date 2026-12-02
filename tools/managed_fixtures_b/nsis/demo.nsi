; NSIS fixture installer (docs/MANAGED.md 3.9), built by tools/gen_managed_fixtures_b.ps1 with makensis 2.46 / 3.11.
; Defines passed on the command line:
;   COMP=zlib|bzip2|lzma   SOLID (optional)   UNI (optional, NSIS 3 only: Unicode installer)
;   OUTFILE  PAYLOAD (x86 exe)  FILESDIR (readme.txt, config.ini)  PLUGDIR (holds pgplug.dll for this charset)
; Expected members and actions: demo.files.txt next to each fixture. Never run by the tests.

!ifdef UNI
Unicode true
!endif

!ifdef SOLID
SetCompressor /SOLID /FINAL ${COMP}
!else
SetCompressor /FINAL ${COMP}
!endif

!addplugindir "${PLUGDIR}"

Name "Peregrine NSIS fixture"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES\PeregrineFixture"
InstallDirRegKey HKCU "Software\PeregrineFixture" "InstallDir"
RequestExecutionLevel user
ShowInstDetails show

InstType "Full"
InstType "Minimal"

Page license
Page components
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

LicenseData "${FILESDIR}\readme.txt"

Var Counter

Section "Core files" SecCore
  SectionIn 1 2 RO
  SetOutPath "$INSTDIR"
  File "/oname=app.exe" "${PAYLOAD}"
  File "${FILESDIR}\readme.txt"
  SetOutPath "$INSTDIR\data"
  File "${FILESDIR}\config.ini"
  WriteRegStr HKCU "Software\PeregrineFixture" "InstallDir" "$INSTDIR"
  WriteRegDWORD HKCU "Software\PeregrineFixture" "Version" 0x00010203
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\PeregrineFixture" "DisplayName" "Peregrine NSIS fixture"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\PeregrineFixture" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteINIStr "$INSTDIR\data\config.ini" "runtime" "installed_by" "nsis"
  WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

Section "Shortcuts" SecShortcuts
  SectionIn 1
  CreateDirectory "$SMPROGRAMS\PeregrineFixture"
  CreateShortCut "$SMPROGRAMS\PeregrineFixture\App.lnk" "$INSTDIR\app.exe" "--from-shortcut"
  CreateShortCut "$DESKTOP\PeregrineFixture.lnk" "$INSTDIR\app.exe"
SectionEnd

Section "Run and plugins" SecRun
  SectionIn 1
  Exec '"$INSTDIR\app.exe" --exec'
  ExecWait '"$INSTDIR\app.exe" --execwait' $0
  DetailPrint "app.exe returned $0"
  ExecShell "open" "$INSTDIR\readme.txt"
  nsExec::ExecToLog '"$INSTDIR\app.exe" --nsexec'
  Pop $1
  System::Call 'kernel32::GetTickCount() i .r2'
  System::Call 'kernel32::SetEnvironmentVariable(t "PG_FIXTURE", t "nsis") i .r3'
  pgplug::Hello "from section"
  Pop $4
  DetailPrint "pgplug returned $4"
  IntOp $Counter $Counter + 1
SectionEnd

Section /o "Optional extras" SecExtras
  SetOutPath "$INSTDIR\extras"
  File "/oname=extra.exe" "${PAYLOAD}"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\app.exe"
  Delete "$INSTDIR\readme.txt"
  Delete "$INSTDIR\data\config.ini"
  RMDir "$INSTDIR\data"
  Delete "$INSTDIR\extras\extra.exe"
  RMDir "$INSTDIR\extras"
  Delete "$SMPROGRAMS\PeregrineFixture\App.lnk"
  RMDir "$SMPROGRAMS\PeregrineFixture"
  Delete "$DESKTOP\PeregrineFixture.lnk"
  DeleteRegKey HKCU "Software\PeregrineFixture"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\PeregrineFixture"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd

Function .onInit
  StrCpy $Counter 0
FunctionEnd
