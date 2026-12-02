; NSIS 3 ANSI fixture (fmt/installer/nsis.cpp: NSIS 3 string codes 1..4 in single bytes), built by
; tools/installers/gen_nsis3_ansi.ps1 with makensis 3.11 into tests/fixtures/managed/nsis_extra/nsis311ansi_lzma.exe.
; makensis 3.x defaults to Unicode, so the demo.nsi "311a" fixtures are Unicode; this one sets `Unicode false`.
Unicode false
SetCompressor /FINAL lzma
Name "Peregrine NSIS3 ANSI"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\PeregrineAnsi"
RequestExecutionLevel user

Section "Main" SecMain
  SetOutPath "$INSTDIR\docs"
  File "/oname=readme.txt" "${FILESDIR}\readme.txt"
  WriteRegStr HKCU "Software\PeregrineAnsi" "Path" "$INSTDIR"
  CreateShortCut "$SMPROGRAMS\PeregrineAnsi.lnk" "$INSTDIR\docs\readme.txt"
  System::Call 'kernel32::GetTickCount() i .r0'
  WriteUninstaller "$INSTDIR\uninst.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\docs\readme.txt"
  DeleteRegKey HKCU "Software\PeregrineAnsi"
SectionEnd
