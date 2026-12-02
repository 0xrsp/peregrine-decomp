; Inno Setup fixture installer (docs/MANAGED.md 3.10), built by tools/gen_managed_fixtures_b.ps1 with ISCC 5.5.9 /
; 5.6.1 / 6.0.5. ISPP defines from the command line:
;   COMP=zip|bzip|lzma|lzma2  SOLID=yes|no  ENC (optional: password + encrypted files)  OUTDIR  OUTNAME
;   PAYLOAD (x86 exe)  PAYLOAD64 (x64 exe)  HELPERDLL (x86 dll)  FILESDIR (readme.txt, config.ini)
; Expected members and actions: <fixture>.files.txt and <fixture>.innoextract.txt. Never run by the tests.

[Setup]
AppId={{8C6B1E52-5C0B-4F43-9B0F-7A2A7D51F0A1}
AppName=Peregrine Inno fixture
AppVersion=1.2.3
AppPublisher=Peregrine fixtures
AppPublisherURL=https://example.invalid/peregrine
DefaultDirName={pf}\PeregrineInnoFixture
DefaultGroupName=Peregrine Inno fixture
OutputDir={#OUTDIR}
OutputBaseFilename={#OUTNAME}
Compression={#COMP}
SolidCompression={#SOLID}
PrivilegesRequired=lowest
LicenseFile={#FILESDIR}\readme.txt
UninstallDisplayName=Peregrine Inno fixture
#ifdef ENC
Password=pgfixture
Encryption=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "full"; Description: "Full installation"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "core"; Description: "Core files"; Types: full custom; Flags: fixed
Name: "tools"; Description: "x64 tool"; Types: full

[Tasks]
Name: "desktopicon"; Description: "Create a desktop icon"; Flags: unchecked
Name: "runtool"; Description: "Run the tool after install"; Components: tools

[Dirs]
Name: "{app}\data"
Name: "{app}\logs"; Flags: uninsalwaysuninstall

[Files]
Source: "{#PAYLOAD}"; DestDir: "{app}"; DestName: "app.exe"; Components: core; Flags: ignoreversion
Source: "{#FILESDIR}\readme.txt"; DestDir: "{app}"; Components: core; Flags: isreadme
Source: "{#FILESDIR}\config.ini"; DestDir: "{app}\data"; Components: core
Source: "{#PAYLOAD64}"; DestDir: "{app}\bin"; DestName: "tool64.exe"; Components: tools
Source: "{#HELPERDLL}"; DestDir: "{app}"; DestName: "helper.dll"; Components: core
Source: "{#HELPERDLL}"; DestName: "codehelper.dll"; Flags: dontcopy

[Icons]
Name: "{group}\Peregrine App"; Filename: "{app}\app.exe"; Parameters: "--from-icon"
Name: "{userdesktop}\Peregrine App"; Filename: "{app}\app.exe"; Tasks: desktopicon

[INI]
Filename: "{app}\data\config.ini"; Section: "runtime"; Key: "installed_by"; String: "inno"

[Registry]
Root: HKCU; Subkey: "Software\PeregrineInnoFixture"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\PeregrineInnoFixture"; ValueType: dword; ValueName: "Version"; ValueData: "$00010203"
Root: HKCU; Subkey: "Software\PeregrineInnoFixture\Options"; ValueType: multisz; ValueName: "Flags"; ValueData: "one{break}two"

[Run]
Filename: "{app}\app.exe"; Parameters: "--postinstall"; Description: "Launch the app"; Flags: postinstall nowait skipifsilent
Filename: "{app}\bin\tool64.exe"; Parameters: "--task"; Tasks: runtool; Flags: runhidden

[UninstallRun]
Filename: "{app}\app.exe"; Parameters: "--uninstall"; Flags: runhidden

[InstallDelete]
Type: files; Name: "{app}\logs\old.log"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\logs"

[Code]
function PgAnswer(X: Integer): Integer;
begin
  Result := X * 2 + 1;
end;

function InitializeSetup(): Boolean;
begin
  Log('pg fixture: InitializeSetup ' + IntToStr(PgAnswer(20)));
  Result := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    SaveStringToFile(ExpandConstant('{app}\logs\install.log'), 'installed by the Inno fixture', False);
end;
