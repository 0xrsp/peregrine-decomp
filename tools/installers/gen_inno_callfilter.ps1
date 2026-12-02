# Builds %PEREGRINE_CORPUS%\inno\inno605_callfilter.exe (fmt/installer/inno.cpp call-instruction filter check):
# a copy of the 32-bit notepad.exe with E8 calls planted across the 64 KiB boundaries, installed by ISCC 6.0.5
# (Compression=zip). tests/test_inno.cpp checks the extracted file against the SHA-1 Inno stores for it.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\installers\gen_inno_callfilter.ps1
$ErrorActionPreference = "Stop"
$root = (git -C $PSScriptRoot rev-parse --git-common-dir) | Split-Path -Parent      # the main checkout
$corpus = if ($env:PEREGRINE_CORPUS) { $env:PEREGRINE_CORPUS } else { Join-Path $root ".corpus" }
$work = Join-Path $env:TEMP "pg_inno_callfilter"
New-Item -ItemType Directory -Force $work | Out-Null
python -I (Join-Path $PSScriptRoot "inno_callfilter.py") (Join-Path $work "crafted.exe")
@"
[Setup]
AppName=Craft
AppVersion=1
DefaultDirName={pf}\Craft
OutputDir=.
OutputBaseFilename=craft605
Compression=zip
PrivilegesRequired=lowest

[Files]
Source: "crafted.exe"; DestDir: "{app}"
"@ | Set-Content -Encoding ascii (Join-Path $work "craft.iss")
Push-Location $work
try {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "tools\toolchains.ps1") `
        (Join-Path $root ".toolchains\inno\6.0.5\app\ISCC.exe") craft.iss
} finally { Pop-Location }
New-Item -ItemType Directory -Force (Join-Path $corpus "inno") | Out-Null
Copy-Item (Join-Path $work "craft605.exe") (Join-Path $corpus "inno\inno605_callfilter.exe") -Force
Write-Host "wrote $(Join-Path $corpus 'inno\inno605_callfilter.exe')"
