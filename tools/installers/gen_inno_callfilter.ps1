# Builds %PEREGRINE_CORPUS%\inno\inno605_callfilter.exe (fmt/installer/inno.cpp call-instruction filter check): a
# seeded 256 KiB x86-like file (inno_callfilter.py, no third-party code) with E8 calls planted across the 64 KiB
# boundaries, installed by ISCC 6.0.5 (Compression=zip). tests/test_inno.cpp checks the extracted file against the
# SHA-1 Inno stores for it; tools/slim_fixtures.py commits a copy.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\installers\gen_inno_callfilter.ps1 [-Corpus <dir>]
param([string]$Corpus = "")
$ErrorActionPreference = "Stop"
$root = (git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir) | Split-Path -Parent      # the main checkout
$corpus = if ($Corpus) { $Corpus } elseif ($env:PEREGRINE_CORPUS) { $env:PEREGRINE_CORPUS } else { Join-Path $root ".corpus" }
$tc = Join-Path $root "tools\toolchains.ps1"
$work = Join-Path $root ".toolchains\cache\fx\inno_callfilter"
New-Item -ItemType Directory -Force $work | Out-Null
& powershell -NoProfile -ExecutionPolicy Bypass -File $tc -Python 3.12 python -I (Join-Path $PSScriptRoot "inno_callfilter.py") (Join-Path $work "crafted.exe")
if ($LASTEXITCODE -ne 0) { throw "inno_callfilter.py failed" }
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
    & powershell -NoProfile -ExecutionPolicy Bypass -File $tc (Join-Path $root ".toolchains\inno\6.0.5\app\ISCC.exe") craft.iss
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }
} finally { Pop-Location }
New-Item -ItemType Directory -Force (Join-Path $corpus "inno") | Out-Null
Copy-Item (Join-Path $work "craft605.exe") (Join-Path $corpus "inno\inno605_callfilter.exe") -Force
Write-Host "wrote $(Join-Path $corpus 'inno\inno605_callfilter.exe')"
