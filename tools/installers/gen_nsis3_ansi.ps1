# Builds tests/fixtures/managed/nsis_extra/nsis311ansi_lzma.exe from tools/installers/nsis3_ansi.nsi with the main
# checkout's makensis 3.11 (through tools/toolchains.ps1). Regenerating changes the bytes (timestamps): the test only
# checks the decoded content (readme.txt hash, strings, actions).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\installers\gen_nsis3_ansi.ps1
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$root = (git -C $PSScriptRoot rev-parse --git-common-dir) | Split-Path -Parent      # the main checkout
$out = Join-Path $repo "tests\fixtures\managed\nsis_extra"
New-Item -ItemType Directory -Force $out | Out-Null
$exe = Join-Path $out "nsis311ansi_lzma.exe"
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "tools\toolchains.ps1") `
    (Join-Path $root ".toolchains\nsis\3.11\makensis.exe") "/DOUTFILE=$exe" `
    "/DFILESDIR=$(Join-Path $repo 'tools\managed_fixtures_b\files')" (Join-Path $PSScriptRoot "nsis3_ansi.nsi")
Write-Host "wrote $exe"
