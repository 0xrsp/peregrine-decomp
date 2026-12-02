# A PyInstaller 6 onefile exe with ~600 CArchive members (500 data files + the runtime) and a large PYZ (stdlib
# packages collected), for the docs/MANAGED.md §5 listing target: <corpus>\perf\pyi_600.exe. Uses the py3.12 venv of
# .toolchains through tools\toolchains.ps1 (main checkout). Work files go to %TEMP%.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_perf_pyi.ps1 [-Root K:\source\peregrine-decomp]
param([string]$Root = "K:\source\peregrine-decomp")
$ErrorActionPreference = "Stop"
$w = Join-Path $env:TEMP "pg_perf_pyi"
if (Test-Path $w) { Remove-Item -Recurse -Force $w }
New-Item -ItemType Directory -Force (Join-Path $w "data") | Out-Null
for ($i = 0; $i -lt 500; ++$i) {
    [IO.File]::WriteAllText((Join-Path $w ("data\item{0:D3}.txt" -f $i)), ("payload {0}`n" -f $i) * 20)
}
[IO.File]::WriteAllText((Join-Path $w "perf_app.py"), "import json, email, xml.dom.minidom, asyncio, http.client`nprint('perf app')`n")
$tc = Join-Path $Root "tools\toolchains.ps1"
$args = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $tc, "-Python", "3.12", "pyinstaller", "--onefile",
          "--name", "pyi_600", "--noconfirm", "--clean", "--log-level", "WARN",
          "--distpath", (Join-Path $w "dist"), "--workpath", (Join-Path $w "build"), "--specpath", $w,
          "--add-data", ((Join-Path $w "data") + ";data"),
          "--collect-submodules", "email", "--collect-submodules", "xml", "--collect-submodules", "asyncio",
          "--collect-submodules", "http", "--collect-submodules", "json", "--collect-submodules", "unittest",
          "--collect-submodules", "multiprocessing", "--collect-submodules", "concurrent",
          (Join-Path $w "perf_app.py"))
& powershell.exe @args
if ($LASTEXITCODE -ne 0) { throw "pyinstaller failed: $LASTEXITCODE" }
$out = Join-Path $Root ".corpus\perf"
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item (Join-Path $w "dist\pyi_600.exe") $out
Get-Item (Join-Path $out "pyi_600.exe") | Format-Table Name, Length
