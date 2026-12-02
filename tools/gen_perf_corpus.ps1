# Large samples for the docs/MANAGED.md §5 performance targets (docs/notes/mg-harden.md), written to
# <corpus>\perf (uncommitted, regenerable): big .NET assemblies (System.Private.CoreLib from the .NET SDK in
# .toolchains, the in-box .NET Framework mscorlib / System.Windows.Forms), JDK 8 rt.jar, android.jar, and an apk built
# by d8 from rt.jar + android.jar (multidex, ~33 MB of dex).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_perf_corpus.ps1 [-Root K:\source\peregrine-decomp]
param([string]$Root = "K:\source\peregrine-decomp")
$ErrorActionPreference = "Stop"
$tc = Join-Path $Root ".toolchains"
$out = Join-Path $Root ".corpus\perf"
New-Item -ItemType Directory -Force $out | Out-Null
$net = Get-ChildItem (Join-Path $tc "dotnet\shared\Microsoft.NETCore.App") | Sort-Object Name | Select-Object -Last 1
Copy-Item (Join-Path $net.FullName "System.Private.CoreLib.dll") $out
Copy-Item (Join-Path $net.FullName "System.Private.Xml.dll") $out
$fw = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
Copy-Item (Join-Path $fw "mscorlib.dll") $out
Copy-Item (Join-Path $fw "System.Windows.Forms.dll") $out
Copy-Item (Join-Path $tc "jdk\8\jre\lib\rt.jar") $out
$plat = Get-ChildItem (Join-Path $tc "android\platforms") | Sort-Object Name | Select-Object -Last 1
Copy-Item (Join-Path $plat.FullName "android.jar") $out
$tcps = Join-Path $Root "tools\toolchains.ps1"
foreach ($j in "rt", "android") {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $tcps d8 --release --min-api 26 --output (Join-Path $out "$($j)_dex.zip") (Join-Path $out "$j.jar")
}
# big.apk: AndroidManifest.xml from the committed fixture apk + every dex (rt first, android last), deflated.
$fx = Join-Path $PSScriptRoot "..\tests\fixtures\managed\android\apk\AndroidManifest.axml"
$py = Join-Path $PSScriptRoot "perf_apk.py"
& python -I $py (Join-Path $out "big.apk") $fx (Join-Path $out "rt_dex.zip") (Join-Path $out "android_dex.zip")
Get-ChildItem $out | Format-Table Name, Length
