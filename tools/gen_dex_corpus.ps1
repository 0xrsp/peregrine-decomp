# Large dex corpus for the Dalvik loader / decoder timings (docs/notes/mg-dalvik.md): d8 compiles build-tools' own
# d8.jar (~20 MB of classes) to multidex, and the dex files are zipped as an apk-like bundle (classes*.dex at the root).
# Output goes to the uncommitted corpus (%PEREGRINE_CORPUS%\android\, default <checkout>\.corpus\android\).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_dex_corpus.ps1 [-Toolchains <main checkout>\tools\toolchains.ps1] [-Corpus <dir>]
param([string]$Toolchains = "", [string]$Corpus = "")
$ErrorActionPreference = "Stop"
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
if (-not $Toolchains) { $Toolchains = Join-Path $root "tools\toolchains.ps1" }
$tcRoot = [IO.Path]::GetFullPath((Join-Path (Split-Path $Toolchains) "..\.toolchains"))
if (-not $Corpus) { $Corpus = Join-Path (Split-Path $tcRoot) ".corpus" }
$out = Join-Path $Corpus "android"
$bt = Get-ChildItem (Join-Path $tcRoot "android\build-tools") -Directory | Sort-Object Name | Select-Object -Last 1
$jar = Join-Path $bt.FullName "lib\d8.jar"
$tmp = Join-Path $out "d8-dex"
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
New-Item -ItemType Directory -Force $tmp | Out-Null
& powershell -NoProfile -ExecutionPolicy Bypass -File $Toolchains d8 --release --min-api 26 --output $tmp $jar
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$zipPath = Join-Path $out "d8-multidex.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
$zip = [IO.Compression.ZipFile]::Open($zipPath, "Create")
try {
    Get-ChildItem $tmp -Filter "classes*.dex" | Sort-Object { if ($_.BaseName -eq "classes") { 1 } else { [int]($_.BaseName -replace "classes", "") } } | ForEach-Object {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $_.Name, "Optimal") | Out-Null
    }
} finally { $zip.Dispose() }
Get-ChildItem $tmp, $zipPath | Format-Table Name, Length
