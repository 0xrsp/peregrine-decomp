# Regenerates the bundled library signature sets (data/sigs/*.pgsig) from the local Visual Studio + Windows SDK
# static libraries. Run from the repository root after a release build:
#   powershell -ExecutionPolicy Bypass -File tools/make_sigs.ps1 [-Cli build/sb-release/peregrine-cli.exe]
param(
    [string]$Cli = "build/sb-release/peregrine-cli.exe",
    [string]$Out = "data/sigs"
)
$ErrorActionPreference = "Stop"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -property installationPath
if (-not $vs) { throw "Visual Studio not found" }
$msvc = Get-ChildItem "$vs\VC\Tools\MSVC" -Directory | Sort-Object { [version]$_.Name } | Select-Object -Last 1
$sdk = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\Lib" -Directory |
       Where-Object { Test-Path "$($_.FullName)\ucrt\x64\libucrt.lib" } | Sort-Object { [version]$_.Name } | Select-Object -Last 1
if (-not $msvc -or -not $sdk) { throw "MSVC tools or Windows SDK UCRT libraries not found" }
New-Item -ItemType Directory -Force $Out | Out-Null

# Static CRT (libcmt, libvcruntime, libucrt), the /MD startup objects (msvcrt, vcruntime) and the STL (libcpmt,
# msvcprt). Debug variants are left out: release builds don't link them.
foreach ($arch in "x64", "x86") {
    $lib = "$($msvc.FullName)\lib\$arch"
    $ucrt = "$($sdk.FullName)\ucrt\$arch"
    $inputs = @("$lib\libcmt.lib", "$lib\libvcruntime.lib", "$ucrt\libucrt.lib", "$lib\libcpmt.lib",
                "$lib\msvcrt.lib", "$lib\vcruntime.lib", "$lib\msvcprt.lib")
    $name = "MSVC $($msvc.Name) CRT + STL, UCRT $($sdk.Name) ($arch)"
    & $Cli sigs make @inputs -o "$Out\msvc_$arch.pgsig" --name $name
    if ($LASTEXITCODE) { throw "sigs make failed for $arch" }
}
