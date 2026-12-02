# .NET fixtures (docs/MANAGED.md 3.2, 3.6). Output: tests/fixtures/managed/dotnet/
#   strings.resources, payload.bin  inputs the build embeds into cs_basic (tests/fixtures/dotnet.cmake)
#   build/<name>.mdump.txt          System.Reflection.Metadata dump (tools/managed_fixtures/mdump) of each fixture the
#   build/<name>.il.txt             build compiles with the in-box csc / ilasm, + `ilspycmd -il` disassembly; compiled
#                                   here with the same command lines (keep them in step with dotnet.cmake)
#   strings.resources.txt           ResourceReader view of strings.resources
#   sdk/...                         modern .NET (SDK 10) fixtures: single-file bundles, ReadyToRun, NativeAOT
#                                   (see gen_dotnet_sdk.ps1; large outputs go to the corpus)
. (Join-Path $PSScriptRoot "common.ps1")

$fx = Get-FxDir "dotnet"
$src = Join-Path $fx "src"
$work = Get-Scratch "dotnet"
$fw = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$csc = Join-Path $fw "csc.exe"
$ilasm = Join-Path $fw "ilasm.exe"

Write-Step "dotnet: mdump (System.Reflection.Metadata ground-truth dumper)"
$mdumpBin = Join-Path $work "mdump-bin"
Invoke-Tool -Exe dotnet -ArgList @("build", (Join-Path $PSScriptRoot "mdump\mdump.csproj"), "-c", "Release", "-o", $mdumpBin, "-nologo",
    "-v:q", "-p:BaseIntermediateOutputPath=$work\mdump-obj\", "-p:UseAppHost=false") -Quiet | Out-Null
$mdump = Join-Path $mdumpBin "mdump.dll"
function Invoke-Mdump([string[]]$a) { Invoke-Tool -Exe dotnet -ArgList (@($mdump) + $a) | Out-Null }

Write-Step "dotnet: resources embedded by the build"
Invoke-Mdump @("resw", (Join-Path $fx "strings.resources"))
Invoke-Mdump @("resdump", (Join-Path $fx "strings.resources"), (Join-Path $fx "strings.resources.txt"))
$payload = New-Object byte[] 300
for ($i = 0; $i -lt $payload.Length; $i++) { $payload[$i] = [byte](($i * 37 + 11) -band 0xFF) }
[IO.File]::WriteAllBytes((Join-Path $fx "payload.bin"), $payload)

# Same command lines as tests/fixtures/dotnet.cmake.
function Get-CscArgs([string]$out, [string[]]$extra) {
    return @("/nologo", "/noconfig", "/target:exe", "/platform:anycpu", "/unsafe+", "/r:System.dll", "/r:System.Core.dll",
             "/resource:$(Join-Path $fx 'strings.resources'),Peregrine.Fixture.Strings.resources",
             "/resource:$(Join-Path $fx 'payload.bin'),Peregrine.Fixture.payload.bin") + $extra + @("/out:$out", (Join-Path $src "cs_basic.cs"))
}
$built = Reset-Dir (Join-Path $work "built")
$fixtures = @(
    @{ Name = "dotnet_cs_basic.exe";       Tool = $csc;   Args = (Get-CscArgs (Join-Path $built "dotnet_cs_basic.exe") @("/optimize+", "/debug-")) },
    @{ Name = "dotnet_cs_basic_debug.exe"; Tool = $csc;   Args = (Get-CscArgs (Join-Path $built "dotnet_cs_basic_debug.exe") @("/optimize-", "/debug:full", "/pdb:$(Join-Path $built 'dotnet_cs_basic_debug.pdb')")) },
    @{ Name = "dotnet_il_opcodes.dll";     Tool = $ilasm; Args = @("/nologo", "/quiet", "/dll", "/output=$(Join-Path $built 'dotnet_il_opcodes.dll')", (Join-Path $src "il_opcodes.il")) },
    @{ Name = "dotnet_il_opcodes64.dll";   Tool = $ilasm; Args = @("/nologo", "/quiet", "/dll", "/pe64", "/x64", "/output=$(Join-Path $built 'dotnet_il_opcodes64.dll')", (Join-Path $src "il_opcodes.il")) }
)
Write-Step "dotnet: csc / ilasm fixtures + ground truth"
$gt = Reset-Dir (Join-Path $fx "build")
foreach ($f in $fixtures) {
    Invoke-Tool -Exe $f.Tool -ArgList $f.Args -Quiet | Out-Null
    $bin = Join-Path $built $f.Name
    Invoke-Mdump @("meta", $bin, (Join-Path $gt "$($f.Name).mdump.txt"))
    $il = Join-Path $gt "$($f.Name).il.txt"
    Invoke-Tool -Exe ilspycmd -ArgList @("-il", $bin) -Out $il -Quiet | Out-Null
    Convert-Dump $il -Replace @($built, ".") -DropLinesMatching @('^// MVID', '^\s*// Timestamp', '^// Image base') `
        -Regex @('<PrivateImplementationDetails>\{[0-9A-Fa-f-]{36}\}', '<PrivateImplementationDetails>{GUID}')
}
Register-FxFiles "dotnet" "build"

. (Join-Path $PSScriptRoot "gen_dotnet_sdk.ps1") -MdumpDll $mdump
Write-PlacedList "dotnet"
& (Join-Path $PSScriptRoot "gen_sem_dotnet.ps1")
