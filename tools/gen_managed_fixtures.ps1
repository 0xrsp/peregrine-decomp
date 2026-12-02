# Regenerates the offline-built managed / bytecode fixtures (docs/MANAGED.md section 5). The build never runs this:
# outputs are committed under tests/fixtures/managed/<format>/ (files up to 256 KiB) or written to the uncommitted
# corpus %PEREGRINE_CORPUS%\<format>\ (larger files). tests/fixtures/managed/README.md lists every fixture.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_managed_fixtures.ps1 [-Only python,java,...]
#              [-Toolchains <path to toolchains.ps1>] [-Corpus <dir>]
#
# Formats (one helper script each, tools/managed_fixtures/gen_<format>.ps1):
#   python   .pyc for CPython 3.5 - 3.14 + dis dumps + marshal edge cases
#   java     javac 8 / 17 / 21 / 25 classes, jars (manifest, nested Spring-Boot-like, modular, multi-release) + javap
#   android  d8 dex 035 - 039 (+ multidex), signed apk (v1 + v2 + v3), xapk / apks + dexdump / aapt2 / apksigner dumps
#   wasm     .wat sources assembled by wat2wasm (SIMD, atomics, bulk memory, ...) + wasm-objdump / llvm-objdump dumps
#   dotnet   System.Reflection.Metadata dumps of the build-built csc / ilasm fixtures, the .resources file they
#            embed, and SDK-built single-file bundles, ReadyToRun and NativeAOT (the latter two need NuGet access)
#   sem_java semantic fixtures: javac 8 / 17 / 21 / 25 jars + d8 / R8 dex of the same functions, truth files written
#            by the functions running on each JDK (tests/vl_eval.h)
# Run from a git worktree: pass -Toolchains K:\path\to\main\checkout\tools\toolchains.ps1 (.toolchains/ lives there).
param([string[]]$Only = @(), [string]$Toolchains = "", [string]$Corpus = "")
$ErrorActionPreference = "Stop"
if ($Toolchains) { $env:PG_TOOLCHAINS_PS1 = [IO.Path]::GetFullPath($Toolchains) }
if ($Corpus) { $env:PEREGRINE_CORPUS = [IO.Path]::GetFullPath($Corpus) }
$all = @("python", "java", "android", "wasm", "dotnet", "sem_java")
$run = if ($Only.Count) { @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ }) } else { $all }
$failed = @()
foreach ($fmt in $run) {
    if ($all -notcontains $fmt) { Write-Error "unknown format '$fmt' (known: $($all -join ', '))" }
    $script = Join-Path $PSScriptRoot "managed_fixtures\gen_$fmt.ps1"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $script
        Write-Host ("-- {0}: done in {1:n1} s" -f $fmt, $sw.Elapsed.TotalSeconds) -ForegroundColor Green
    } catch {
        Write-Host "-- ${fmt}: FAILED: $_" -ForegroundColor Red
        Write-Host $_.ScriptStackTrace
        $failed += $fmt
    }
}
if ($failed.Count) { Write-Host "failed: $($failed -join ', ')" -ForegroundColor Red; exit 1 }
