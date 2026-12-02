# Semantic wasm fixtures (docs/MANAGED.md section 5, tests/vl_eval.h): tests/fixtures/managed/sem/wasm/sem_wasm.c built by
# the machine's clang for wasm32 / wasm64 at every optimization level, and its truth file written by the same source
# compiled natively (sem_wasm_truth.c), once at -O0 and once at -O2: the two runs must agree (no undefined behaviour).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\managed_fixtures\gen_sem_wasm.ps1
#
# Needs only the LLVM the project builds with (clang + wasm-ld on PATH), not .toolchains.
$ErrorActionPreference = "Stop"
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
$dir = Join-Path $root "tests\fixtures\managed\sem\wasm"
$clang = (Get-Command clang -ErrorAction Stop).Source
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("pg_sem_wasm_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $tmp | Out-Null
try {
    Push-Location $dir        # relative source paths: no machine path in the modules (-g)
    $link = @("-nostdlib", "-ffreestanding", "-Wl,--no-entry", "-Wl,--export-dynamic", "-Wl,--allow-undefined")
    $variants = [ordered]@{
        "sem_wasm_o0"      = @("--target=wasm32", "-O0")
        "sem_wasm_o1"      = @("--target=wasm32", "-O1")
        "sem_wasm_o2"      = @("--target=wasm32", "-O2")
        "sem_wasm_o3"      = @("--target=wasm32", "-O3")
        "sem_wasm_os"      = @("--target=wasm32", "-Os")
        "sem_wasm_oz"      = @("--target=wasm32", "-Oz")
        "sem_wasm_o2_g"    = @("--target=wasm32", "-O2", "-g", "-fdebug-compilation-dir=.")
        "sem_wasm_o2_mvp"  = @("--target=wasm32", "-O2", "-mcpu=mvp")
        "sem_wasm_o3_simd" = @("--target=wasm32", "-O3", "-msimd128")
        "sem_wasm64_o2"    = @("--target=wasm64", "-O2")
    }
    foreach ($name in $variants.Keys) {
        $out = "$name.wasm"
        & $clang @($variants[$name]) @link -o $out sem_wasm.c
        if ($LASTEXITCODE) { throw "clang $name failed" }
        "{0,-18} {1,8} bytes" -f $out, (Get-Item $out).Length
    }
    $truth = @()
    foreach ($o in "-O0", "-O2") {
        $exe = Join-Path $tmp "truth$o.exe"
        & $clang $o -o $exe sem_wasm_truth.c
        if ($LASTEXITCODE) { throw "native clang $o failed" }
        $truth += , ((& $exe) -join "`n")
        if ($LASTEXITCODE) { throw "truth$o.exe failed" }
    }
    if ($truth[0] -ne $truth[1]) { throw "native -O0 and -O2 truth differ: undefined behaviour in sem_wasm.c" }
    [IO.File]::WriteAllText((Join-Path $dir "sem_wasm.truth.txt"), $truth[0] + "`n")
    "sem_wasm.truth.txt: {0} cases" -f (($truth[0] -split "`n" | Where-Object { $_ -and -not $_.StartsWith("#") }).Count)
} finally {
    Pop-Location
    Remove-Item -Recurse -Force $tmp
}
