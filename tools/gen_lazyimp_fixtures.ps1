# Builds the run-time import fixtures in tests/fixtures/lazyimp/ with every native compiler there is, runs each
# program once (each checks its own lookups and prints the truth table) and writes <name>.exe + <name>.truth.txt.
#   lazyimp_*  lazy_importer.h lookups (lazyimp.cpp + lazyimp_ci.cpp), no CRT
#   gpa_*      GetProcAddress / LoadLibrary lookups (gpa.c), no CRT
# Compilers: MSVC cl (x64 / x86: /O1 /O2 /Ox /Od), clang-cl (x64 / x86: /O1 /O2), clang (x64 / x86: -Os),
# mingw-w64 g++ / gcc (x64: -O1 -O2 -O3 -Os). A compiler that is missing is skipped with a note.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_lazyimp_fixtures.ps1 [-Only msvc,clang,mingw]
#              [-Msvc <VC\Tools\MSVC\ver>] [-Sdk <Windows Kits\10>] [-SdkVer 10.0.x] [-Mingw <dir with g++.exe>]
param(
    [string[]]$Only = @('msvc', 'clang', 'mingw'),
    [string]$Msvc = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025',
    [string]$Sdk = 'C:\Program Files (x86)\Windows Kits\10',
    [string]$SdkVer = '10.0.26100.0',
    [string]$Mingw = '',
    [string[]]$Programs = @('lazyimp', 'gpa')
)
$ErrorActionPreference = 'Stop'
$Only = $Only -split ','            # -File passes "a,b" as one string
$Programs = $Programs -split ','
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'tests\fixtures\lazyimp'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("pg-lazyimp-" + $PID)
New-Item -ItemType Directory -Force $tmp | Out-Null
$built = @()
if (-not $Mingw) {     # .toolchains of this checkout or of the main checkout a worktree hangs off
    for ($d = $root; $d -and -not $Mingw; $d = Split-Path -Parent $d) {
        if (Test-Path "$d\.toolchains\perl\c\bin\g++.exe") { $Mingw = "$d\.toolchains\perl\c\bin" }
    }
}

function Invoke-Tool([string]$exe, [string[]]$argv) {
    $ErrorActionPreference = 'Continue'         # warnings on stderr are not failures
    $out = & $exe @argv 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { $out | Out-Host; throw "$exe failed ($LASTEXITCODE)" }
    $out | Where-Object { $_ -match 'warning' } | Out-Host
}

# Runs the program: it must exit 0; its output is the truth.
function Save-Fixture([string]$name, [string]$exe) {
    $dst = Join-Path $src "$name.exe"
    Copy-Item $exe $dst -Force
    $lines = & $dst
    if ($LASTEXITCODE -ne 0) { $lines | Out-Host; throw "$name exited $LASTEXITCODE" }
    $text = ($lines -join "`n") + "`n"
    [IO.File]::WriteAllText((Join-Path $src "$name.truth.txt"), $text)
    $script:built += "$name.exe $((Get-Item $dst).Length) bytes, $(($lines | Where-Object { $_ -notmatch '^checksum' }).Count) rows, $($lines[-1])"
}

$progs = @(
    @{ name = 'lazyimp'; files = @('lazyimp.cpp', 'lazyimp_ci.cpp'); cpp = $true },
    @{ name = 'gpa'; files = @('gpa.c'); cpp = $false }
) | Where-Object { $Programs -contains $_.name }

$saved = @{ PATH = $env:PATH; INCLUDE = $env:INCLUDE; LIB = $env:LIB }
if ($Only -contains 'msvc') {
    if (-not (Test-Path "$Msvc\bin\Hostx64\x64\cl.exe")) { Write-Host "msvc: not found at $Msvc, skipped" }
    else {
        $env:PATH = "$Msvc\bin\Hostx64\x64;$env:PATH"
        $env:INCLUDE = "$Msvc\include;$Sdk\Include\$SdkVer\ucrt;$Sdk\Include\$SdkVer\um;$Sdk\Include\$SdkVer\shared"
        foreach ($arch in 'x64', 'x86') {
            $env:LIB = "$Msvc\lib\$arch;$Sdk\Lib\$SdkVer\um\$arch"
            $cl = "$Msvc\bin\Hostx64\$arch\cl.exe"
            foreach ($opt in 'O1', 'O2', 'Ox', 'Od') {
                foreach ($p in $progs) {
                    $name = "$($p.name)_msvc_${arch}_$($opt.ToLower())"
                    $o = Join-Path $tmp $name
                    New-Item -ItemType Directory -Force $o | Out-Null
                    $files = $p.files | ForEach-Object { Join-Path $src $_ }
                    $lang = if ($p.cpp) { @('/std:c++17', '/EHs-c-', '/GR-') } else { @() }
                    Invoke-Tool $cl (@('/nologo', "/$opt", '/GS-', '/Gs1000000', '/W3', '/Brepro', "/Fo$o\") + $lang + $files +
                        @("/Fe$o\$name.exe", '/link', '/NODEFAULTLIB', '/ENTRY:entry', '/SUBSYSTEM:CONSOLE', '/INCREMENTAL:NO',
                          '/OPT:REF', '/Brepro', 'kernel32.lib'))
                    Save-Fixture $name "$o\$name.exe"
                }
            }
        }
    }
}
$env:PATH = $saved.PATH; $env:INCLUDE = $saved.INCLUDE; $env:LIB = $saved.LIB      # clang-cl finds its own

if ($Only -contains 'clang') {
    $clangcl = (Get-Command clang-cl -ErrorAction SilentlyContinue).Source
    if (-not $clangcl) { Write-Host 'clang: clang-cl not on PATH, skipped' }
    else {
        $clang = Join-Path (Split-Path $clangcl) 'clang.exe'
        foreach ($arch in 'x64', 'x86') {
            $triple = if ($arch -eq 'x64') { 'x86_64-pc-windows-msvc' } else { 'i686-pc-windows-msvc' }
            foreach ($opt in 'O1', 'O2', 'Os') {
                foreach ($p in $progs) {
                    $name = "$($p.name)_clang_${arch}_$($opt.ToLower())"
                    $o = Join-Path $tmp $name
                    New-Item -ItemType Directory -Force $o | Out-Null
                    $files = $p.files | ForEach-Object { Join-Path $src $_ }
                    if ($opt -eq 'Os') {      # the GNU driver
                        $lang = if ($p.cpp) { @('-std=c++17', '-fno-exceptions', '-fno-rtti') } else { @() }
                        Invoke-Tool $clang (@("--target=$triple", '-Os', '-fno-stack-protector', '-mno-stack-arg-probe',
                            '-fuse-ld=lld', '-nostdlib', '-o', "$o\$name.exe") + $lang + $files +
                            @('-Wl,/ENTRY:entry', '-Wl,/SUBSYSTEM:CONSOLE', '-Wl,/Brepro', '-lkernel32'))
                    } else {
                        $lang = if ($p.cpp) { @('/std:c++17', '/EHs-c-', '/GR-') } else { @() }
                        Invoke-Tool $clangcl (@('-nologo', "--target=$triple", "/$opt", '/GS-', '/Gs1000000', '-fuse-ld=lld',
                            "-Fo$o\", "-Fe$o\$name.exe") + $lang + $files +
                            @('/link', '/NODEFAULTLIB', '/ENTRY:entry', '/SUBSYSTEM:CONSOLE', '/INCREMENTAL:NO', '/OPT:REF',
                              '/Brepro', 'kernel32.lib'))
                    }
                    Save-Fixture $name "$o\$name.exe"
                }
            }
        }
    }
}

if ($Only -contains 'mingw') {
    if (-not (Test-Path "$Mingw\g++.exe")) { Write-Host "mingw: not found at $Mingw, skipped" }
    else {
        $env:PATH = "$Mingw;$env:PATH"
        foreach ($opt in 'O1', 'O2', 'O3', 'Os') {
            foreach ($p in $progs) {
                $name = "$($p.name)_mingw_x64_$($opt.ToLower())"
                $o = Join-Path $tmp $name
                New-Item -ItemType Directory -Force $o | Out-Null
                $files = $p.files | ForEach-Object { Join-Path $src $_ }
                $drv = if ($p.cpp) { "$Mingw\g++.exe" } else { "$Mingw\gcc.exe" }
                $lang = if ($p.cpp) { @('-std=c++17', '-fno-exceptions', '-fno-rtti') } else { @() }
                Invoke-Tool $drv (@("-$opt", '-fno-stack-protector', '-mno-stack-arg-probe', '-fno-asynchronous-unwind-tables',
                    '-nostdlib', '-nostartfiles', '-e', 'entry', '-s', '-Wl,--no-insert-timestamp', '-o', "$o\$name.exe") + $lang +
                    $files + @('-lkernel32'))
                Save-Fixture $name "$o\$name.exe"
            }
        }
    }
}

Remove-Item -Recurse -Force $tmp
$built | ForEach-Object { Write-Host $_ }
