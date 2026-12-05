# Regenerate the bundled data/typelibs/*.pgtypes using clang + pg-mktypelib (replaces cmake/types_tools.cmake).
# Every library is verified against clang's own record layouts (--verify): a mismatch fails the build.
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$BuildDir,
    [Parameter(Mandatory = $true)][string]$Tool
)

$ErrorActionPreference = "Stop"

$Root = (Resolve-Path $Root).Path
$ClangClCmd = Get-Command clang-cl -ErrorAction SilentlyContinue
if (-not $ClangClCmd) { throw "clang-cl not found on PATH" }
$LlvmBin = Split-Path -Parent $ClangClCmd.Source
$Clang = Join-Path $LlvmBin "clang.exe"
if (-not (Test-Path $Clang)) {
    $c = Get-Command clang -ErrorAction SilentlyContinue
    if (-not $c) { throw "clang not found" }
    $Clang = $c.Source
}

$OutDir = Join-Path $Root "data\typelibs"
$TmpDir = Join-Path $BuildDir "typelibs-gen"
if (-not (Test-Path $OutDir)) { [void](New-Item -ItemType Directory -Force -Path $OutDir) }
if (-not (Test-Path $TmpDir)) { [void](New-Item -ItemType Directory -Force -Path $TmpDir) }

function Quote-Arg([string]$a) {
    if ($null -eq $a -or $a.Length -eq 0) { return '""' }
    if ($a -notmatch '[\s"]') { return $a }
    return '"' + ($a -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
}

function Run-Tool([string]$Exe, [string[]]$ArgList, [string]$Stdout = $null) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = (($ArgList | ForEach-Object { Quote-Arg $_ }) -join " ")
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $errTask = $proc.StandardError.ReadToEndAsync()
    $outFs = $null
    try {
        if ($Stdout) {
            $outFs = New-Object System.IO.FileStream($Stdout, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            $outTask = $proc.StandardOutput.BaseStream.CopyToAsync($outFs)
        } else {
            $outTask = $proc.StandardOutput.ReadToEndAsync()
        }
        $outTask.Wait()
        $errTask.Wait()
        $proc.WaitForExit()
    } finally {
        if ($outFs) { $outFs.Dispose() }
    }
    $code = $proc.ExitCode
    $err = $errTask.Result
    $out = if ($Stdout) { "" } else { $outTask.Result }
    $proc.Dispose()
    if ($code -ne 0) {
        throw "FAILED ($code): $Exe $($psi.Arguments)`n$out$err"
    }
    if ($out) { [Console]::Out.Write($out) }
}

$Specs = @(
    @("win32-x64",  "win64",    "x86_64-pc-windows-msvc", "win32.h",  "pp"),
    @("win32-x86",  "win32",    "i686-pc-windows-msvc",   "win32.h",  "pp"),
    @("ucrt-x64",   "win64",    "x86_64-pc-windows-msvc", "ucrt.h",   "pp"),
    @("ucrt-x86",   "win32",    "i686-pc-windows-msvc",   "ucrt.h",   "pp"),
    @("posix-x64",  "sysv64",   "x86_64-linux-gnu",       "posix.h",  "src"),
    @("posix-x86",  "sysv32",   "i686-linux-gnu",         "posix.h",  "src"),
    @("uefi-x64",   "uefi",     "x86_64-pc-windows-msvc", "uefi.h",   "src"),
    @("darwin-x64", "darwin64", "x86_64-apple-macos11",   "darwin.h", "src")
)

foreach ($s in $Specs) {
    $name = $s[0]; $abi = $s[1]; $triple = $s[2]; $hdr = $s[3]; $mode = $s[4]
    $src = Join-Path $Root "tools\typelibs\$hdr"
    $lib = Join-Path $OutDir "$name.pgtypes"
    $layouts = Join-Path $TmpDir "$name.layouts.txt"
    $outHdr = Join-Path $TmpDir "$name.h"

    Write-Output "typelibs: building $name ($abi)"
    Run-Tool $Clang @("--target=$triple", "-fsyntax-only", "-x", "c", "-Xclang", "-fdump-record-layouts-complete", $src) -Stdout $layouts
    if ($mode -eq "pp") {
        $pre = Join-Path $TmpDir "$name.i"
        Run-Tool $Clang @("--target=$triple", "-E", "-dD", "-x", "c", $src, "-o", $pre)
        $inputArgs = @("--preprocessed", $pre)
    } else {
        $inputArgs = @("--source", $src)
    }
    Run-Tool $Tool (@("--abi", $abi, "--name", $name) + $inputArgs + @("--out", $lib, "--header", $outHdr, "--verify", $layouts))
}

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Join-Path $TmpDir ".stamp"), "ok`n", $Utf8NoBom)
