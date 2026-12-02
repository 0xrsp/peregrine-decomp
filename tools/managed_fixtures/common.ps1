# Shared helpers for the managed / bytecode fixture generators (dot-sourced by tools/managed_fixtures/gen_*.ps1).
#
# Toolchains: every tool runs with the environment that tools/toolchains.ps1 sets up (portable .toolchains/, caches
# redirected). The environment is captured once per wrapper option set (`toolchains.ps1 [opts] cmd /c set`) and the
# tools are then started directly with System.Diagnostics.Process, so stdout is written to the ground-truth files
# byte for byte (Windows PowerShell 5.1 would re-encode native output that passes through its pipeline).
#
# Locations (override with environment variables; tools/gen_managed_fixtures.ps1 sets them from its parameters):
#   PG_TOOLCHAINS_PS1   toolchains.ps1 to use (default: tools/toolchains.ps1 of this checkout; a git worktree has no
#                       .toolchains/, so point it at the main checkout's copy)
#   PEREGRINE_CORPUS    uncommitted corpus root for fixtures over the size cap (default: .corpus next to .toolchains)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2

$script:Repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
$script:FxRoot = Join-Path $script:Repo "tests\fixtures\managed"
$script:SizeCap = 256KB
$script:TcPs1 = if ($env:PG_TOOLCHAINS_PS1) { $env:PG_TOOLCHAINS_PS1 } else { Join-Path $script:Repo "tools\toolchains.ps1" }
$script:TcDir = [IO.Path]::GetFullPath((Join-Path (Split-Path $script:TcPs1) "..\.toolchains"))
# Default corpus: next to .toolchains/ (the main checkout when run from a worktree with PG_TOOLCHAINS_PS1).
$script:CorpusRoot = if ($env:PEREGRINE_CORPUS) { $env:PEREGRINE_CORPUS } else { Join-Path (Split-Path $script:TcDir) ".corpus" }
$script:TcEnvCache = @{}
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Step([string]$msg) { Write-Host "== $msg" -ForegroundColor Cyan }
function Write-Note([string]$msg) { Write-Host "   $msg" }
function Write-Warn2([string]$msg) { Write-Host "!! $msg" -ForegroundColor Yellow }

function New-Dir([string]$path) {
    if (-not (Test-Path $path)) { New-Item -ItemType Directory -Force $path | Out-Null }
    return [IO.Path]::GetFullPath($path)
}

# Fresh (emptied) directory.
function Reset-Dir([string]$path) {
    if (Test-Path $path) { Remove-Item -Recurse -Force $path }
    return New-Dir $path
}

# Scratch directory for intermediate files (under the build tree, never committed).
function Get-Scratch([string]$name) {
    return Reset-Dir (Join-Path $script:Repo "build\managed-fixtures\$name")
}

# Fixture output directory tests/fixtures/managed/<format>[/sub].
function Get-FxDir([string]$fmt) { return New-Dir (Join-Path $script:FxRoot $fmt) }
function Get-CorpusDir([string]$fmt) { return New-Dir (Join-Path $script:CorpusRoot $fmt) }

# Environment of tools/toolchains.ps1 with the given wrapper options (-Jdk N, -Graal N, -Python 3.x) as a hashtable.
function Get-TcEnv([string[]]$Opts = @()) {
    $key = ($Opts -join " ")
    if ($script:TcEnvCache.ContainsKey($key)) { return $script:TcEnvCache[$key] }
    if (-not (Test-Path $script:TcPs1)) { throw "toolchains.ps1 not found: $($script:TcPs1) (set PG_TOOLCHAINS_PS1)" }
    $lines = & powershell -NoProfile -ExecutionPolicy Bypass -File $script:TcPs1 @Opts cmd /c set
    if ($LASTEXITCODE -ne 0) { throw "toolchains.ps1 $key failed" }
    $h = @{}
    foreach ($l in $lines) {
        $i = $l.IndexOf("=")
        if ($i -gt 0) { $h[$l.Substring(0, $i)] = $l.Substring($i + 1) }
    }
    $script:TcEnvCache[$key] = $h
    return $h
}

# Full path of a tool on the toolchain PATH (a full path is returned as is).
function Find-Tool([string]$name, [hashtable]$envh) {
    if ([IO.Path]::IsPathRooted($name) -and (Test-Path $name)) { return $name }
    $exts = @("", ".exe", ".bat", ".cmd")
    foreach ($dir in ($envh["Path"] -split ";")) {
        if (-not $dir) { continue }
        foreach ($e in $exts) {
            $p = Join-Path $dir ($name + $e)
            if ((Test-Path $p -PathType Leaf)) { return $p }
        }
    }
    throw "tool not found on the toolchain PATH: $name"
}

function Format-Arg([string]$a) {
    if ($a -eq "") { return '""' }
    if ($a -match '[\s"]') { return '"' + ($a -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"' }
    return $a
}

# Runs a tool from the toolchains with exact stdout capture.
#   Invoke-Tool -Opts @('-Jdk','17') -Exe javac -ArgList @(...) [-Out file] [-Cwd dir] [-AllowFail] [-Quiet]
# Returns the exit code (throws on failure unless -AllowFail). Without -Out, stdout is printed unless -Quiet.
function Invoke-Tool {
    param([string[]]$Opts = @(), [Parameter(Mandatory)][string]$Exe, [string[]]$ArgList = @(), [string]$Out = "",
          [string]$Cwd = "", [switch]$AllowFail, [switch]$Quiet, [hashtable]$ExtraEnv = @{})
    $envh = Get-TcEnv $Opts
    $path = Find-Tool $Exe $envh
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $path
    $psi.Arguments = (($ArgList | ForEach-Object { Format-Arg $_ }) -join " ")
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = if ($Cwd) { $Cwd } else { (Get-Location).Path }
    $psi.EnvironmentVariables.Clear()
    foreach ($k in $envh.Keys) { $psi.EnvironmentVariables[$k] = $envh[$k] }
    foreach ($k in $ExtraEnv.Keys) { $psi.EnvironmentVariables[$k] = $ExtraEnv[$k] }
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $ms = New-Object System.IO.MemoryStream
    $p.StandardOutput.BaseStream.CopyTo($ms)
    $p.WaitForExit()
    $err = $errTask.Result
    $bytes = $ms.ToArray()
    if ($Out) { [IO.File]::WriteAllBytes($Out, $bytes) }
    elseif (-not $Quiet -and $bytes.Length) { Write-Host ([Text.Encoding]::UTF8.GetString($bytes)) }
    if ($err -and -not $Quiet) { Write-Host $err -ForegroundColor DarkGray }
    if ($p.ExitCode -ne 0 -and -not $AllowFail) {
        if ($Quiet -and $err) { Write-Host $err -ForegroundColor DarkGray }
        if ($Quiet -and -not $Out -and $bytes.Length) {
            $text = [Text.Encoding]::UTF8.GetString($bytes)
            Write-Host $text.Substring([Math]::Max(0, $text.Length - 3000)) -ForegroundColor DarkGray
        }
        throw "$Exe failed with exit code $($p.ExitCode): $($psi.Arguments)"
    }
    return $p.ExitCode
}

# Text helpers: ground-truth dumps are stored as UTF-8 without BOM, LF line ends, with machine-specific absolute
# paths replaced (each pair in $Replace is literal text -> replacement).
function Write-TextLf([string]$path, [string]$text) {
    $t = $text -replace "`r`n", "`n"
    [IO.File]::WriteAllText($path, $t, $script:Utf8NoBom)
}

function Convert-Dump([string]$path, [string[]]$Replace = @(), [string[]]$DropLinesMatching = @(), [string[]]$Regex = @()) {
    $t = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
    $t = $t -replace "`r`n", "`n"
    for ($i = 0; $i + 1 -lt $Regex.Count; $i += 2) { $t = $t -replace $Regex[$i], $Regex[$i + 1] }
    for ($i = 0; $i + 1 -lt $Replace.Count; $i += 2) {
        $from = $Replace[$i]; $to = $Replace[$i + 1]
        $t = $t.Replace($from, $to)
        $t = $t.Replace($from.Replace("\", "/"), $to)
        $t = $t.Replace($from.Replace("/", "\"), $to)
    }
    if ($DropLinesMatching.Count) {
        $kept = foreach ($l in ($t -split "`n")) {
            $drop = $false
            foreach ($re in $DropLinesMatching) { if ($l -match $re) { $drop = $true; break } }
            if (-not $drop) { $l }
        }
        $t = ($kept -join "`n")
    }
    [IO.File]::WriteAllText($path, $t, $script:Utf8NoBom)
}

# Copies a generated fixture to tests/fixtures/managed/<fmt>/<rel> when it fits the size cap, else to the corpus.
# Returns the destination path; records it in the manifest list for the README.
if (-not (Get-Variable -Name Placed -Scope Script -ErrorAction SilentlyContinue)) {
    $script:Placed = New-Object System.Collections.ArrayList     # kept when a generator dot-sources another one
}
function Save-Fixture([string]$src, [string]$fmt, [string]$rel, [switch]$ForceCorpus) {
    $len = (Get-Item $src).Length
    $toCorpus = $ForceCorpus -or ($len -gt $script:SizeCap)
    $root = if ($toCorpus) { Join-Path $script:CorpusRoot $fmt } else { Join-Path $script:FxRoot $fmt }
    $dst = Join-Path $root $rel
    New-Dir (Split-Path $dst) | Out-Null
    Copy-Item -Force $src $dst
    [void]$script:Placed.Add([pscustomobject]@{ Fmt = $fmt; Rel = $rel; Size = $len; Corpus = [bool]$toCorpus })
    return $dst
}

# Records every file under tests/fixtures/managed/<fmt>/<sub> (generated in place); binaries over the size cap are
# moved to the corpus at the same relative path. Ground-truth text (*.txt) stays with its fixture: a dump of a
# committed binary is committed even when it is larger than the cap.
function Register-FxFiles([string]$fmt, [string]$sub) {
    $root = Join-Path $script:FxRoot $fmt
    foreach ($f in Get-ChildItem (Join-Path $root $sub) -File -Recurse) {
        $rel = $f.FullName.Substring($root.Length + 1)
        $big = ($f.Length -gt $script:SizeCap) -and ($f.Extension -ne ".txt")
        if ($big) {
            $dst = Join-Path (Join-Path $script:CorpusRoot $fmt) $rel
            New-Dir (Split-Path $dst) | Out-Null
            Move-Item -Force $f.FullName $dst
        }
        [void]$script:Placed.Add([pscustomobject]@{ Fmt = $fmt; Rel = $rel; Size = $f.Length; Corpus = $big })
    }
}

# Writes the list of placed files (fixture, size, committed / corpus) next to the fixtures as <fmt>/FILES.txt.
function Write-PlacedList([string]$fmt) {
    $rows = $script:Placed | Where-Object { $_.Fmt -eq $fmt } | Sort-Object Rel
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("# Generated by tools/gen_managed_fixtures.ps1: path, size, where (repo = committed here, corpus = %PEREGRINE_CORPUS%\$fmt)`n")
    foreach ($r in $rows) {
        $where = if ($r.Corpus) { "corpus" } else { "repo" }
        [void]$sb.Append(("{0}`t{1}`t{2}`n" -f ($r.Rel -replace "\\", "/"), $r.Size, $where))
    }
    Write-TextLf (Join-Path (Get-FxDir $fmt) "FILES.txt") $sb.ToString()
}

# Newest uv-managed CPython (runs the helper scripts zip_tool.py, ...).
function Get-HostPython {
    $best = $null; $bestVer = [version]"0.0"
    foreach ($d in Get-ChildItem (Join-Path $script:TcDir "python") -Directory -ErrorAction SilentlyContinue) {
        if ($d.Name -match '^cpython-(\d+\.\d+\.\d+)-windows-x86_64-none$' -and [version]$Matches[1] -gt $bestVer) {
            $exe = Join-Path $d.FullName "python.exe"
            if (Test-Path $exe) { $best = $exe; $bestVer = [version]$Matches[1] }
        }
    }
    if (-not $best) { throw "no uv-managed Python under $($script:TcDir)\python" }
    return $best
}

function Invoke-HostPy([string[]]$ArgList) {
    Invoke-Tool -Exe (Get-HostPython) -ArgList (@("-I", "-B") + $ArgList) | Out-Null
}

# Zip helpers (tools/managed_fixtures/zip_tool.py): $Entries = @(@("stored|deflated", "name", "source"), ...).
function New-Zip([string]$out, [object[]]$Entries, [string]$Base = "") {
    $spec = "$out.spec.txt"
    $lines = foreach ($e in $Entries) { "{0} {1} {2}" -f $e[0], $e[1], $e[2] }
    Write-TextLf $spec (($lines -join "`n") + "`n")
    if ($Base) { Invoke-HostPy @((Join-Path $PSScriptRoot "zip_tool.py"), "append", $Base, $out, $spec) }
    else { Invoke-HostPy @((Join-Path $PSScriptRoot "zip_tool.py"), "make", $out, $spec) }
    Remove-Item $spec
}

function Write-ZipList([string]$zip, [string]$out) {
    Invoke-HostPy @((Join-Path $PSScriptRoot "zip_tool.py"), "list", $zip, $out)
}

function Export-ZipEntry([string]$zip, [string]$name, [string]$out) {
    Invoke-HostPy @((Join-Path $PSScriptRoot "zip_tool.py"), "extract", $zip, $name, $out)
}

# Throwaway signing key for jar / apk fixtures (PKCS#12, generated per run in the scratch directory).
function New-TestKeystore([string]$dir, [string]$alias = "fixture") {
    $ks = Join-Path $dir "fixture.p12"
    if (-not (Test-Path $ks)) {
        Invoke-Tool -Opts @("-Jdk", "21") -Exe keytool -ArgList @("-genkeypair", "-keystore", $ks, "-storetype", "PKCS12",
            "-storepass", "fixture-pass", "-keypass", "fixture-pass", "-alias", $alias, "-keyalg", "RSA", "-keysize", "2048",
            "-validity", "36500", "-dname", "CN=Peregrine Fixture, O=Peregrine Tests, C=US") -Quiet | Out-Null
    }
    return $ks
}

function Get-Sha256([string]$path) { return (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant() }
