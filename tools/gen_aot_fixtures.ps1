# Builds the NativeAOT and GraalVM native-image fixtures (docs/notes/mg-aot-graal.md) into the uncommitted corpus:
#   .corpus\aot\nao_net{8,9,10}_{st,nost}.exe      .NET NativeAOT, with / without stack-trace metadata (StackTraceSupport)
#   .corpus\graal\gvm{21,25}_{plain,g}.exe (+ .pdb) GraalVM CE native-image, without / with -g
# The images are 0.8-15 MB (over the 256 KiB commit cap); tests find them through %PEREGRINE_CORPUS% and skip
# when absent.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_aot_fixtures.ps1 [-Only nao|graal] [-Out <corpus>]
#       [-Toolchains <checkout>	ools	oolchains.ps1]   (a git worktree has no .toolchains: point at the main checkout)
#
# Needs the portable toolchains (.toolchains, run through tools\toolchains.ps1), network access for the first
# NuGet restore of the ILCompiler packages, and Visual Studio's C++ tools: both NativeAOT and native-image link
# with the MSVC link.exe (found through vswhere, whose folder this script puts on PATH).
$Only = ""; $Out = ""; $TcArg = ""
for ($i = 0; $i -lt $args.Count; $i++) {
    if ($args[$i] -ieq "-Only") { $Only = $args[++$i] }
    elseif ($args[$i] -ieq "-Out") { $Out = $args[++$i] }
    elseif ($args[$i] -ieq "-Toolchains") { $TcArg = $args[++$i] }
}
$ErrorActionPreference = "Stop"
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$tc = if ($TcArg) { $TcArg } else { Join-Path $PSScriptRoot "toolchains.ps1" }
$tcRoot = [IO.Path]::GetFullPath((Join-Path (Split-Path $tc) ".."))
if (-not $Out) { $Out = Join-Path $root ".corpus" }
$work = Join-Path ([IO.Path]::GetTempPath()) "peregrine-aot-fixtures"
New-Item -ItemType Directory -Force $work, (Join-Path $Out "aot"), (Join-Path $Out "graal") | Out-Null

$vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
if (Test-Path $vsInstaller) { $env:PATH = "$vsInstaller;$env:PATH" }

function Invoke-Tool([string[]]$wrapperArgs, [string[]]$cmd) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $tc @wrapperArgs @cmd
    if ($LASTEXITCODE -ne 0) { throw "failed ($LASTEXITCODE): $($cmd -join ' ')" }
}

if (-not $Only -or $Only -ieq "nao") {
    foreach ($tfm in "net8.0", "net9.0", "net10.0") {
        foreach ($st in $true, $false) {
            $tag = "nao_" + ($tfm -replace "\.0$", "") + "_" + $(if ($st) { "st" } else { "nost" })
            $dir = Join-Path $work $tag
            if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
            New-Item -ItemType Directory -Force $dir | Out-Null
            Copy-Item (Join-Path $root "tools\aot\nao\*") $dir
            # The variant goes into the project file: -p:TargetFramework on the command line doesn't reach restore.
            $stv = if ($st) { "true" } else { "false" }
            $proj = Join-Path $dir "NaoHello.csproj"
            $xml = [IO.File]::ReadAllText($proj)
            $xml = $xml.Replace("<TargetFramework>net10.0</TargetFramework>",
                                "<TargetFramework>$tfm</TargetFramework><IlcGenerateStackTraceData>$stv</IlcGenerateStackTraceData><StackTraceSupport>$stv</StackTraceSupport>")
            [IO.File]::WriteAllText($proj, $xml)
            Push-Location $dir
            try {
                Invoke-Tool @() @("dotnet", "publish", "NaoHello.csproj", "-c", "Release", "-r", "win-x64", "-o", "out")
                Copy-Item (Join-Path $dir "out\NaoHello.exe") (Join-Path $Out "aot\$tag.exe") -Force
                Write-Host "built $tag"
            } finally { Pop-Location }
        }
    }
}

if (-not $Only -or $Only -ieq "graal") {
    # native-image needs the MSVC environment (cl / link / INCLUDE / LIB): run it inside vcvars64.
    $vswhere = Join-Path $vsInstaller "vswhere.exe"
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"
    foreach ($g in "21", "25") {
        foreach ($dbg in $false, $true) {
            $tag = "gvm$g" + "_" + $(if ($dbg) { "g" } else { "plain" })
            $dir = Join-Path $work $tag
            if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
            New-Item -ItemType Directory -Force $dir | Out-Null
            Copy-Item (Join-Path $root "tools\aot\graal\*") $dir
            $gopt = if ($dbg) { "-g" } else { "" }
            $javac = Join-Path $tcRoot ".toolchains\graalvm\$g\bin\javac.exe"
            $ni = Join-Path $tcRoot ".toolchains\graalvm\$g\bin\native-image.cmd"
            $bat = Join-Path $dir "build.bat"
            # -march=compatibility keeps the code free of AVX so the fixtures match the emulator / decoder baseline.
            Set-Content -Encoding ascii $bat @"
@echo off
call "$vcvars" >nul || exit /b 1
cd /d "$dir"
"$javac" GvmHello.java || exit /b 1
call "$ni" $gopt -march=compatibility -O1 --no-fallback -o $tag GvmHello || exit /b 1
"@
            Invoke-Tool @("-Graal", $g) @("cmd.exe", "/c", $bat)
            Copy-Item (Join-Path $dir "$tag.exe") (Join-Path $Out "graal\$tag.exe") -Force
            if (Test-Path (Join-Path $dir "$tag.pdb")) { Copy-Item (Join-Path $dir "$tag.pdb") (Join-Path $Out "graal\$tag.pdb") -Force }
            Write-Host "built $tag"
        }
    }
}
