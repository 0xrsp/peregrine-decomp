# Runs a fixture toolchain from .toolchains/ (portable, nothing installed) with every cache and per-user folder
# redirected into .toolchains/cache, so the machine's profile, PATH and registry stay untouched.
#
#   powershell -NoProfile -File tools\toolchains.ps1 [-Jdk 8|17|21|25] [-Graal 21|25] [-Python 3.x] <command> [args...]
#   powershell -NoProfile -File tools\toolchains.ps1 -Print          # show the environment it sets
#
# Only the fixture generators in tools/ use this; the build never does (docs/MANAGED.md section 5).
#
# No param() block on purpose: PowerShell would bind tool flags such as -e / -d / -o to its own parameters. The
# wrapper options are parsed by hand and must come before the command. Windows PowerShell 5.1 mangles arguments
# that contain double quotes when it starts native programs: pass scripts / sources as files, not inline code.
$Jdk = "21"; $Graal = ""; $Python = ""; $Print = $false
$i = 0
while ($i -lt $args.Count) {
    $a = [string]$args[$i]
    if ($a -ieq "-Jdk" -and $i + 1 -lt $args.Count) { $Jdk = $args[$i + 1]; $i += 2 }
    elseif ($a -ieq "-Graal" -and $i + 1 -lt $args.Count) { $Graal = $args[$i + 1]; $i += 2 }
    elseif ($a -ieq "-Python" -and $i + 1 -lt $args.Count) { $Python = $args[$i + 1]; $i += 2 }
    elseif ($a -ieq "-Print") { $Print = $true; $i += 1 }
    else { break }
}
$Command = @(); if ($i -lt $args.Count) { $Command = @($args[$i..($args.Count - 1)]) }
$ErrorActionPreference = "Stop"
$tc = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.toolchains"))
if (-not (Test-Path $tc)) { Write-Error "no toolchains at $tc"; exit 2 }
$cache = Join-Path $tc "cache"

function Set-Var([string]$name, [string]$value) { [Environment]::SetEnvironmentVariable($name, $value, "Process") }
function Get-Highest([string]$dir) {
    if (-not (Test-Path $dir)) { return $null }
    $d = Get-ChildItem $dir -Directory | Sort-Object { try { [version]($_.Name -replace '[^0-9.].*$', '') } catch { [version]"0.0" } } | Select-Object -Last 1
    if ($d) { return $d.FullName } else { return $null }
}

# Per-user locations: AppData / LocalAppData / home redirect NuGet, npm, pip, uv, Nuitka, Deno, gems, cpanm caches.
Set-Var APPDATA       (Join-Path $cache "appdata")
Set-Var LOCALAPPDATA  (Join-Path $cache "localappdata")
Set-Var HOME          (Join-Path $cache "home")
foreach ($d in "appdata", "localappdata", "home") { New-Item -ItemType Directory -Force (Join-Path $cache $d) | Out-Null }

# .NET
Set-Var DOTNET_ROOT (Join-Path $tc "dotnet")
Set-Var DOTNET_CLI_HOME (Join-Path $cache "dotnet-home")
Set-Var NUGET_PACKAGES (Join-Path $cache "nuget")
Set-Var NUGET_HTTP_CACHE_PATH (Join-Path $cache "nuget-http")
Set-Var NUGET_PLUGINS_CACHE_PATH (Join-Path $cache "nuget-plugins")
Set-Var DOTNET_CLI_TELEMETRY_OPTOUT "1"
Set-Var DOTNET_NOLOGO "1"
Set-Var DOTNET_SKIP_FIRST_TIME_EXPERIENCE "1"
Set-Var DOTNET_MULTILEVEL_LOOKUP "0"
Set-Var DOTNET_ADD_GLOBAL_TOOLS_TO_PATH "0"
Set-Var DOTNET_GENERATE_ASPNET_CERTIFICATE "false"

# Java / GraalVM (GraalVM replaces the JDK when -Graal is given)
$java = if ($Graal) { Join-Path $tc "graalvm\$Graal" } else { Join-Path $tc "jdk\$Jdk" }
Set-Var JAVA_HOME $java
if ($Graal) { Set-Var GRAALVM_HOME $java }

# Android
Set-Var ANDROID_HOME (Join-Path $tc "android")
Set-Var ANDROID_SDK_ROOT (Join-Path $tc "android")
Set-Var ANDROID_USER_HOME (Join-Path $cache "android-user")
$buildTools = Get-Highest (Join-Path $tc "android\build-tools")

# Python (uv-managed interpreters live in .toolchains/python; never registered, never put on PATH)
Set-Var UV_PYTHON_INSTALL_DIR (Join-Path $tc "python")
Set-Var UV_PYTHON_BIN_DIR (Join-Path $tc "python\bin")
Set-Var UV_PYTHON_INSTALL_REGISTRY "0"
Set-Var UV_PYTHON_PREFERENCE "only-managed"
Set-Var UV_CACHE_DIR (Join-Path $cache "uv")
Set-Var UV_TOOL_DIR (Join-Path $tc "uv-tools")
Set-Var UV_TOOL_BIN_DIR (Join-Path $tc "uv-tools\bin")
Set-Var UV_NO_MODIFY_PATH "1"
Set-Var PIP_CACHE_DIR (Join-Path $cache "pip")
Set-Var PYTHONNOUSERSITE "1"
Set-Var NUITKA_CACHE_DIR (Join-Path $cache "nuitka")
$venv = if ($Python) { Join-Path $tc "venvs\py$Python" } else { "" }

# Node / Bun / Deno
Set-Var npm_config_prefix (Join-Path $tc "node-tools")
Set-Var npm_config_cache (Join-Path $cache "npm")
Set-Var npm_config_update_notifier "false"
Set-Var npm_config_fund "false"
Set-Var PKG_CACHE_PATH (Join-Path $cache "pkg")
Set-Var BUN_INSTALL (Join-Path $cache "bun")
Set-Var BUN_INSTALL_CACHE_DIR (Join-Path $cache "bun-install")
Set-Var DENO_DIR (Join-Path $cache "deno")
Set-Var DENO_NO_UPDATE_CHECK "1"

# Perl (Strawberry portable) / Ruby
Set-Var PERL_CPANM_HOME (Join-Path $cache "cpanm")
Set-Var GEM_HOME (Join-Path $tc "gems")
$rubyGems = Get-Highest (Join-Path $tc "ruby\lib\ruby\gems")       # Ruby's bundled gems (prebuilt fiddle, ...)
Set-Var GEM_PATH ((Join-Path $tc "gems") + $(if ($rubyGems) { ";$rubyGems" } else { "" }))
Set-Var GEM_SPEC_CACHE (Join-Path $cache "gem-specs")

# PATH: the selected tools first, the machine's PATH after (VS / Windows tools stay reachable).
$paths = @(
    $(if ($venv) { Join-Path $venv "Scripts" }),
    (Join-Path $tc "dotnet"), (Join-Path $tc "dotnet-tools"),
    (Join-Path $java "bin"),
    (Join-Path $tc "android\cmdline-tools\latest\bin"), $buildTools, (Join-Path $tc "android\platform-tools"),
    (Join-Path $tc "uv"), (Join-Path $tc "uv-tools\bin"), (Join-Path $tc "pyoxidizer"),
    (Join-Path $tc "innoextract"), (Join-Path $tc "nsis\3.11"), (Join-Path $tc "wabt\bin"),
    (Join-Path $tc "node-tools\node_modules\.bin"), (Join-Path $tc "bun"), (Join-Path $tc "deno"),
    (Join-Path $tc "ruby\bin"), (Join-Path $tc "gems\bin"),
    (Join-Path $tc "perl\perl\site\bin"), (Join-Path $tc "perl\perl\bin"), (Join-Path $tc "perl\c\bin")
) | Where-Object { $_ -and (Test-Path $_) }
Set-Var PATH (($paths -join ";") + ";" + $env:PATH)

if ($Print -or -not $Command) {
    "TOOLCHAINS=$tc"
    "JAVA_HOME=$env:JAVA_HOME"
    "ANDROID build-tools=$buildTools"
    "PATH prefix:"; $paths | ForEach-Object { "  $_" }
    exit 0
}

$exe = $Command[0]
$rest = @(); if ($Command.Count -gt 1) { $rest = $Command[1..($Command.Count - 1)] }
& $exe @rest
exit $LASTEXITCODE
