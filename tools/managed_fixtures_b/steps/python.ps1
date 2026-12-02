# Python wrappers besides PyInstaller (docs/MANAGED.md 3.8): py2exe, cx_Freeze, Nuitka onefile, PyOxidizer, zipapp.
# Dot-sourced by tools/gen_managed_fixtures_b.ps1. All built from tools/managed_fixtures_b/py/app with the py3.12 venv.

# A scratch copy of the app (some tools write next to their inputs).
function Get-PyWorkApp([string]$W) {
    $a = Join-Path $W "app"
    if (-not (Test-Path $a)) { Copy-Item -Recurse $PyApp $a; Get-ChildItem -Recurse -Directory $a -Filter __pycache__ | Remove-Item -Recurse -Force }
    return $a
}

function Gen-Py2exe {
    $k = "py2exe"; $w = Reset-Kind $k
    $app = Get-PyWorkApp $w
    $ver = Get-ToolVersion @("-Python", "3.12") @("python", "-I", "-c", "import importlib.metadata as m,sys;print(m.version('py2exe'), sys.version.split()[0])")
    $tool = "py2exe $($ver -replace ' ', ' / Python ')"
    $script = Join-Path $Src "py\py2exe_build.py"
    # bundle_files 3 + library.zip next to the exe, or zipfile=None: library appended to the exe (py2exe on Python
    # 3.12+ refuses bundle_files < 3).
    foreach ($v in @(@{ name = "py2exe_libzip"; bundle = "3"; zip = "library.zip" }, @{ name = "py2exe_appended"; bundle = "3"; zip = "none" })) {
        $n = $v.name
        try {
            $dist = Join-Path $w "dist_$n"
            Tc @("-Python", "3.12") @("python", "-I", $script, $app, $dist, $v.bundle, $v.zip) -Cwd $app | Out-Null
            $exe = Join-Path $dist "py2exe_app.exe"
            Tc @("-Python", "3.12") @("python", "-I", $GtPy, "tree", $dist, (Join-Path $Fix "$k\$n.tree.txt")) | Out-Null
            $zipSrc = if ($v.zip -eq "none") { $exe } else { Join-Path $dist $v.zip }
            Tc @("-Python", "3.12") @("python", "-I", $GtPy, "zip-list", $zipSrc, (Join-Path $Fix "$k\$n.zip.txt")) | Out-Null
            Publish-Dir $k $dist $n $tool "$n.tree.txt, $n.zip.txt" "exe $n/py2exe_app.exe (PYTHONSCRIPT resource); bundle_files=$($v.bundle), zipfile=$($v.zip)"
        } catch { Add-Gap $k $n "py2exe" "$_" }
    }
}

function Gen-CxFreeze {
    $k = "cx_freeze"; $w = Reset-Kind $k
    $app = Get-PyWorkApp $w
    $n = "cxfreeze_app"
    try {
        $ver = Get-ToolVersion @("-Python", "3.12") @("python", "-I", "-c", "import cx_Freeze,sys;print(cx_Freeze.__version__, sys.version.split()[0])")
        $dist = Join-Path $w "dist"
        $a = @("cxfreeze", "--script", (Join-Path $app "hello_app.py"), "--target-name", $n, "--target-dir", $dist, "build_exe",
               "--packages=pgdemo", ("--include-files=" + (Join-Path $app "pgdemo\data.txt")))
        Tc @("-Python", "3.12") $a -Cwd $app | Out-Null
        Tc @("-Python", "3.12") @("python", "-I", $GtPy, "tree", $dist, (Join-Path $Fix "$k\$n.tree.txt")) | Out-Null
        $lib = Join-Path $dist "lib\library.zip"
        if (Test-Path $lib) { Tc @("-Python", "3.12") @("python", "-I", $GtPy, "zip-list", $lib, (Join-Path $Fix "$k\$n.library.zip.txt")) | Out-Null }
        Publish-Dir $k $dist $n "cx_Freeze $($ver -replace ' ', ' / Python ')" "$n.tree.txt, $n.library.zip.txt" "exe $n/$n.exe, modules in $n/lib/library.zip (__startup__, __init__ scripts)"
    } catch { Add-Gap $k $n "cx_Freeze" "$_" }
}

function Gen-Nuitka {
    $k = "nuitka"; $w = Reset-Kind $k
    $app = Get-PyWorkApp $w
    $ver = Get-ToolVersion @("-Python", "3.12") @("python", "-I", "-c", "import importlib.metadata as m,sys;print(m.version('nuitka'), sys.version.split()[0])")
    $tool = "Nuitka $($ver -replace ' ', ' / Python ')"
    # Onefile payload compression needs the zstandard module: installed into a private target dir.
    $deps = Join-Path $w "pydeps"
    try { Tc @() @("uv", "pip", "install", "--quiet", "--python", "3.12", "--target", $deps, "zstandard") | Out-Null } catch { Say "  zstandard not installed: $_" }
    foreach ($v in @(@{ name = "nuitka_onefile"; extra = @() }, @{ name = "nuitka_onefile_nocomp"; extra = @("--onefile-no-compression") })) {
        $n = $v.name
        try {
            $out = Join-Path $w "out_$n"
            $env:PYTHONPATH = $deps
            $a = @("python", "-m", "nuitka", "--onefile", "--assume-yes-for-downloads", "--msvc=latest", "--jobs=2",
                   "--output-dir=$out", "--output-filename=$n.exe", "--include-package=pgdemo",
                   "--include-data-files=$(Join-Path $app 'pgdemo\data.txt')=pgdemo/data.txt") + $v.extra + @((Join-Path $app "hello_app.py"))
            Tc @("-Python", "3.12") $a -Cwd $app | Out-Null
            $env:PYTHONPATH = ""
            $exe = Join-Path $out "$n.exe"
            $distDir = @(Get-ChildItem -Directory $out -Filter *.dist)
            if ($distDir.Count) { Tc @("-Python", "3.12") @("python", "-I", $GtPy, "tree", $distDir[0].FullName, (Join-Path $Fix "$k\$n.dist.tree.txt")) | Out-Null }
            Publish $k $exe "$n.exe" $tool "$n.dist.tree.txt" "onefile payload = the .dist tree; $(if ($v.extra.Count) { 'uncompressed' } else { 'zstd-compressed' })"
        } catch { $env:PYTHONPATH = ""; Add-Gap $k $n $tool "$_" }
    }
}

function Gen-PyOxidizer {
    $k = "pyoxidizer"; $w = Reset-Kind $k
    $app = Get-PyWorkApp $w
    $n = "pyox_app"
    try {
        $ver = Get-ToolVersion @() @("pyoxidizer", "--version")
        $proj = Join-Path $w "proj"
        New-Item -ItemType Directory -Force $proj | Out-Null
        Copy-Item (Join-Path $Src "py\pyoxidizer.bzl") $proj
        Add-Truth $k (Join-Path $Src "py\pyoxidizer.bzl") | Out-Null
        $env:CARGO_BUILD_JOBS = "2"
        Tc @() @("pyoxidizer", "build", "--release", "--var", "APP_DIR", $app, "--path", $proj) -Cwd $proj -OutFile (Join-Path $w "build.log") | Out-Null
        $exe = @(Get-ChildItem -Recurse -File (Join-Path $proj "build") -Filter "$n.exe" | Where-Object { $_.FullName -match "\\install\\" })[0].FullName
        $packed = @(Get-ChildItem -Recurse -File (Join-Path $proj "build") -Filter "packed-resources*")
        $l = @("# PyOxidizer user resources (in-memory, from pyoxidizer.bzl): the app modules; the stdlib is embedded too",
               "[resources]`tname`tkind", "hello_app`tmodule", "pgdemo`tpackage", "pgdemo.util`tmodule", "pgdemo/data.txt`tpackage resource")
        foreach ($p in $packed) { $l += "# packed resources file in the build: $($p.Name) $($p.Length) bytes" }
        Write-Text (Join-Path $Fix "$k\$n.resources.txt") $l
        Publish $k $exe "$n.exe" "PyOxidizer $($ver -replace '^PyOxidizer ', '')" "pyoxidizer.bzl, $n.resources.txt" "pyembed packed resources (in-memory)"
    } catch { Add-Gap $k $n "PyOxidizer" "$_" } finally { Remove-Item Env:CARGO_BUILD_JOBS -ErrorAction SilentlyContinue }
}

function Gen-Pyz {
    $k = "pyz"; $w = Reset-Kind $k
    $app = Get-PyWorkApp $w
    # zipapp uses an existing __main__.py when -m is not given.
    Write-Text (Join-Path $app "__main__.py") @("import sys", "import hello_app", "sys.exit(hello_app.main(sys.argv))")
    $ver = Get-ToolVersion @("-Python", "3.12") @("python", "-I", "-c", "import sys;print(sys.version.split()[0])")
    foreach ($v in @(@{ name = "app"; extra = @() }, @{ name = "app_compressed"; extra = @("-c") })) {
        $n = $v.name
        try {
            $out = Join-Path $w "$n.pyz"
            Tc @("-Python", "3.12") (@("python", "-I", "-m", "zipapp", $app, "-p", "/usr/bin/env python3", "-o", $out) + $v.extra) | Out-Null
            Tc @("-Python", "3.12") @("python", "-I", $GtPy, "pyz-zip", $out, (Join-Path $Fix "$k\$n.zip.txt")) | Out-Null
            Publish $k $out "$n.pyz" "zipapp (Python $ver)" "$n.zip.txt" "#! line + zip$(if ($v.extra.Count) { ' (deflate)' } else { ' (stored)' })"
        } catch { Add-Gap $k $n "zipapp" "$_" }
    }
}
