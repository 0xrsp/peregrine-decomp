# Python bytecode fixtures (docs/MANAGED.md 3.8): .pyc of the test modules in tests/fixtures/managed/python/src for
# every CPython in .toolchains (embeddable 3.5 / 3.6 / 3.7, uv-managed 3.8 - 3.14), with `dis` ground truth, plus
# marshal edge cases for three interpreter generations. Output: tests/fixtures/managed/python/<X.Y>/.
. (Join-Path $PSScriptRoot "common.ps1")

$fx = Get-FxDir "python"
$src = Join-Path $fx "src"
# module -> first Python version whose grammar accepts it
$modules = [ordered]@{ "mg_py35" = "3.5"; "mg_py36" = "3.6"; "mg_py38" = "3.8"; "mg_py310" = "3.10";
                       "mg_py311" = "3.11"; "mg_py312" = "3.12"; "mg_py313" = "3.13"; "mg_py314" = "3.14" }
$marshalVersions = @("3.5", "3.11", "3.14")

function Get-Pythons {
    $list = @()
    foreach ($d in Get-ChildItem (Join-Path $script:TcDir "py-embed") -Directory -ErrorAction SilentlyContinue) {
        $exe = Join-Path $d.FullName "python.exe"
        if (Test-Path $exe) { $list += [pscustomobject]@{ Ver = [version]$d.Name; Exe = $exe } }
    }
    foreach ($d in Get-ChildItem (Join-Path $script:TcDir "python") -Directory -ErrorAction SilentlyContinue) {
        if ($d.Name -match '^cpython-(\d+\.\d+\.\d+)-windows-x86_64-none$') {
            $exe = Join-Path $d.FullName "python.exe"
            if (Test-Path $exe) { $list += [pscustomobject]@{ Ver = [version]$Matches[1]; Exe = $exe } }
        }
    }
    return $list | Sort-Object Ver
}

Write-Step "python: pyc + dis ground truth"
$dump = Join-Path $PSScriptRoot "py_dump.py"
$marshal = Join-Path $PSScriptRoot "py_marshal.py"
$pythons = Get-Pythons
if (-not $pythons) { throw "no Python interpreters under $($script:TcDir)" }
# PYTHONHASHSEED=0: constant frozensets / dicts must not depend on the hash seed (-I would ignore the variable).
$pyenv = @{ PYTHONHASHSEED = "0"; PYTHONDONTWRITEBYTECODE = "1"; PYTHONUTF8 = "1" }
$versions = @()
foreach ($py in $pythons) {
    $mm = "{0}.{1}" -f $py.Ver.Major, $py.Ver.Minor
    $out = Reset-Dir (Join-Path $fx $mm)
    $versions += "$($py.Ver)"
    Write-Note "Python $($py.Ver)"
    foreach ($m in $modules.Keys) {
        if ([version]$modules[$m] -gt [version]$mm) { continue }
        $al = @("-s", "-B", $dump, (Join-Path $src "$m.py"), $out, $m)
        if ($m -eq "mg_py36") { $al += "--hash" }     # one small hash-based pyc (PEP 552) per version
        Invoke-Tool -Exe $py.Exe -ArgList $al -ExtraEnv $pyenv | Out-Null
    }
    if ($marshalVersions -contains $mm) {
        $md = New-Dir (Join-Path $out "marshal")
        Invoke-Tool -Exe $py.Exe -ArgList @("-s", "-B", $marshal, $md) -ExtraEnv $pyenv | Out-Null
    }
    foreach ($f in Get-ChildItem $out -File -Recurse) {
        $rel = $f.FullName.Substring($fx.Length + 1)
        [void]$script:Placed.Add([pscustomobject]@{ Fmt = "python"; Rel = $rel; Size = $f.Length; Corpus = $false })
    }
}
Write-TextLf (Join-Path $fx "VERSIONS.txt") (($versions -join "`n") + "`n")
Write-PlacedList "python"
