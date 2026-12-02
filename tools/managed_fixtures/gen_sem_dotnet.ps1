# .NET semantic fixtures (tests/vl_eval.h, tests/test_sem_cil.cpp): sources in tests/fixtures/managed/sem/dotnet/src,
# outputs next to them in tests/fixtures/managed/sem/dotnet/:
#   <build>.dll            the module (deterministic where the compiler allows it, no PDB, no machine paths)
#   <src>.<rt>.truth.txt   every case of cases_<src>.txt run on the module's own runtime (rt: fx / core) by
#                          tools/managed_fixtures/semrun/semrun.cs (fx: .NET Framework 4 x64 for the in-box tools, core:
#                          .NET 10 x64 for the SDK ones); results differ legitimately between them (float -> int
#                          conversions); every build of one source on one runtime must agree
#   sem5_r2r.dll           ReadyToRun (crossgen2) of sem5_rs.dll: x64 bodies next to the IL, no truth of its own
# Builds: in-box csc (C# 5) /optimize+ and /optimize-, in-box vbc, in-box ilasm; SDK 10 Roslyn csc / vbc and fsc against
# the net10.0 reference pack, Release and Debug codegen. Called by gen_dotnet.ps1 (tools/gen_managed_fixtures.ps1 -Only dotnet);
# -Only sem_il,sem5_rs rebuilds just the builds whose names start with those (and their truth).
param([string[]]$Only = @())
. (Join-Path $PSScriptRoot "common.ps1")

$fx = Join-Path $script:FxRoot "sem\dotnet"
$src = Join-Path $fx "src"
$work = Get-Scratch "sem-dotnet"
$fw = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$envh = Get-TcEnv @()
$dn = $envh["DOTNET_ROOT"]
$sdk = (Get-ChildItem (Join-Path $dn "sdk") -Directory | Where-Object { $_.Name -match '^\d' } | Sort-Object { [version]$_.Name } | Select-Object -Last 1).FullName
$refDir = (Get-ChildItem (Join-Path $dn "packs\Microsoft.NETCore.App.Ref") -Directory | Sort-Object { [version]$_.Name } | Select-Object -Last 1).FullName
$refDir = Join-Path $refDir "ref\net10.0"
$refs = @(Get-ChildItem $refDir -Filter *.dll | ForEach-Object { $_.FullName })
$fsCore = Join-Path $sdk "FSharp\FSharp.Core.dll"

# Response file (Roslyn / fsc): one argument per line, quoted when needed.
function Write-Rsp([string]$path, [string[]]$a) {
    Write-TextLf $path ((($a | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join "`n") + "`n")
}

function Build-Roslyn([string]$tool, [string]$out, [string[]]$opts, [string]$file) {
    $rsp = "$out.rsp"
    $nostd = if ($tool -eq "vbc") { "/nostdlib" } else { "/nostdlib+" }
    Write-Rsp $rsp (@("/nologo", $nostd, "/target:library", "/debug-", "/deterministic+", "/out:$out") + $opts +
                    ($refs | ForEach-Object { "/r:$_" }) + @($file))
    Invoke-Tool -Exe dotnet -ArgList @("exec", (Join-Path $sdk "Roslyn\bincore\$tool.dll"), "/noconfig", "@$rsp") -Quiet | Out-Null
}

function Build-Fsc([string]$out, [string[]]$opts, [string]$file) {
    $rsp = "$out.rsp"
    Write-Rsp $rsp (@("--nologo", "--noframework", "--target:library", "--debug-", "--deterministic+", "--crossoptimize+",
                      "--out:$out", "-r:$fsCore") + $opts + ($refs | ForEach-Object { "-r:$_" }) + @($file))
    Invoke-Tool -Exe dotnet -ArgList @("exec", (Join-Path $sdk "FSharp\fsc.dll"), "@$rsp") -Quiet | Out-Null
}

$cs5 = Join-Path $src "sem5.cs"
$cs13 = Join-Path $src "sem13.cs"
$vb = Join-Path $src "sem_vb.vb"
$fs = Join-Path $src "sem_fs.fs"
$il = Join-Path $src "sem_il.il"
$cscFx = @("/nologo", "/noconfig", "/target:library", "/unsafe+", "/debug-", "/r:System.dll", "/r:System.Core.dll")
$vbcFx = @("/nologo", "/noconfig", "/target:library", "/debug-", "/r:System.dll")
$vbOpts = @('/define:_MyType="Empty"', "/optionstrict+", "/optioninfer+", "/vbruntime:$(Join-Path $refDir 'Microsoft.VisualBasic.dll')", "/sdkpath:$refDir")

# Name, runtime (fx = .NET Framework 4, core = .NET 10), cases file, build script block.
$builds = @(
    @{ Name = "sem5_csc.dll";    Rt = "fx";   Cases = "cases_sem5.txt";  Do = { param($o) Invoke-Tool -Exe "$fw\csc.exe" -ArgList ($cscFx + @("/optimize+", "/out:$o", $cs5)) -Quiet | Out-Null } },
    @{ Name = "sem5_csc_d.dll";  Rt = "fx";   Cases = "cases_sem5.txt";  Do = { param($o) Invoke-Tool -Exe "$fw\csc.exe" -ArgList ($cscFx + @("/optimize-", "/out:$o", $cs5)) -Quiet | Out-Null } },
    @{ Name = "sem5_rs.dll";     Rt = "core"; Cases = "cases_sem5.txt";  Do = { param($o) Build-Roslyn "csc" $o @("/unsafe+", "/optimize+", "/langversion:13") $cs5 } },
    @{ Name = "sem5_rs_d.dll";   Rt = "core"; Cases = "cases_sem5.txt";  Do = { param($o) Build-Roslyn "csc" $o @("/unsafe+", "/optimize-", "/langversion:13") $cs5 } },
    @{ Name = "sem13_rs.dll";    Rt = "core"; Cases = "cases_sem13.txt"; Do = { param($o) Build-Roslyn "csc" $o @("/unsafe+", "/optimize+", "/langversion:13", "/nullable:enable") $cs13 } },
    @{ Name = "sem13_rs_d.dll";  Rt = "core"; Cases = "cases_sem13.txt"; Do = { param($o) Build-Roslyn "csc" $o @("/unsafe+", "/optimize-", "/langversion:13", "/nullable:enable") $cs13 } },
    @{ Name = "sem_vb_vbc.dll";  Rt = "fx";   Cases = "cases_sem_vb.txt"; Do = { param($o) Invoke-Tool -Exe "$fw\vbc.exe" -ArgList ($vbcFx + @("/optimize+", "/optionstrict+", "/out:$o", $vb)) -Quiet | Out-Null } },
    @{ Name = "sem_vb_rs.dll";   Rt = "core"; Cases = "cases_sem_vb.txt"; Do = { param($o) Build-Roslyn "vbc" $o ($vbOpts + @("/optimize+")) $vb } },
    @{ Name = "sem_vb_rs_d.dll"; Rt = "core"; Cases = "cases_sem_vb.txt"; Do = { param($o) Build-Roslyn "vbc" $o ($vbOpts + @("/optimize-")) $vb } },
    @{ Name = "sem_fs.dll";      Rt = "core"; Cases = "cases_sem_fs.txt"; Do = { param($o) Build-Fsc $o @("--optimize+", "--tailcalls+") $fs } },
    @{ Name = "sem_fs_d.dll";    Rt = "core"; Cases = "cases_sem_fs.txt"; Do = { param($o) Build-Fsc $o @("--optimize-", "--tailcalls-") $fs } },
    @{ Name = "sem_il.dll";      Rt = "fx";   Cases = "cases_sem_il.txt"; Do = { param($o) Invoke-Tool -Exe "$fw\ilasm.exe" -ArgList @("/nologo", "/quiet", "/dll", "/output=$o", $il) -Quiet | Out-Null } }
)

Write-Step "sem dotnet: truth runners"
$runFx = Join-Path $work "semrun_fx.exe"
Invoke-Tool -Exe "$fw\csc.exe" -ArgList @("/nologo", "/noconfig", "/target:exe", "/optimize+", "/debug-", "/r:System.dll", "/out:$runFx",
    (Join-Path $PSScriptRoot "semrun\semrun.cs")) -Quiet | Out-Null
$runCore = Join-Path $work "semrun.dll"
$rsp = "$runCore.rsp"
Write-Rsp $rsp (@("/nologo", "/nostdlib+", "/target:exe", "/optimize+", "/debug-", "/out:$runCore") + ($refs | ForEach-Object { "/r:$_" }) +
                @((Join-Path $PSScriptRoot "semrun\semrun.cs")))
Invoke-Tool -Exe dotnet -ArgList @("exec", (Join-Path $sdk "Roslyn\bincore\csc.dll"), "/noconfig", "@$rsp") -Quiet | Out-Null
$rtVer = (Get-ChildItem (Join-Path $dn "shared\Microsoft.NETCore.App") -Directory | Sort-Object { [version]$_.Name } | Select-Object -Last 1).Name
Write-TextLf (Join-Path $work "semrun.runtimeconfig.json") ('{ "runtimeOptions": { "tfm": "net10.0", "framework": { "name": "Microsoft.NETCore.App", "version": "' + $rtVer + '" } } }' + "`n")

$Only = @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ })
if ($Only.Count) { $builds = @($builds | Where-Object { $n = $_.Name; @($Only | Where-Object { $n -like "$_*" }).Count }) }
New-Dir $fx | Out-Null
if ($Only.Count) {                    # the truth of the sources being rebuilt goes; other builds stay
    foreach ($b in $builds) { Get-ChildItem $fx -File -Filter (($b.Cases -replace '^cases_', '' -replace '\.txt$', '') + ".$($b.Rt).truth.txt") | Remove-Item }
} else { Get-ChildItem $fx -File | Remove-Item }
foreach ($b in $builds) {
    Write-Step "sem dotnet: $($b.Name)"
    $dir = New-Dir (Join-Path $work ([IO.Path]::GetFileNameWithoutExtension($b.Name)))
    $out = Join-Path $dir $b.Name
    & $b.Do $out
    if ($b.Name -like "sem_fs*") { Copy-Item $fsCore $dir }
    # One truth per source and runtime: every build of the source must give the same results on that runtime.
    $stem = $b.Cases -replace '^cases_', '' -replace '\.txt$', ''
    $truthName = "$stem.$($b.Rt).truth.txt"
    $truth = Join-Path $dir $truthName
    $cases = Join-Path $src $b.Cases
    if ($b.Rt -eq "fx") { Invoke-Tool -Exe $runFx -ArgList @($out, $cases, $truth, $stem) | Out-Null }
    else { Invoke-Tool -Exe dotnet -ArgList @("exec", "--runtimeconfig", (Join-Path $work "semrun.runtimeconfig.json"), $runCore, $out, $cases, $truth, $stem) | Out-Null }
    Copy-Item $out $fx
    $prev = Join-Path $fx $truthName
    if (Test-Path $prev) {
        if ([IO.File]::ReadAllText($prev) -ne [IO.File]::ReadAllText($truth)) { throw "$($b.Name): results differ from the other builds of $stem on $($b.Rt)" }
    } else { Copy-Item $truth $fx }
}

Write-Step "sem dotnet: ReadyToRun"
try {
    if ($Only.Count -and -not @($builds | Where-Object { $_.Name -eq "sem5_rs.dll" }).Count) { throw "sem5_rs.dll not rebuilt" }
    $cg = Get-ChildItem (Join-Path $envh["NUGET_PACKAGES"] "microsoft.netcore.app.crossgen2.win-x64") -Directory | Sort-Object { [version]$_.Name } | Select-Object -Last 1
    $cgExe = Join-Path $cg.FullName "tools\crossgen2.exe"
    $shared = Join-Path $dn "shared\Microsoft.NETCore.App\$rtVer"
    $r2r = Join-Path $work "sem5_r2r.dll"
    Invoke-Tool -Exe $cgExe -ArgList @((Join-Path $fx "sem5_rs.dll"), "-o:$r2r", "-r:$shared\*.dll", "--targetos:windows", "--targetarch:x64", "-O") -Quiet | Out-Null
    Copy-Item $r2r $fx
} catch {
    Write-Warn2 "sem dotnet: ReadyToRun skipped: $_"
}

# No machine paths / user names in the outputs.
foreach ($f in Get-ChildItem $fx -File) {
    $t = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($f.FullName))
    foreach ($bad in @($env:USERNAME, $script:Repo, $work)) {
        if ($bad -and $t.IndexOf($bad, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw "$($f.Name) contains '$bad'" }
    }
}
