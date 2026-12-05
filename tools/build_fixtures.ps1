# Build all test fixtures into <BuildDir>/fixtures (replaces tests/fixtures/*.cmake).
# Windows PowerShell 5.1 compatible, parallel via RunspacePool, incremental per-task mtime check.
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$BuildDir,
    [int]$Jobs = 0
)

$ErrorActionPreference = "Stop"

$Root = (Resolve-Path $Root).Path
$FixDir = Join-Path $BuildDir "fixtures"
$FxSrc = Join-Path $Root "tests\fixtures"
$DataSrc = Join-Path $Root "tests\data"
$ArmSrc = Join-Path $FxSrc "arm"
$ArmDir = Join-Path $FixDir "arm"
$DemSrc = Join-Path $FxSrc "demangle"
$DemDir = Join-Path $FixDir "demangle"
$SigSrc = Join-Path $FxSrc "sig"
$BuildId = "0123456789abcdef0123456789abcdef01234567"
$BuildIdDir = Join-Path $FixDir ("debugroot\.build-id\" + $BuildId.Substring(0, 2))
$BuildIdFile = Join-Path $BuildIdDir ($BuildId.Substring(2) + ".debug")

foreach ($d in @($FixDir, $ArmDir, $DemDir, $BuildIdDir)) {
    if (-not (Test-Path $d)) { [void](New-Item -ItemType Directory -Force -Path $d) }
}

function Find-Tool([string]$Name, [string]$Dir, [bool]$Required = $true) {
    if ($Dir) {
        $p = Join-Path $Dir ($Name + ".exe")
        if (Test-Path $p) { return $p }
        $p = Join-Path $Dir $Name
        if (Test-Path $p) { return $p }
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if ($Required) { throw "Required tool not found: $Name (checked $Dir and PATH)" }
    return $null
}

$ClangClCmd = Get-Command clang-cl -ErrorAction SilentlyContinue
if (-not $ClangClCmd) { throw "clang-cl not found on PATH" }
$ClangCl = $ClangClCmd.Source
$LlvmBin = Split-Path -Parent $ClangCl

$Tools = @{
    ClangCl     = $ClangCl
    Clang       = Find-Tool "clang" $LlvmBin $true
    LdLld       = Find-Tool "ld.lld" $LlvmBin $true
    Ld64        = Find-Tool "ld64.lld" $LlvmBin $true
    LldLink     = Find-Tool "lld-link" $LlvmBin $true
    Pdbutil     = Find-Tool "llvm-pdbutil" $LlvmBin $true
    Nm          = Find-Tool "llvm-nm" $LlvmBin $true
    Objcopy     = Find-Tool "llvm-objcopy" $LlvmBin $true
    Strip       = Find-Tool "llvm-strip" $LlvmBin $true
    Lipo        = Find-Tool "llvm-lipo" $LlvmBin $true
    Ar          = Find-Tool "llvm-ar" $LlvmBin $true
    Lib         = Find-Tool "llvm-lib" $LlvmBin $true
    Rc          = Find-Tool "llvm-rc" $LlvmBin $true
    Dwarfdump   = Find-Tool "llvm-dwarfdump" $LlvmBin $true
    Undname     = Find-Tool "llvm-undname" $LlvmBin $true
    Cxxfilt     = Find-Tool "llvm-cxxfilt" $LlvmBin $true
    Dsymutil    = Find-Tool "dsymutil" $LlvmBin $true
    WasmLd      = Find-Tool "wasm-ld" $LlvmBin $false
    Objdump     = Find-Tool "llvm-objdump" $LlvmBin $false
    Go          = Find-Tool "go" $null $false
    Csc         = $null
    Ilasm       = $null
}

$NetDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
if ((Test-Path (Join-Path $NetDir "csc.exe")) -and (Test-Path (Join-Path $NetDir "ilasm.exe"))) {
    $Tools.Csc = Join-Path $NetDir "csc.exe"
    $Tools.Ilasm = Join-Path $NetDir "ilasm.exe"
}

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Copy-IfNewer([string]$Src, [string]$Dst) {
    if (-not (Test-Path $Dst)) {
        Copy-Item -LiteralPath $Src -Destination $Dst -Force
        return
    }
    $s = [System.IO.File]::GetLastWriteTimeUtc($Src)
    $d = [System.IO.File]::GetLastWriteTimeUtc($Dst)
    if ($s -gt $d) {
        Copy-Item -LiteralPath $Src -Destination $Dst -Force
    }
}

function Write-TextIfChanged([string]$Path, [string]$Content) {
    if (Test-Path $Path) {
        $old = [System.IO.File]::ReadAllText($Path, $Utf8NoBom)
        if ($old -ceq $Content) { return }
    }
    [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}

# ---- Pre-wave: fast file copies & probes ----
foreach ($f in (Get-ChildItem -File -LiteralPath $DataSrc)) {
    Copy-IfNewer $f.FullName (Join-Path $FixDir $f.Name)
}
Copy-IfNewer (Join-Path $FxSrc "types_layout.h") (Join-Path $FixDir "types_layout.h")
foreach ($f in @("msvc_extra.txt", "itanium_extra.txt", "rust_v0.txt")) {
    Copy-IfNewer (Join-Path $DemSrc $f) (Join-Path $DemDir $f)
}

# Probe local Windows SDK + MSVC headers for types_sdk_dirs.txt
$sdkVersions = @(Get-ChildItem -Directory -Path "C:\Program Files (x86)\Windows Kits\10\Include\10.*" -ErrorAction SilentlyContinue | Sort-Object Name)
$vcIncludes = @(Get-ChildItem -Directory -Path "C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\include" -ErrorAction SilentlyContinue | Sort-Object FullName)
$sdkDirsText = ""
if ($sdkVersions.Count -gt 0 -and $vcIncludes.Count -gt 0) {
    $sdk = ($sdkVersions[-1].FullName).Replace('\', '/')
    $vc = ($vcIncludes[-1].FullName).Replace('\', '/')
    $sdkDirsText = "$sdk/um`n$sdk/shared`n$sdk/ucrt`n$vc`n"
}
Write-TextIfChanged (Join-Path $FixDir "types_sdk_dirs.txt") $sdkDirsText

# Probe MSVC STL include dirs + compatibility version from clang-cl -### for demangle stl_itanium
$DemIncFlags = @()
$DemMsVer = $null
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Tools.ClangCl
$psi.Arguments = "-nologo `"-###`" -c `"$(Join-Path $DemSrc 'stl.cpp')`""
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$p = [System.Diagnostics.Process]::Start($psi)
$cc1ErrTask = $p.StandardError.ReadToEndAsync()
$null = $p.StandardOutput.ReadToEnd()
$p.WaitForExit()
$cc1Err = $cc1ErrTask.Result
foreach ($m in [regex]::Matches($cc1Err, '"-internal-isystem" "([^"]+)"')) {
    $inc = $m.Groups[1].Value.Replace('\\', '/').Replace('\', '/')
    if ($inc -notmatch '/lib/clang/') {
        $DemIncFlags += "-isystem"
        $DemIncFlags += $inc
    }
}
$msMatch = [regex]::Match($cc1Err, '-fms-compatibility-version=[0-9.]+')
if ($msMatch.Success) { $DemMsVer = $msMatch.Value }

# ---- Task graph helpers ----
# Each task: @{ Name; Inputs; Outputs; Steps = @( @{ Op = 'exec'|'publics'|'copy'|'rm'|'mkdir'; ... } ) }
function New-Step([string]$Exe, [string[]]$ArgList, [string]$Stdout = $null, [string]$Stdin = $null,
                  [string]$Cwd = $null, [bool]$IgnoreExit = $false, [hashtable]$Env = $null) {
    return @{
        Op         = "exec"
        Exe        = $Exe
        ArgList    = $ArgList
        Stdout     = $Stdout
        Stdin      = $Stdin
        Cwd        = $Cwd
        IgnoreExit = $IgnoreExit
        Env        = $Env
    }
}

$Wave1 = New-Object System.Collections.ArrayList
$Wave2 = New-Object System.Collections.ArrayList
$Wave3 = New-Object System.Collections.ArrayList

function Add-Task($Wave, [string]$Name, [string[]]$Inputs, [string[]]$Outputs, [object[]]$Steps) {
    [void]$Wave.Add(@{
        Name    = $Name
        Inputs  = $Inputs
        Outputs = $Outputs
        Steps   = $Steps
    })
}

# ---- pg_fixture helper (PE + PDB + MAP + llvm-pdbutil --symbols) ----
function Add-PgFixture($Wave, [string]$Name, [string]$Src, [string]$Arch, [string]$Opt, [string]$Ext,
                       [string[]]$CFlags = @(), [string[]]$LFlags = @(), [string[]]$ExtraDeps = @()) {
    $triple = if ($Arch -eq "x86") { "i686-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
    $srcPath = Join-Path $FxSrc $Src
    $obj = Join-Path $FixDir "$Name.obj"
    $out = Join-Path $FixDir "$Name.$Ext"
    $map = Join-Path $FixDir "$Name.map"
    $pdb = Join-Path $FixDir "$Name.pdb"
    $syms = Join-Path $FixDir "$Name.syms.txt"

    $ccArgs = @("-nologo", "--target=$triple", "/$Opt", "/MT", "/Z7", "/clang:-fdebug-compilation-dir=.") + $CFlags + @(
        "-Fo$Name.obj", "-Fe$Name.$Ext", $srcPath, "-fuse-ld=lld",
        "/link", "/DEBUG", "/PDB:$Name.pdb", "/PDBALTPATH:%_PDB%", "/OPT:REF", "/OPT:ICF", "/INCREMENTAL:NO", "/MAP:$Name.map"
    ) + $LFlags

    $inputs = @($srcPath) + $ExtraDeps
    $outputs = @($out, $map, $pdb, $syms)
    if ($Ext -eq "dll") {
        $outputs += (Join-Path $FixDir "$Name.lib")
    }
    $steps = @(
        (New-Step $Tools.ClangCl $ccArgs -Cwd $FixDir),
        (New-Step $Tools.Pdbutil @("dump", "--symbols", $pdb) -Stdout $syms)
    )
    Add-Task $Wave "fx:$Name" $inputs $outputs $steps
}

# ---- 1. Core PE fixtures (CMakeLists.txt) ----
Add-PgFixture $Wave1 "basic_x64_o2"   "basic.c"   "x64" "O2" "exe"
Add-PgFixture $Wave1 "basic_x64_od"   "basic.c"   "x64" "Od" "exe"
Add-PgFixture $Wave1 "basic_x86_o2"   "basic.c"   "x86" "O2" "exe"
Add-PgFixture $Wave1 "basic_x86_od"   "basic.c"   "x86" "Od" "exe"
Add-PgFixture $Wave1 "tls_seh_x64_o2" "tls_seh.c" "x64" "O2" "exe" -LFlags @("/DELAYLOAD:user32.dll", "delayimp.lib", "user32.lib")
Add-PgFixture $Wave1 "tls_seh_x86_o2" "tls_seh.c" "x86" "O2" "exe" -LFlags @("/DELAYLOAD:user32.dll", "delayimp.lib", "user32.lib")
Add-PgFixture $Wave1 "cpp_x64_o2"     "cpp.cpp"   "x64" "O2" "exe" -CFlags @("/EHsc", "/GR")
Add-PgFixture $Wave1 "cpp_x64_od"     "cpp.cpp"   "x64" "Od" "exe" -CFlags @("/EHsc", "/GR")
Add-PgFixture $Wave1 "cpp_x86_o2"     "cpp.cpp"   "x86" "O2" "exe" -CFlags @("/EHsc", "/GR")
Add-PgFixture $Wave1 "dll_x64_o2"     "dll.c"     "x64" "O2" "dll" -CFlags @("/LD") -LFlags @("/EXPORT:fx_by_ordinal,@7,NONAME")
Add-PgFixture $Wave1 "dll_x86_o2"     "dll.c"     "x86" "O2" "dll" -CFlags @("/LD") -LFlags @("/EXPORT:fx_by_ordinal,@7,NONAME")

# ---- 2. analysis / callb / callb2 / crypto / dataflow2 / decomp / diff ----
Add-PgFixture $Wave1 "switch_x64_o2" "switch.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "switch_x64_od" "switch.c" "x64" "Od" "exe"
Add-PgFixture $Wave1 "switch_x86_o2" "switch.c" "x86" "O2" "exe"
Add-PgFixture $Wave1 "switch_x86_od" "switch.c" "x86" "Od" "exe"
Add-PgFixture $Wave1 "frames_x64_o2" "frames.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "frames_x64_od" "frames.c" "x64" "Od" "exe"
Add-PgFixture $Wave1 "frames_x86_o2" "frames.c" "x86" "O2" "exe"
Add-PgFixture $Wave1 "frames_x86_od" "frames.c" "x86" "Od" "exe"

Add-PgFixture $Wave1 "callb_x64_o2"  "callb.c"  "x64" "O2" "exe"
Add-PgFixture $Wave1 "callb_x86_o2"  "callb.c"  "x86" "O2" "exe"
Add-PgFixture $Wave1 "callb2_x64_o2" "callb2.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "callb2_x86_o2" "callb2.c" "x86" "O2" "exe"

$cryptoHdr = Join-Path $FxSrc "crypto_tables.h"
Add-PgFixture $Wave1 "crypto_x64_o2" "crypto.c" "x64" "O2" "exe" -ExtraDeps @($cryptoHdr)
Add-PgFixture $Wave1 "crypto_x86_o2" "crypto.c" "x86" "O2" "exe" -ExtraDeps @($cryptoHdr)

Add-PgFixture $Wave1 "dataflow2_x64_o2" "dataflow2.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "dataflow2_x86_o2" "dataflow2.c" "x86" "O2" "exe"

Add-PgFixture $Wave1 "decomp_x64_o2" "decomp.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "decomp_x64_od" "decomp.c" "x64" "Od" "exe"
Add-PgFixture $Wave1 "decomp_x86_o2" "decomp.c" "x86" "O2" "exe"
Add-PgFixture $Wave1 "decomp_x86_od" "decomp.c" "x86" "Od" "exe"
Add-PgFixture $Wave1 "cfg_x64_o2"    "cfg.c"    "x64" "O2" "exe" -CFlags @("/guard:cf") -LFlags @("/guard:cf")
Add-PgFixture $Wave1 "cfg_x86_o2"    "cfg.c"    "x86" "O2" "exe" -CFlags @("/guard:cf") -LFlags @("/guard:cf")

Add-PgFixture $Wave1 "diff_a_x64_o2" "diff_a.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "diff_b_x64_o2" "diff_b.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "diff_a_x86_o2" "diff_a.c" "x86" "O2" "exe"
Add-PgFixture $Wave1 "diff_b_x86_o2" "diff_b.c" "x86" "O2" "exe"

# ---- 3. Emulator PE fixtures ----
Add-PgFixture $Wave1 "emu_threads_x64"  "emu_threads.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "emu_cppeh_x64"    "emu_cppeh.cpp" "x64" "O2" "exe" -CFlags @("/EHsc")
Add-PgFixture $Wave1 "emu_hello_md_x64" "emu_hello.c"   "x64" "O2" "exe" -CFlags @("/MD")
Add-PgFixture $Wave1 "emu_behave_x64"   "emu_behave.c"  "x64" "O2" "exe" -LFlags @("advapi32.lib")
Add-PgFixture $Wave1 "emu_tpool_x64"    "emu_tpool.c"   "x64" "O2" "exe"

Add-PgFixture $Wave1 "emu_func_x64_o2"  "emu_func.c"    "x64" "O2" "exe" -CFlags @("/GS-")
Add-PgFixture $Wave1 "emu_func_x64_od"  "emu_func.c"    "x64" "Od" "exe" -CFlags @("/GS-")

Add-PgFixture $Wave1 "emu_net_x64"      "emu_net.c"     "x64" "O2" "exe" -LFlags @("ws2_32.lib", "advapi32.lib", "user32.lib", "ole32.lib")
Add-PgFixture $Wave1 "emu_inet_x64"     "emu_inet.c"    "x64" "O2" "exe" -LFlags @("wininet.lib", "winhttp.lib")
Add-PgFixture $Wave1 "emu_sched_x64"    "emu_sched.c"   "x64" "O2" "exe"

Add-PgFixture $Wave1 "emu_sys_nocrt"    "emu_sys_nocrt.c" "x64" "Od" "exe" -CFlags @("/GS-") -LFlags @("/NODEFAULTLIB", "/ENTRY:start", "/SUBSYSTEM:CONSOLE", "kernel32.lib", "advapi32.lib")
Add-PgFixture $Wave1 "emu_sys_hello"    "emu_sys_hello.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "emu_sys_files"    "emu_sys_files.c" "x64" "O2" "exe"

Add-PgFixture $Wave1 "emu_nocrt_x64"    "emu_nocrt.c"   "x64" "O2" "exe" -CFlags @("/GS-") -LFlags @("/NODEFAULTLIB", "/ENTRY:emu_start", "/SUBSYSTEM:CONSOLE", "kernel32.lib")
Add-PgFixture $Wave1 "emu_hello_x64"    "emu_hello.c"   "x64" "O2" "exe"

# ---- 4. entrymain / exprs / flags / hashimp / il2cpp / partreg / stackreg / structure / structure2 / xprog ----
foreach ($arch in @("x64", "x86")) {
    Add-PgFixture $Wave1 "entrymain_win_$arch"      "entrymain.c" $arch "O2" "exe" -CFlags @("/DEM_WINMAIN")  -LFlags @("/SUBSYSTEM:WINDOWS")
    Add-PgFixture $Wave1 "entrymain_wwin_$arch"     "entrymain.c" $arch "O2" "exe" -CFlags @("/DEM_WWINMAIN") -LFlags @("/SUBSYSTEM:WINDOWS")
    Add-PgFixture $Wave1 "entrymain_wmain_$arch"    "entrymain.c" $arch "O2" "exe" -CFlags @("/DEM_WMAIN")
    Add-PgFixture $Wave1 "entrymain_dll_$arch"      "entrymain.c" $arch "O2" "dll" -CFlags @("/LD", "/DEM_DLLMAIN")
    Add-PgFixture $Wave1 "entrymain_win_md_$arch"   "entrymain.c" $arch "O2" "exe" -CFlags @("/MD", "/DEM_WINMAIN")  -LFlags @("/SUBSYSTEM:WINDOWS")
    Add-PgFixture $Wave1 "entrymain_wwin_md_$arch"  "entrymain.c" $arch "O2" "exe" -CFlags @("/MD", "/DEM_WWINMAIN") -LFlags @("/SUBSYSTEM:WINDOWS")
    Add-PgFixture $Wave1 "entrymain_wmain_md_$arch" "entrymain.c" $arch "O2" "exe" -CFlags @("/MD", "/DEM_WMAIN")
    Add-PgFixture $Wave1 "entrymain_dll_md_$arch"   "entrymain.c" $arch "O2" "dll" -CFlags @("/LD", "/MD", "/DEM_DLLMAIN")
}
Add-PgFixture $Wave1 "entrymain_win_od_x64" "entrymain.c" "x64" "Od" "exe" -CFlags @("/DEM_WINMAIN") -LFlags @("/SUBSYSTEM:WINDOWS")
Add-PgFixture $Wave1 "entrymain_dll_od_x64" "entrymain.c" "x64" "Od" "dll" -CFlags @("/LD", "/DEM_DLLMAIN")

Add-PgFixture $Wave1 "exprs_x64_o2"      "exprs.c"      "x64" "O2" "exe"
Add-PgFixture $Wave1 "exprs_x86_o2"      "exprs.c"      "x86" "O2" "exe"
Add-PgFixture $Wave1 "flags_x64_o2"      "flags.c"      "x64" "O2" "exe"
Add-PgFixture $Wave1 "flags_x86_o2"      "flags.c"      "x86" "O2" "exe"
Add-PgFixture $Wave1 "hashimp_x64_o2"    "hashimp.cpp"  "x64" "O2" "exe"
Add-PgFixture $Wave1 "hashimp_x86_o2"    "hashimp.cpp"  "x86" "O2" "exe"
Add-PgFixture $Wave1 "partreg_x64_o2"    "partreg.c"    "x64" "O2" "exe"
Add-PgFixture $Wave1 "partreg_x86_o2"    "partreg.c"    "x86" "O2" "exe"
Add-PgFixture $Wave1 "stackreg_x64_o2"   "stackreg.c"   "x64" "O2" "exe"
Add-PgFixture $Wave1 "stackreg_x86_o2"   "stackreg.c"   "x86" "O2" "exe"
Add-PgFixture $Wave1 "structure_x64_o2"  "structure.c"  "x64" "O2" "exe"
Add-PgFixture $Wave1 "structure_x86_o2"  "structure.c"  "x86" "O2" "exe"
Add-PgFixture $Wave1 "structure2_x64_o2" "structure2.c" "x64" "O2" "exe"
Add-PgFixture $Wave1 "structure2_x86_o2" "structure2.c" "x86" "O2" "exe"

$il2Hdr = Join-Path $FxSrc "il2cpp_model.h"
foreach ($v in @(240, 242, 245, 271, 272, 290, 291, 310, 350, 380, 390)) {
    Add-PgFixture $Wave1 "il2fx_v${v}_x64" "il2cpp_fx.c" "x64" "O2" "dll" -CFlags @("/LD", "/DIL2_VER=$v") -ExtraDeps @($il2Hdr)
}
foreach ($v in @(242, 290, 390)) {
    Add-PgFixture $Wave1 "il2fx_v${v}_x86" "il2cpp_fx.c" "x86" "O2" "dll" -CFlags @("/LD", "/DIL2_VER=$v") -ExtraDeps @($il2Hdr)
}

foreach ($arch in @("x64", "x86")) {
    Add-PgFixture $Wave1 "dynimp_${arch}_o2" "dynimp.c"   $arch "O2" "exe"
    Add-PgFixture $Wave1 "tabdll_${arch}_o2" "tabdll.cpp" $arch "O2" "dll" -CFlags @("/LD")
    Add-PgFixture $Wave2 "xprog_${arch}_o2"  "xprog.c"    $arch "O2" "exe" -LFlags @((Join-Path $FixDir "dll_${arch}_o2.lib")) -ExtraDeps @((Join-Path $FixDir "dll_${arch}_o2.dll"))
    Add-PgFixture $Wave2 "tabuse_${arch}_o2" "tabuse.cpp" $arch "O2" "exe" -LFlags @((Join-Path $FixDir "tabdll_${arch}_o2.lib")) -ExtraDeps @((Join-Path $FixDir "tabdll_${arch}_o2.dll"))
}

# ---- 5. pdb.cmake extra dumps (Wave 2: after Wave 1 PDBs) ----
foreach ($name in @("basic_x64_o2", "basic_x86_o2", "cpp_x64_o2", "cpp_x86_o2", "dll_x64_o2")) {
    $pdb = Join-Path $FixDir "$name.pdb"
    $steps = @(
        (New-Step $Tools.Pdbutil @("dump", "--types", "--ids", $pdb) -Stdout (Join-Path $FixDir "$name.types.txt")),
        (New-Step $Tools.Pdbutil @("dump", "--publics", $pdb)        -Stdout (Join-Path $FixDir "$name.publics.txt")),
        (New-Step $Tools.Pdbutil @("dump", "--globals", $pdb)        -Stdout (Join-Path $FixDir "$name.globals.txt")),
        (New-Step $Tools.Pdbutil @("dump", "--modules", $pdb)        -Stdout (Join-Path $FixDir "$name.modules.txt")),
        (New-Step $Tools.Pdbutil @("dump", "--l", "--il", $pdb)      -Stdout (Join-Path $FixDir "$name.lines.txt"))
    )
    $outs = @("types", "publics", "globals", "modules", "lines") | ForEach-Object { Join-Path $FixDir "$name.$_.txt" }
    Add-Task $Wave2 "pdb:$name" @($pdb) $outs $steps
}

# ---- 6. pe_extra.cmake ----
$resOut = Join-Path $FixDir "res_x64.exe"
$resRes = Join-Path $FixDir "res.res"
$resObj = Join-Path $FixDir "res_x64.obj"
Add-Task $Wave1 "pe_extra:res_x64" @(
    (Join-Path $FxSrc "res.c"),
    (Join-Path $FxSrc "res.rc"),
    (Join-Path $FxSrc "res.manifest"),
    (Join-Path $DataSrc "res.ico")
) @($resOut) @(
    (New-Step $Tools.Rc @("-no-preprocess", "/I", $FxSrc, "/I", $DataSrc, "/FO", $resRes, (Join-Path $FxSrc "res.rc"))),
    (New-Step $Tools.ClangCl @("-nologo", "--target=x86_64-pc-windows-msvc", "/O2", "/MT", "-Fo$resObj", "-Fe$resOut", (Join-Path $FxSrc "res.c"), "-fuse-ld=lld", "/link", "/INCREMENTAL:NO", $resRes))
)

# ---- 7. sigs.cmake ----
foreach ($arch in @("x64", "x86")) {
    $triple = if ($arch -eq "x86") { "i686-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
    $obj = Join-Path $FixDir "siglib_$arch.obj"
    $lib = Join-Path $FixDir "siglib_$arch.lib"
    $exe = Join-Path $FixDir "sigmain_$arch.exe"
    $map = Join-Path $FixDir "sigmain_$arch.map"
    $mobj = Join-Path $FixDir "sigmain_$arch.obj"
    Add-Task $Wave1 "sigs:$arch" @((Join-Path $SigSrc "siglib.c"), (Join-Path $SigSrc "sigmain.c")) @($obj, $lib, $exe, $map) @(
        (New-Step $Tools.ClangCl @("-nologo", "--target=$triple", "/c", "/O2", "/Gy", "/MT", "-Fo$obj", (Join-Path $SigSrc "siglib.c"))),
        (New-Step $Tools.Lib @("/nologo", "/out:$lib", $obj)),
        (New-Step $Tools.ClangCl @("-nologo", "--target=$triple", "/O2", "/MT", "-Fo$mobj", "-Fe$exe", (Join-Path $SigSrc "sigmain.c"), "-fuse-ld=lld", "/link", $lib, "/MAP:$map", "/OPT:REF", "/OPT:ICF", "/INCREMENTAL:NO"))
    )
}

# ---- 8. raw.cmake ----
Add-Task $Wave1 "raw:raw32" @((Join-Path $FxSrc "raw32.c"), (Join-Path $FxSrc "raw.ld")) @(
    (Join-Path $FixDir "raw32.elf"), (Join-Path $FixDir "raw32.bin"), (Join-Path $FixDir "raw32.hex"),
    (Join-Path $FixDir "raw32.srec"), (Join-Path $FixDir "raw32.nm.txt")
) @(
    (New-Step $Tools.Clang @("--target=i686-unknown-none-elf", "-ffreestanding", "-fno-pic", "-fno-stack-protector", "-O1", "-fno-asynchronous-unwind-tables", "-c", (Join-Path $FxSrc "raw32.c"), "-o", (Join-Path $FixDir "raw32.o"))),
    (New-Step $Tools.LdLld @("-m", "elf_i386", "-static", "-T", (Join-Path $FxSrc "raw.ld"), "-e", "_start", "-o", (Join-Path $FixDir "raw32.elf"), (Join-Path $FixDir "raw32.o"))),
    (New-Step $Tools.Objcopy @("-O", "binary", (Join-Path $FixDir "raw32.elf"), (Join-Path $FixDir "raw32.bin"))),
    (New-Step $Tools.Objcopy @("-O", "ihex", (Join-Path $FixDir "raw32.elf"), (Join-Path $FixDir "raw32.hex"))),
    (New-Step $Tools.Objcopy @("-O", "srec", (Join-Path $FixDir "raw32.elf"), (Join-Path $FixDir "raw32.srec"))),
    (New-Step $Tools.Nm @((Join-Path $FixDir "raw32.elf")) -Stdout (Join-Path $FixDir "raw32.nm.txt"))
)

foreach ($pair in @(@("boot16", "0x7C00"), @("optrom16", "0"))) {
    $rname = $pair[0]; $rbase = $pair[1]
    $ro = Join-Path $FixDir "$rname.o"
    $relf = Join-Path $FixDir "$rname.elf"
    $rbin = Join-Path $FixDir "$rname.bin"
    $rnm = Join-Path $FixDir "$rname.nm.txt"
    Add-Task $Wave1 "raw:$rname" @((Join-Path $FxSrc "$rname.S")) @($rbin, $rnm) @(
        (New-Step $Tools.Clang @("--target=i386-unknown-none-elf", "-c", (Join-Path $FxSrc "$rname.S"), "-o", $ro)),
        (New-Step $Tools.LdLld @("-m", "elf_i386", "-static", "--image-base=0", "-Ttext=$rbase", "-e", "_start", "-o", $relf, $ro)),
        (New-Step $Tools.LdLld @("-m", "elf_i386", "-static", "--image-base=0", "-Ttext=$rbase", "-e", "_start", "--oformat", "binary", "-o", $rbin, $ro)),
        (New-Step $Tools.Nm @($relf) -Stdout $rnm)
    )
}

# ---- 9. types.cmake ----
foreach ($pair in @(
    @("win64", "x86_64-pc-windows-msvc"),
    @("win32", "i686-pc-windows-msvc"),
    @("sysv64", "x86_64-linux-gnu"),
    @("sysv32", "i686-linux-gnu"),
    @("darwin64", "x86_64-apple-macos11"),
    @("darwin32", "i386-apple-darwin")
)) {
    $abi = $pair[0]; $triple = $pair[1]
    $out = Join-Path $FixDir "types_layout.$abi.txt"
    Add-Task $Wave1 "types:$abi" @((Join-Path $FxSrc "types_layout.h")) @($out) @(
        (New-Step $Tools.Clang @("--target=$triple", "-fsyntax-only", "-x", "c", "-Xclang", "-fdump-record-layouts-complete", (Join-Path $FxSrc "types_layout.h")) -Stdout $out)
    )
}

# ---- 10. elf.cmake ----
function Add-ElfCc($Wave, [string]$Out, [string]$Src, [string]$Triple, [string[]]$Flags, [bool]$WithNm = $false) {
    $obj = Join-Path $FixDir $Out
    $srcPath = Join-Path $FxSrc $Src
    $steps = @((New-Step $Tools.Clang (@("--target=$Triple", "-ffreestanding", "-fno-stack-protector") + $Flags + @("-c", $srcPath, "-o", $obj))))
    $outs = @($obj)
    if ($WithNm) {
        $nmOut = "$obj.nm.txt"
        $steps += (New-Step $Tools.Nm @("-n", "--defined-only", "-S", $obj) -Stdout $nmOut)
        $outs += $nmOut
    }
    Add-Task $Wave "elf_cc:$Out" @($srcPath) $outs $steps
}

function Add-ElfLd($Wave, [string]$Out, [string[]]$InNames, [string[]]$Flags, [string[]]$SrcDeps = @()) {
    $bin = Join-Path $FixDir $Out
    $nmOut = "$bin.nm.txt"
    $ins = @($InNames | ForEach-Object { Join-Path $FixDir $_ })
    $deps = $ins + @($SrcDeps | ForEach-Object { Join-Path $FxSrc $_ })
    Add-Task $Wave "elf_ld:$Out" $deps @($bin, $nmOut) @(
        (New-Step $Tools.LdLld ($Flags + $ins + @("-o", $bin))),
        (New-Step $Tools.Nm @("-n", "--defined-only", "-S", $bin) -Stdout $nmOut)
    )
}

function Add-ElfStrip($Wave, [string]$Out, [string]$InName, [string[]]$Flags) {
    $dst = Join-Path $FixDir $Out
    $src = Join-Path $FixDir $InName
    Add-Task $Wave "elf_strip:$Out" @($src) @($dst) @(
        (New-Step $Tools.Objcopy ($Flags + @($src, $dst)))
    )
}

foreach ($arch in @("x64", "x86")) {
    $t = if ($arch -eq "x64") { "x86_64-linux-gnu" } else { "i686-linux-gnu" }
    $interp = if ($arch -eq "x64") { "/lib64/ld-linux-x86-64.so.2" } else { "/lib/ld-linux.so.2" }
    $ibt = if ($arch -eq "x64") { @("-fcf-protection=branch") } else { @() }

    Add-ElfCc $Wave1 "elf_basic_${arch}_eh.o"   "elf_basic.c" $t @("-O2", "-fno-pic", "-fasynchronous-unwind-tables") $true
    Add-ElfCc $Wave1 "elf_basic_${arch}_noeh.o" "elf_basic.c" $t @("-O2", "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables")
    Add-ElfCc $Wave1 "elf_basic_${arch}_od.o"   "elf_basic.c" $t @("-O0", "-fno-pic", "-fasynchronous-unwind-tables")
    Add-ElfCc $Wave1 "elf_basic_${arch}_pic.o"  "elf_basic.c" $t @("-O2", "-fPIE", "-fasynchronous-unwind-tables")
    Add-ElfCc $Wave1 "elf_lib_${arch}.o"        "elf_lib.c"   $t @("-O2", "-fPIC", "-fasynchronous-unwind-tables")
    Add-ElfCc $Wave1 "elf_dyn_${arch}.o"        "elf_dyn.c"   $t (@("-O2", "-fPIE", "-fasynchronous-unwind-tables") + $ibt)

    Add-ElfLd $Wave2 "elf_basic_${arch}.elf"      @("elf_basic_${arch}_eh.o")   @("-e", "_start", "--eh-frame-hdr", "--build-id=sha1")
    Add-ElfLd $Wave2 "elf_basic_${arch}_noeh.elf" @("elf_basic_${arch}_noeh.o") @("-e", "_start")
    Add-ElfLd $Wave2 "elf_basic_${arch}_od.elf"   @("elf_basic_${arch}_od.o")   @("-e", "_start", "--eh-frame-hdr")
    Add-ElfLd $Wave2 "elf_basic_${arch}_pie.elf"  @("elf_basic_${arch}_pic.o")  @("-pie", "--no-dynamic-linker", "-e", "_start", "--eh-frame-hdr")
    Add-ElfLd $Wave2 "libfx_${arch}.so"           @("elf_lib_${arch}.o")        @("-shared", "--version-script", (Join-Path $FxSrc "elf_lib.map"), "-soname", "libfx.so", "--eh-frame-hdr") @("elf_lib.map")

    Add-ElfStrip $Wave3 "elf_basic_${arch}_strip.elf"      "elf_basic_${arch}.elf"      @("--strip-all")
    Add-ElfStrip $Wave3 "elf_basic_${arch}_noeh_strip.elf" "elf_basic_${arch}_noeh.elf" @("--strip-all")
    Add-ElfStrip $Wave3 "elf_basic_${arch}_pie_strip.elf"  "elf_basic_${arch}_pie.elf"  @("--strip-all")

    # elf_dyn + its two stripped variants in one Wave 3 task (depends on libfx_${arch}.so from Wave 2)
    $dynBin = Join-Path $FixDir "elf_dyn_${arch}.elf"
    $dynNm = "$dynBin.nm.txt"
    $dynStrip = Join-Path $FixDir "elf_dyn_${arch}_strip.elf"
    $dynNosec = Join-Path $FixDir "elf_dyn_${arch}_nosec.elf"
    Add-Task $Wave3 "elf_dyn:$arch" @((Join-Path $FixDir "elf_dyn_${arch}.o"), (Join-Path $FixDir "libfx_${arch}.so")) @($dynBin, $dynNm, $dynStrip, $dynNosec) @(
        (New-Step $Tools.LdLld @("-pie", "-e", "_start", "--dynamic-linker", $interp, "--eh-frame-hdr", "--build-id=sha1", (Join-Path $FixDir "elf_dyn_${arch}.o"), (Join-Path $FixDir "libfx_${arch}.so"), "-o", $dynBin)),
        (New-Step $Tools.Nm @("-n", "--defined-only", "-S", $dynBin) -Stdout $dynNm),
        (New-Step $Tools.Objcopy @("--strip-all", $dynBin, $dynStrip)),
        (New-Step $Tools.Objcopy @("--strip-sections", $dynBin, $dynNosec))
    )

    $a1 = Join-Path $FixDir "libfx_${arch}.a"
    $a2 = Join-Path $FixDir "libfx_${arch}_bsd.a"
    Add-Task $Wave2 "elf_ar:$arch" @((Join-Path $FixDir "elf_basic_${arch}_eh.o"), (Join-Path $FixDir "elf_lib_${arch}.o")) @($a1, $a2) @(
        @{ Op = "rm"; Paths = @($a1, $a2) },
        (New-Step $Tools.Ar @("rcs", $a1, (Join-Path $FixDir "elf_basic_${arch}_eh.o"), (Join-Path $FixDir "elf_lib_${arch}.o"))),
        (New-Step $Tools.Ar @("--format=bsd", "rcs", $a2, (Join-Path $FixDir "elf_basic_${arch}_eh.o"), (Join-Path $FixDir "elf_lib_${arch}.o")))
    )

    # COFF objects + libs
    $ct = if ($arch -eq "x64") { "x86_64-pc-windows-msvc" } else { "i686-pc-windows-msvc" }
    $cm = if ($arch -eq "x64") { "x64" } else { "x86" }
    foreach ($v in @("basic", "extra", "bigobj")) {
        $csrc = if ($v -eq "extra") { "coff_extra.c" } else { "elf_basic.c" }
        $cextra = if ($v -eq "bigobj") { @("/bigobj") } else { @() }
        $cout = Join-Path $FixDir "coff_${v}_${arch}.obj"
        $cnm = "$cout.nm.txt"
        Add-Task $Wave1 "coff:${v}_$arch" @((Join-Path $FxSrc $csrc)) @($cout, $cnm) @(
            (New-Step $Tools.ClangCl (@("-nologo", "--target=$ct", "/c", "/O2", "/GS-", "/Gy", "/Zl") + $cextra + @("-Fo$cout", (Join-Path $FxSrc $csrc)))),
            (New-Step $Tools.Nm @("-n", "--defined-only", "-S", $cout) -Stdout $cnm)
        )
    }
    $fxcoff = Join-Path $FixDir "fxcoff_${arch}.lib"
    $fximp = Join-Path $FixDir "fximp_${arch}.lib"
    Add-Task $Wave2 "coff_lib:$arch" @((Join-Path $FixDir "coff_basic_${arch}.obj"), (Join-Path $FixDir "coff_extra_${arch}.obj"), (Join-Path $FxSrc "fximp.def")) @($fxcoff, $fximp) @(
        (New-Step $Tools.Lib @("-nologo", "/out:$fxcoff", (Join-Path $FixDir "coff_basic_${arch}.obj"), (Join-Path $FixDir "coff_extra_${arch}.obj"))),
        (New-Step $Tools.Lib @("-nologo", "/machine:$cm", "/def:$(Join-Path $FxSrc 'fximp.def')", "/out:$fximp"))
    )

    # ELF C++ (Itanium RTTI / EH)
    Add-ElfCc $Wave1 "elf_cpp_${arch}.o"     "elf_cpp.cpp"  $t @("-O2", "-fno-pic", "-fexceptions", "-frtti", "-fasynchronous-unwind-tables")
    Add-ElfCc $Wave1 "elf_cppabi_${arch}.o"  "elf_cppabi.c" $t @("-O2", "-fno-pic")
    Add-ElfCc $Wave1 "elf_cpp_${arch}_pic.o" "elf_cpp.cpp"  $t @("-O2", "-fPIC", "-fexceptions", "-frtti", "-fasynchronous-unwind-tables")
    Add-ElfLd $Wave2 "elf_cpp_${arch}.elf"   @("elf_cpp_${arch}.o", "elf_cppabi_${arch}.o") @("-e", "_start", "--eh-frame-hdr")
    Add-ElfStrip $Wave3 "elf_cpp_${arch}_strip.elf" "elf_cpp_${arch}.elf" @("--strip-all")
    Add-ElfLd $Wave2 "libfxcpp_${arch}.so"   @("elf_cpp_${arch}_pic.o") @("-shared", "--eh-frame-hdr", "-soname", "libfxcpp.so")

    # ELF low-level
    Add-ElfCc $Wave1 "elf_lowlevel_${arch}.o" "elf_lowlevel.c" $t @("-O2", "-fno-pic")
    Add-ElfLd $Wave2 "elf_lowlevel_${arch}.elf" @("elf_lowlevel_${arch}.o") @("-e", "_start")
}

Add-ElfLd $Wave3 "elf_dyn_x64_ibt.elf" @("elf_dyn_x64.o", "libfx_x64.so") @("-pie", "-z", "now", "-z", "force-ibt", "-e", "_start", "--dynamic-linker", "/lib64/ld-linux-x86-64.so.2")

# ELF DWARF attach chain (all in one task for simplicity; independent of other waves)
$edO = Join-Path $FixDir "elf_dwarf_x64.o"
$edElf = Join-Path $FixDir "elf_dwarf_x64.elf"
$edNm = "$edElf.nm.txt"
$edNosym = Join-Path $FixDir "elf_dwarf_x64_nosym.elf"
$edZlib = Join-Path $FixDir "elf_dwarf_x64_zlib.elf"
$edZstd = Join-Path $FixDir "elf_dwarf_x64_zstd.elf"
$edDbg = Join-Path $FixDir "elf_dwarf_x64.debug"
$edLink = Join-Path $FixDir "elf_dwarf_x64_link.elf"
Add-Task $Wave1 "elf_dwarf_x64" @((Join-Path $FxSrc "elf_basic.c")) @($edO, $edElf, $edNm, $edNosym, $edZlib, $edZstd, $edDbg, $edLink) @(
    (New-Step $Tools.Clang @("--target=x86_64-linux-gnu", "-ffreestanding", "-fno-stack-protector", "-O2", "-g", "-fno-pic", "-fno-asynchronous-unwind-tables", "-c", (Join-Path $FxSrc "elf_basic.c"), "-o", $edO)),
    (New-Step $Tools.LdLld @("-e", "_start", $edO, "-o", $edElf)),
    (New-Step $Tools.Nm @("-n", "--defined-only", "-S", $edElf) -Stdout $edNm),
    (New-Step $Tools.Objcopy @("--strip-unneeded", "--keep-section=.debug_*", $edElf, $edNosym)),
    (New-Step $Tools.Objcopy @("--compress-debug-sections=zlib", $edNosym, $edZlib)),
    (New-Step $Tools.Objcopy @("--compress-debug-sections=zstd", $edNosym, $edZstd)),
    (New-Step $Tools.Objcopy @("--only-keep-debug", $edElf, $edDbg) -Cwd $FixDir),
    (New-Step $Tools.Objcopy @("--strip-all", "--add-gnu-debuglink=elf_dwarf_x64.debug", $edElf, $edLink) -Cwd $FixDir)
)

# ---- 11. macho.cmake (+ libfxmacho.a from elf.cmake) ----
$MachoCFlags = @("-ffreestanding", "-fasynchronous-unwind-tables", "-fno-stack-protector")

function Add-MachoObj($Wave, [string]$Name, [string]$Src, [string]$Triple, [string]$Opt, [string[]]$Extra = @()) {
    $obj = Join-Path $FixDir "$Name.o"
    $nm = "$obj.nm.txt"
    $srcPath = Join-Path $FxSrc $Src
    Add-Task $Wave "macho_obj:$Name" @($srcPath) @($obj, $nm) @(
        (New-Step $Tools.Clang (@("--target=$Triple", $Opt) + $MachoCFlags + $Extra + @("-c", $srcPath, "-o", $obj))),
        (New-Step $Tools.Nm @($obj) -Stdout $nm)
    )
}

function Add-MachoLink($Wave, [string]$Name, [string]$ObjName, [string]$Ext, [string]$MinOs, [string[]]$Extra = @()) {
    $obj = Join-Path $FixDir $ObjName
    $out = Join-Path $FixDir "$Name.$Ext"
    $stripped = Join-Path $FixDir "$Name.stripped"
    $nm = Join-Path $FixDir "$Name.nm.txt"
    Add-Task $Wave "macho_ld:$Name" @($obj) @($out, $stripped, $nm) @(
        (New-Step $Tools.Ld64 (@("-arch", "x86_64", "-platform_version", "macos", $MinOs, $MinOs, "-undefined", "dynamic_lookup") + $Extra + @($obj, "-o", $out))),
        (New-Step $Tools.Nm @($out) -Stdout $nm),
        (New-Step $Tools.Strip @($out, "-o", $stripped))
    )
}

Add-MachoObj $Wave1 "macho_basic_x64_o2"   "macho_basic.c" "x86_64-apple-macos11"  "-O2"
Add-MachoObj $Wave1 "macho_basic_x64_o0"   "macho_basic.c" "x86_64-apple-macos11"  "-O0"
Add-MachoObj $Wave1 "macho_basic_x64_bare" "macho_basic.c" "x86_64-apple-macos11"  "-O2" @("-fno-asynchronous-unwind-tables", "-fno-unwind-tables")
Add-MachoObj $Wave1 "macho_basic_i386_o2"  "macho_basic.c" "i386-apple-macos10.13" "-O2"
Add-MachoObj $Wave1 "macho_dylib_x64"      "macho_dylib.c" "x86_64-apple-macos11"  "-O2"
Add-MachoObj $Wave1 "macho_objc_x64"       "macho_objc.m"  "x86_64-apple-macos11"  "-O2" @("-fobjc-runtime=macosx")
Add-MachoObj $Wave1 "macho_objc_i386"      "macho_objc.m"  "i386-apple-macos10.13" "-O2" @("-fobjc-runtime=macosx-fragile")
Add-MachoObj $Wave1 "macho_dsym_x64"       "macho_basic.c" "x86_64-apple-macos11"  "-O1" @("-g")

Add-MachoLink $Wave2 "macho_basic_x64_o2"   "macho_basic_x64_o2.o"   "macho" "11.0" @("-e", "_start")
Add-MachoLink $Wave2 "macho_basic_x64_o0"   "macho_basic_x64_o0.o"   "macho" "11.0" @("-e", "_start")
Add-MachoLink $Wave2 "macho_basic_x64_cf"   "macho_basic_x64_o2.o"   "macho" "13.0" @("-e", "_start", "-fixup_chains")
Add-MachoLink $Wave2 "macho_basic_x64_nofs" "macho_basic_x64_o2.o"   "macho" "11.0" @("-e", "_start", "-no_function_starts")
Add-MachoLink $Wave2 "macho_basic_x64_bare" "macho_basic_x64_bare.o" "macho" "11.0" @("-e", "_start", "-no_function_starts", "-exported_symbol", "_start")
Add-MachoLink $Wave2 "macho_dylib_x64"      "macho_dylib_x64.o"      "dylib" "11.0" @("-dylib", "-install_name", "/usr/local/lib/libfx.dylib")
Add-MachoLink $Wave2 "macho_objc_x64"       "macho_objc_x64.o"       "macho" "11.0" @("-e", "_start")
Add-MachoLink $Wave2 "macho_objc_x64_cf"    "macho_objc_x64.o"       "macho" "13.0" @("-e", "_start", "-fixup_chains")
Add-MachoLink $Wave2 "macho_dsym_x64"       "macho_dsym_x64.o"       "macho" "11.0" @("-e", "_start")
Add-MachoLink $Wave2 "macho_dsym_x64_other" "macho_dsym_x64.o"       "macho" "11.0" @("-e", "_start", "-no_function_starts")

$libfxmacho = Join-Path $FixDir "libfxmacho.a"
Add-Task $Wave2 "macho:libfxmacho.a" @((Join-Path $FixDir "macho_basic_x64_o2.o"), (Join-Path $FixDir "macho_dylib_x64.o")) @($libfxmacho) @(
    @{ Op = "rm"; Paths = @($libfxmacho) },
    (New-Step $Tools.Ar @("--format=darwin", "rcs", $libfxmacho, (Join-Path $FixDir "macho_basic_x64_o2.o"), (Join-Path $FixDir "macho_dylib_x64.o")))
)

Add-Task $Wave3 "macho:fat" @((Join-Path $FixDir "macho_basic_x64_o2.macho"), (Join-Path $FixDir "macho_basic_i386_o2.o")) @((Join-Path $FixDir "macho_fat.macho")) @(
    (New-Step $Tools.Lipo @("-create", (Join-Path $FixDir "macho_basic_x64_o2.macho"), (Join-Path $FixDir "macho_basic_i386_o2.o"), "-output", (Join-Path $FixDir "macho_fat.macho")))
)

$dsymGoodDir = Join-Path $FixDir "macho_dsym_x64.stripped.dSYM\Contents\Resources\DWARF"
$dsymBadDir = Join-Path $FixDir "macho_dsym_x64_other.stripped.dSYM\Contents\Resources\DWARF"
$dsymGood = Join-Path $dsymGoodDir "macho_dsym_x64.stripped"
$dsymBad = Join-Path $dsymBadDir "macho_dsym_x64_other.stripped"
$dsymBundle = Join-Path $FixDir "macho_dsym_x64.macho.dSYM"
$dsymSrcFile = Join-Path $dsymBundle "Contents\Resources\DWARF\macho_dsym_x64.macho"
Add-Task $Wave3 "macho:dsym" @((Join-Path $FixDir "macho_dsym_x64.macho"), (Join-Path $FixDir "macho_dsym_x64.o")) @($dsymGood, $dsymBad) @(
    (New-Step $Tools.Dsymutil @((Join-Path $FixDir "macho_dsym_x64.macho"), "-o", $dsymBundle)),
    @{ Op = "mkdir"; Paths = @($dsymGoodDir, $dsymBadDir) },
    @{ Op = "copy"; Src = $dsymSrcFile; Dst = $dsymGood },
    @{ Op = "copy"; Src = $dsymSrcFile; Dst = $dsymBad }
)

# ---- 12. arm.cmake ----
function Add-ArmElfCc($Wave, [string]$Out, [string]$Src, [string]$Triple, [string[]]$Flags, [bool]$WithNm = $false) {
    $obj = Join-Path $ArmDir $Out
    $srcPath = Join-Path $ArmSrc $Src
    $steps = @((New-Step $Tools.Clang (@("--target=$Triple", "-ffreestanding", "-fno-stack-protector") + $Flags + @("-c", $srcPath, "-o", $obj))))
    $outs = @($obj)
    if ($WithNm) {
        $nmOut = "$obj.nm.txt"
        $steps += (New-Step $Tools.Nm @("-n", "--defined-only", "-S", $obj) -Stdout $nmOut)
        $outs += $nmOut
    }
    Add-Task $Wave "arm_cc:$Out" @($srcPath) $outs $steps
}

function Add-ArmElfLd($Wave, [string]$Out, [string[]]$InNames, [string[]]$Flags) {
    $bin = Join-Path $ArmDir $Out
    $nmOut = "$bin.nm.txt"
    $ins = @($InNames | ForEach-Object { Join-Path $ArmDir $_ })
    Add-Task $Wave "arm_ld:$Out" $ins @($bin, $nmOut) @(
        (New-Step $Tools.LdLld ($Flags + $ins + @("-o", $bin))),
        (New-Step $Tools.Nm @("-n", "--defined-only", "-S", $bin) -Stdout $nmOut)
    )
}

Add-ArmElfCc $Wave1 "arm64_obj.o"   "arm_basic.c" "aarch64-linux-gnu" @("-O2", "-fno-pic", "-fasynchronous-unwind-tables") $true
Add-ArmElfCc $Wave1 "arm64_pie.o"   "arm_basic.c" "aarch64-linux-gnu" @("-O2", "-fPIE", "-fasynchronous-unwind-tables")
Add-ArmElfCc $Wave1 "arm64_dwarf.o" "arm_basic.c" "aarch64-linux-gnu" @("-O2", "-g", "-fno-pic", "-fasynchronous-unwind-tables")
Add-ArmElfCc $Wave1 "arm64_lib.o"   "arm_lib.c"   "aarch64-linux-gnu" @("-O2", "-fPIC", "-fasynchronous-unwind-tables")
Add-ArmElfCc $Wave1 "arm64_dyn.o"   "arm_dyn.c"   "aarch64-linux-gnu" @("-O2", "-fPIE", "-fasynchronous-unwind-tables")

Add-ArmElfLd $Wave2 "arm64_static.elf" @("arm64_obj.o")   @("-e", "_start", "--eh-frame-hdr", "--build-id=sha1")
Add-ArmElfLd $Wave2 "arm64_pie.elf"    @("arm64_pie.o")   @("-pie", "--no-dynamic-linker", "-e", "_start", "--eh-frame-hdr")
Add-ArmElfLd $Wave2 "arm64_dwarf.elf"  @("arm64_dwarf.o") @("-e", "_start", "--eh-frame-hdr")
Add-ArmElfLd $Wave2 "arm64_shared.so"  @("arm64_lib.o")   @("-shared", "-soname", "libarmfx.so", "--eh-frame-hdr")

Add-Task $Wave3 "arm:arm64_stripped.elf" @((Join-Path $ArmDir "arm64_static.elf")) @((Join-Path $ArmDir "arm64_stripped.elf")) @(
    (New-Step $Tools.Objcopy @("--strip-all", (Join-Path $ArmDir "arm64_static.elf"), (Join-Path $ArmDir "arm64_stripped.elf")))
)
Add-ArmElfLd $Wave3 "arm64_dyn.elf" @("arm64_dyn.o", "arm64_shared.so") @("-pie", "-e", "_start", "--dynamic-linker", "/lib/ld-linux-aarch64.so.1", "--eh-frame-hdr")

Add-ArmElfCc $Wave1 "arm32_arm.o"       "arm_basic.c"     "armv7a-linux-gnueabihf" @("-O2", "-marm", "-fno-pic", "-funwind-tables") $true
Add-ArmElfCc $Wave1 "arm32_thumb.o"     "arm_basic.c"     "armv7a-linux-gnueabihf" @("-O2", "-mthumb", "-fno-pic", "-funwind-tables") $true
Add-ArmElfCc $Wave1 "arm32_interwork.o" "arm_interwork.c" "armv7a-linux-gnueabihf" @("-O2", "-fno-pic", "-funwind-tables") $true
Add-ArmElfCc $Wave1 "arm32_lib.o"       "arm_lib.c"       "armv7a-linux-gnueabihf" @("-O2", "-marm", "-fPIC", "-funwind-tables")
Add-ArmElfCc $Wave1 "arm32_dyn.o"       "arm_dyn.c"       "armv7a-linux-gnueabihf" @("-O2", "-marm", "-fPIE", "-funwind-tables")

Add-ArmElfLd $Wave2 "arm32_arm.elf"       @("arm32_arm.o")       @("-e", "_start")
Add-ArmElfLd $Wave2 "arm32_thumb.elf"     @("arm32_thumb.o")     @("-e", "_start")
Add-ArmElfLd $Wave2 "arm32_interwork.elf" @("arm32_interwork.o") @("-e", "_start")
Add-ArmElfLd $Wave2 "arm32_shared.so"     @("arm32_lib.o")       @("-shared", "-soname", "libarm32fx.so")
Add-ArmElfLd $Wave3 "arm32_dyn.elf"       @("arm32_dyn.o", "arm32_shared.so") @("-pie", "-e", "_start", "--dynamic-linker", "/lib/ld-linux-armhf.so.3")

# ARM64 & ARMNT PE + PDB
foreach ($pair in @(@("arm64_pe", "aarch64-pc-windows-msvc", "ARM64"), @("armnt_pe", "thumbv7a-pc-windows-msvc", "ARM"))) {
    $pname = $pair[0]; $ptriple = $pair[1]; $pmach = $pair[2]
    $pobj = Join-Path $ArmDir "$pname.obj"
    $pexe = Join-Path $ArmDir "$pname.exe"
    $ppdb = Join-Path $ArmDir "$pname.pdb"
    $psyms = Join-Path $ArmDir "$pname.syms.txt"
    Add-Task $Wave1 "arm_pe:$pname" @((Join-Path $ArmSrc "arm_basic.c")) @($pobj, $pexe, $ppdb, $psyms) @(
        (New-Step $Tools.ClangCl @("-nologo", "--target=$ptriple", "/c", "/O2", "/GS-", "/Z7", "/clang:-ffreestanding", "/clang:-funwind-tables", "-Fo$pobj", (Join-Path $ArmSrc "arm_basic.c"))),
        (New-Step $Tools.LldLink @("/nologo", "/MACHINE:$pmach", "/NODEFAULTLIB", "/ENTRY:_start", "/SUBSYSTEM:CONSOLE", "/DEBUG", "/PDB:$ppdb", "/PDBALTPATH:%_PDB%", "/OUT:$pexe", $pobj)),
        (New-Step $Tools.Pdbutil @("dump", "--symbols", $ppdb) -Stdout $psyms)
    )
}

# ARM64 Mach-O
$a64Mo = Join-Path $ArmDir "arm64_macho.o"
$a64MoNm = "$a64Mo.nm.txt"
Add-Task $Wave1 "arm:arm64_macho.o" @((Join-Path $ArmSrc "arm_basic.c")) @($a64Mo, $a64MoNm) @(
    (New-Step $Tools.Clang @("--target=arm64-apple-macos13", "-ffreestanding", "-fno-stack-protector", "-O2", "-fasynchronous-unwind-tables", "-c", (Join-Path $ArmSrc "arm_basic.c"), "-o", $a64Mo)),
    (New-Step $Tools.Nm @($a64Mo) -Stdout $a64MoNm)
)

$a64M = Join-Path $ArmDir "arm64_macho"
Add-Task $Wave2 "arm:arm64_macho" @($a64Mo) @($a64M, "$a64M.nm.txt", "$a64M.stripped") @(
    (New-Step $Tools.Ld64 @("-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-undefined", "dynamic_lookup", "-e", "__start", $a64Mo, "-o", $a64M)),
    (New-Step $Tools.Nm @($a64M) -Stdout "$a64M.nm.txt"),
    (New-Step $Tools.Strip @($a64M, "-o", "$a64M.stripped"))
)

$a64Mcf = Join-Path $ArmDir "arm64_macho_cf"
Add-Task $Wave2 "arm:arm64_macho_cf" @($a64Mo) @($a64Mcf) @(
    (New-Step $Tools.Ld64 @("-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-undefined", "dynamic_lookup", "-fixup_chains", "-e", "__start", $a64Mo, "-o", $a64Mcf))
)

$a64ObjcO = Join-Path $ArmDir "arm64_macho_objc.o"
$a64Objc = Join-Path $ArmDir "arm64_macho_objc"
Add-Task $Wave1 "arm:arm64_macho_objc" @((Join-Path $FxSrc "macho_objc.m")) @($a64ObjcO, $a64Objc, "$a64Objc.stripped") @(
    (New-Step $Tools.Clang @("--target=arm64-apple-macos13", "-ffreestanding", "-fno-stack-protector", "-O2", "-fobjc-runtime=macosx", "-fobjc-msgsend-selector-stubs", "-c", (Join-Path $FxSrc "macho_objc.m"), "-o", $a64ObjcO)),
    (New-Step $Tools.Ld64 @("-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-undefined", "dynamic_lookup", "-fixup_chains", "-e", "_start", $a64ObjcO, "-o", $a64Objc)),
    (New-Step $Tools.Strip @($a64Objc, "-o", "$a64Objc.stripped"))
)

$x64PairO = Join-Path $ArmDir "x64_macho_pair.o"
$x64Pair = Join-Path $ArmDir "x64_macho_pair"
Add-Task $Wave1 "arm:x64_macho_pair" @((Join-Path $ArmSrc "arm_basic.c")) @($x64PairO, $x64Pair) @(
    (New-Step $Tools.Clang @("--target=x86_64-apple-macos13", "-ffreestanding", "-fno-stack-protector", "-O2", "-c", (Join-Path $ArmSrc "arm_basic.c"), "-o", $x64PairO)),
    (New-Step $Tools.Ld64 @("-arch", "x86_64", "-platform_version", "macos", "13.0", "13.0", "-undefined", "dynamic_lookup", "-e", "__start", $x64PairO, "-o", $x64Pair))
)

Add-Task $Wave3 "arm:universal" @($x64Pair, $a64M) @((Join-Path $ArmDir "universal_x64_arm64.macho")) @(
    (New-Step $Tools.Lipo @("-create", $x64Pair, $a64M, "-output", (Join-Path $ArmDir "universal_x64_arm64.macho")))
)

# ---- 13. dwarf.cmake ----
$DwarfCFlags = @("-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-fno-pic")

function Get-DwarfDumpSteps([string]$BinPath) {
    return @(
        (New-Step $Tools.Dwarfdump @("--debug-info", "--debug-types", $BinPath) -Stdout "$BinPath.info.txt"),
        (New-Step $Tools.Dwarfdump @("--debug-line", $BinPath) -Stdout "$BinPath.line.txt"),
        (New-Step $Tools.Dwarfdump @("--eh-frame", $BinPath) -Stdout "$BinPath.frame.txt"),
        (New-Step $Tools.Nm @($BinPath) -Stdout "$BinPath.nm.txt")
    )
}

function Add-DwarfFixture([string]$Name, [string]$Src, [string]$Triple, [string[]]$CFlags, [string[]]$LFlags = @()) {
    $obj = Join-Path $FixDir "$Name.o"
    $out = Join-Path $FixDir "$Name.elf"
    $srcPath = Join-Path $FxSrc $Src
    $steps = @(
        (New-Step $Tools.Clang (@("--target=$Triple") + $DwarfCFlags + $CFlags + @("-c", $srcPath, "-o", $obj)) -Cwd $FixDir),
        (New-Step $Tools.LdLld (@("-e", "_start") + $LFlags + @($obj, "-o", $out)) -Cwd $FixDir)
    ) + (Get-DwarfDumpSteps $out)
    Add-Task $Wave1 "dwarf:$Name" @($srcPath) @($out, "$out.info.txt", "$out.line.txt", "$out.frame.txt", "$out.nm.txt") $steps
}

Add-DwarfFixture "dwarf_c_x64_o2_d5"      "dwarf_basic.c" "x86_64-linux-gnu" @("-O2", "-gdwarf-5", "-funwind-tables") @("--eh-frame-hdr", "--build-id=0x$BuildId")
Add-DwarfFixture "dwarf_c_x64_o0_d4"      "dwarf_basic.c" "x86_64-linux-gnu" @("-O0", "-gdwarf-4")
Add-DwarfFixture "dwarf_c_x64_o0_d5_dw64" "dwarf_basic.c" "x86_64-linux-gnu" @("-O0", "-gdwarf-5", "-gdwarf64")
Add-DwarfFixture "dwarf_c_x64_o1_d3"      "dwarf_basic.c" "x86_64-linux-gnu" @("-O1", "-gdwarf-3", "-funwind-tables")
Add-DwarfFixture "dwarf_c_x86_o2_d4"      "dwarf_basic.c" "i686-linux-gnu"   @("-O2", "-gdwarf-4", "-funwind-tables") @("--eh-frame-hdr")
Add-DwarfFixture "dwarf_c_x86_o0_d5"      "dwarf_basic.c" "i686-linux-gnu"   @("-O0", "-gdwarf-5")
Add-DwarfFixture "dwarf_c_x86_o1_d2"      "dwarf_basic.c" "i686-linux-gnu"   @("-O1", "-gdwarf-2")
Add-DwarfFixture "dwarf_cpp_x64_o2_d5"    "dwarf_cpp.cpp" "x86_64-linux-gnu" @("-O2", "-gdwarf-5", "-fexceptions", "-fno-rtti") @("--eh-frame-hdr")
Add-DwarfFixture "dwarf_cpp_x86_o0_d4"    "dwarf_cpp.cpp" "i686-linux-gnu"   @("-O0", "-gdwarf-4", "-fexceptions", "-fno-rtti") @("--eh-frame-hdr")
Add-DwarfFixture "dwarf_cpp_x64_o0_d4_tu" "dwarf_cpp.cpp" "x86_64-linux-gnu" @("-O0", "-gdwarf-4", "-fdebug-types-section", "-fexceptions", "-fno-rtti")
Add-DwarfFixture "dwarf_cpp_x64_o2_d5_tu" "dwarf_cpp.cpp" "x86_64-linux-gnu" @("-O2", "-gdwarf-5", "-fdebug-types-section", "-fexceptions", "-fno-rtti")

$dwarfMain = Join-Path $FixDir "dwarf_c_x64_o2_d5.elf"
$dwarfDbg = Join-Path $FixDir "dwarf_c_x64.debug"
$dwarfStrip = Join-Path $FixDir "dwarf_c_x64_strip.elf"
$dwarfZlib = Join-Path $FixDir "dwarf_c_x64_zlib.elf"
Add-Task $Wave2 "dwarf:separate" @($dwarfMain) @($dwarfDbg, $dwarfStrip, $BuildIdFile, $dwarfZlib) @(
    (New-Step $Tools.Objcopy @("--only-keep-debug", $dwarfMain, $dwarfDbg) -Cwd $FixDir),
    (New-Step $Tools.Objcopy @("--strip-debug", "--add-gnu-debuglink=dwarf_c_x64.debug", $dwarfMain, $dwarfStrip) -Cwd $FixDir),
    @{ Op = "copy"; Src = $dwarfDbg; Dst = $BuildIdFile },
    (New-Step $Tools.Objcopy @("--compress-debug-sections=zlib", $dwarfMain, $dwarfZlib))
)

$splitO = Join-Path $FixDir "dwarf_c_split.o"
$splitElf = Join-Path $FixDir "dwarf_c_split.elf"
$splitDwo = Join-Path $FixDir "dwarf_c_split.dwo"
Add-Task $Wave1 "dwarf:split" @((Join-Path $FxSrc "dwarf_basic.c")) @($splitElf, $splitDwo, "$splitDwo.info.txt", "$splitElf.info.txt", "$splitElf.line.txt", "$splitElf.frame.txt", "$splitElf.nm.txt") (@(
    (New-Step $Tools.Clang (@("--target=x86_64-linux-gnu") + $DwarfCFlags + @("-O2", "-gdwarf-5", "-gsplit-dwarf", "-c", (Join-Path $FxSrc "dwarf_basic.c"), "-o", $splitO)) -Cwd $FixDir),
    (New-Step $Tools.LdLld @("-e", "_start", $splitO, "-o", $splitElf) -Cwd $FixDir),
    (New-Step $Tools.Dwarfdump @("--debug-info", $splitDwo) -Stdout "$splitDwo.info.txt")
) + (Get-DwarfDumpSteps $splitElf))

$dwarfPeO = Join-Path $FixDir "dwarf_c_pe64.o"
$dwarfPe = Join-Path $FixDir "dwarf_c_pe64.exe"
Add-Task $Wave1 "dwarf:pe64" @((Join-Path $FxSrc "dwarf_basic.c")) @($dwarfPe, "$dwarfPe.info.txt", "$dwarfPe.line.txt", "$dwarfPe.frame.txt", "$dwarfPe.nm.txt") (@(
    (New-Step $Tools.Clang (@("--target=x86_64-w64-mingw32") + $DwarfCFlags + @("-O2", "-gdwarf-4", "-c", (Join-Path $FxSrc "dwarf_basic.c"), "-o", $dwarfPeO))),
    (New-Step $Tools.LdLld @("-m", "i386pep", "--entry=_start", "--subsystem=console", $dwarfPeO, "-o", $dwarfPe))
) + (Get-DwarfDumpSteps $dwarfPe))

$dwarfMacho = Join-Path $FixDir "dwarf_c_macho.o"
Add-Task $Wave1 "dwarf:macho" @((Join-Path $FxSrc "dwarf_basic.c")) @($dwarfMacho, "$dwarfMacho.info.txt", "$dwarfMacho.line.txt", "$dwarfMacho.frame.txt", "$dwarfMacho.nm.txt") (@(
    (New-Step $Tools.Clang (@("--target=x86_64-apple-macos11") + $DwarfCFlags + @("-O2", "-gdwarf-4", "-c", (Join-Path $FxSrc "dwarf_basic.c"), "-o", $dwarfMacho)))
) + (Get-DwarfDumpSteps $dwarfMacho))

if ($Tools.Go) {
    $goSrc = Join-Path $FxSrc "go_hello.go"
    foreach ($g in @(
        @("go_linux_amd64", "linux", "amd64", "elf"),
        @("go_linux_386", "linux", "386", "elf"),
        @("go_windows_amd64", "windows", "amd64", "exe")
    )) {
        $gout = Join-Path $FixDir "$($g[0]).$($g[3])"
        $genv = @{
            GOOS = $g[1]; GOARCH = $g[2]; CGO_ENABLED = "0";
            GOTOOLCHAIN = "local"; GOFLAGS = ""; GO111MODULE = "off"
        }
        Add-Task $Wave1 "go:$($g[0])" @($goSrc) @($gout, "$gout.nm.txt") @(
            (New-Step $Tools.Go @("build", "-trimpath", "-o", $gout, $goSrc) -Env $genv),
            (New-Step $Tools.Nm @($gout) -Stdout "$gout.nm.txt")
        )
    }
    $goPlain = Join-Path $FixDir "go_linux_amd64_plain.elf"
    Add-Task $Wave2 "go:plain" @((Join-Path $FixDir "go_linux_amd64.elf")) @($goPlain) @(
        (New-Step $Tools.Objcopy @("--decompress-debug-sections", (Join-Path $FixDir "go_linux_amd64.elf"), $goPlain))
    )
}

# ---- 14. demangle.cmake ----
function Get-DemExpectSteps([string]$ListPath, [string]$Scheme) {
    if ($Scheme -eq "msvc") {
        return @(
            (New-Step $Tools.Undname @() -Stdin $ListPath -Stdout "$ListPath.undname" -IgnoreExit $true)
        )
    } else {
        return @(
            (New-Step $Tools.Cxxfilt @() -Stdin $ListPath -Stdout "$ListPath.cxxfilt" -IgnoreExit $true),
            (New-Step $Tools.Cxxfilt @("--no-params") -Stdin $ListPath -Stdout "$ListPath.cxxfilt_p" -IgnoreExit $true)
        )
    }
}

function Get-DemExpectOuts([string]$ListPath, [string]$Scheme) {
    if ($Scheme -eq "msvc") { return @("$ListPath.undname") }
    return @("$ListPath.cxxfilt", "$ListPath.cxxfilt_p")
}

$corpusSrc = Join-Path $DemSrc "corpus.cpp"
foreach ($c in @(
    @("msvc_x64",    "x86_64-pc-windows-msvc", "msvc"),
    @("msvc_x86",    "i686-pc-windows-msvc",   "msvc"),
    @("itanium_x64", "x86_64-linux-gnu",       "itanium"),
    @("itanium_x86", "i686-linux-gnu",         "itanium"),
    @("itanium_mac", "x86_64-apple-macos11",   "itanium")
)) {
    $cname = $c[0]; $ctriple = $c[1]; $cscheme = $c[2]
    $cobj = Join-Path $DemDir "$cname.o"
    $clist = Join-Path $DemDir "$cname.names"
    $ccStep = if ($cscheme -eq "msvc") {
        New-Step $Tools.ClangCl @("-nologo", "--target=$ctriple", "-c", "/GR", "/EHsc", "/std:c++20", "-w", "-Fo$cobj", $corpusSrc)
    } else {
        New-Step $Tools.Clang @("--target=$ctriple", "-std=c++20", "-c", "-w", "-o", $cobj, $corpusSrc)
    }
    $steps = @($ccStep, (New-Step $Tools.Nm @("--format=just-symbols", $cobj) -Stdout $clist)) + (Get-DemExpectSteps $clist $cscheme)
    $outs = @($cobj, $clist) + (Get-DemExpectOuts $clist $cscheme)
    Add-Task $Wave1 "dem:$cname" @($corpusSrc) $outs $steps
}

if ($DemIncFlags.Count -gt 0 -and $DemMsVer) {
    $stlSrc = Join-Path $DemSrc "stl.cpp"
    $smObj = Join-Path $DemDir "stl_msvc.o"
    $smList = Join-Path $DemDir "stl_msvc.names"
    Add-Task $Wave1 "dem:stl_msvc" @($stlSrc) (@($smObj, $smList) + (Get-DemExpectOuts $smList "msvc")) (@(
        (New-Step $Tools.ClangCl @("-nologo", "--target=x86_64-pc-windows-msvc", "-c", "/EHsc", "/std:c++20", "-w", "-Fo$smObj", $stlSrc)),
        (New-Step $Tools.Nm @("--format=just-symbols", $smObj) -Stdout $smList)
    ) + (Get-DemExpectSteps $smList "msvc"))

    $siObj = Join-Path $DemDir "stl_itanium.o"
    $siList = Join-Path $DemDir "stl_itanium.names"
    Add-Task $Wave1 "dem:stl_itanium" @($stlSrc) (@($siObj, $siList) + (Get-DemExpectOuts $siList "itanium")) (@(
        (New-Step $Tools.Clang (@("--target=x86_64-unknown-windows-itanium", "-std=c++20", "-c", "-w", "-fms-extensions", "-fms-compatibility", $DemMsVer) + $DemIncFlags + @("-o", $siObj, $stlSrc))),
        (New-Step $Tools.Nm @("--format=just-symbols", $siObj) -Stdout $siList)
    ) + (Get-DemExpectSteps $siList "itanium"))
}

foreach ($fx in @("cpp_x64_o2", "cpp_x86_o2")) {
    $pdb = Join-Path $FixDir "$fx.pdb"
    $plist = Join-Path $DemDir "pdb_$fx.names"
    $praw = "$plist.raw"
    Add-Task $Wave2 "dem:pdb_$fx" @($pdb) (@($plist) + (Get-DemExpectOuts $plist "msvc")) (@(
        (New-Step $Tools.Pdbutil @("dump", "--publics", $pdb) -Stdout $praw),
        @{ Op = "publics"; In = $praw; Out = $plist }
    ) + (Get-DemExpectSteps $plist "msvc"))
}

foreach ($pair in @(@("msvc_extra.txt", "msvc"), @("itanium_extra.txt", "itanium"), @("rust_v0.txt", "itanium"))) {
    $flist = Join-Path $DemDir $pair[0]
    $fscheme = $pair[1]
    Add-Task $Wave1 "dem:$($pair[0])" @($flist) (Get-DemExpectOuts $flist $fscheme) (Get-DemExpectSteps $flist $fscheme)
}

# ---- 15. dotnet.cmake (optional) ----
if ($Tools.Csc -and $Tools.Ilasm) {
    $dnDir = Join-Path $FxSrc "managed\dotnet"
    $dnCs = Join-Path $dnDir "src\cs_basic.cs"
    $dnIl = Join-Path $dnDir "src\il_opcodes.il"
    $dnRes1 = Join-Path $dnDir "strings.resources"
    $dnRes2 = Join-Path $dnDir "payload.bin"
    $dnDeps = @($dnCs, $dnRes1, $dnRes2)
    $cscBase = @(
        "/nologo", "/noconfig", "/target:exe", "/platform:anycpu", "/unsafe+",
        "/r:System.dll", "/r:System.Core.dll",
        "/resource:$dnRes1,Peregrine.Fixture.Strings.resources",
        "/resource:$dnRes2,Peregrine.Fixture.payload.bin"
    )
    $dnRel = Join-Path $FixDir "dotnet_cs_basic.exe"
    Add-Task $Wave1 "dotnet:cs_basic" $dnDeps @($dnRel) @(
        (New-Step $Tools.Csc ($cscBase + @("/optimize+", "/debug-", "/out:$dnRel", $dnCs)))
    )
    $dnDbg = Join-Path $FixDir "dotnet_cs_basic_debug.exe"
    $dnPdb = Join-Path $FixDir "dotnet_cs_basic_debug.pdb"
    Add-Task $Wave1 "dotnet:cs_basic_debug" $dnDeps @($dnDbg, $dnPdb) @(
        (New-Step $Tools.Csc ($cscBase + @("/optimize-", "/debug:full", "/pdb:$dnPdb", "/out:$dnDbg", $dnCs)))
    )
    $dnIl32 = Join-Path $FixDir "dotnet_il_opcodes.dll"
    Add-Task $Wave1 "dotnet:il_opcodes" @($dnIl) @($dnIl32) @(
        (New-Step $Tools.Ilasm @("/nologo", "/quiet", "/dll", "/output=$dnIl32", $dnIl))
    )
    $dnIl64 = Join-Path $FixDir "dotnet_il_opcodes64.dll"
    Add-Task $Wave1 "dotnet:il_opcodes64" @($dnIl) @($dnIl64) @(
        (New-Step $Tools.Ilasm @("/nologo", "/quiet", "/dll", "/pe64", "/x64", "/output=$dnIl64", $dnIl))
    )
}

# ---- 16. wasm.cmake (optional) ----
if ($Tools.WasmLd -and $Tools.Objdump) {
    $wasmSrc = Join-Path $FxSrc "managed\wasm\src\c"
    $wasmLink = @("-nostdlib", "-ffreestanding", "-Wl,--no-entry", "-Wl,--export-dynamic", "-Wl,--allow-undefined")
    function Add-Wasm([string]$Name, [string]$Src, [string]$Ext, [string]$Target, [string[]]$Flags) {
        $srcPath = Join-Path $wasmSrc $Src
        $out = Join-Path $FixDir "$Name.$Ext"
        $dump = Join-Path $FixDir "$Name.objdump.txt"
        Add-Task $Wave1 "wasm:$Name" @($srcPath) @($out, $dump) @(
            (New-Step $Tools.Clang (@("--target=$Target") + $Flags + @("-o", $out, $srcPath))),
            (New-Step $Tools.Objdump @("-d", "-h", "-t", $out) -Stdout $dump)
        )
    }
    Add-Wasm "wasm_basic_o2"       "wasm_basic.c"   "wasm" "wasm32" (@("-O2", "-mbulk-memory") + $wasmLink)
    Add-Wasm "wasm_basic_o0"       "wasm_basic.c"   "wasm" "wasm32" (@("-O0") + $wasmLink)
    Add-Wasm "wasm_basic_g"        "wasm_basic.c"   "wasm" "wasm32" (@("-O1", "-g", "-mbulk-memory") + $wasmLink)
    Add-Wasm "wasm_basic_stripped" "wasm_basic.c"   "wasm" "wasm32" (@("-O2", "-mbulk-memory") + $wasmLink + @("-Wl,--strip-all"))
    Add-Wasm "wasm_basic64_o2"     "wasm_basic.c"   "wasm" "wasm64" (@("-O2", "-mbulk-memory") + $wasmLink)
    Add-Wasm "wasm_basic_obj"      "wasm_basic.c"   "o"    "wasm32" @("-O2", "-mbulk-memory", "-ffreestanding", "-c")
    Add-Wasm "wasm_simd_o2"        "wasm_simd.c"    "wasm" "wasm32" (@("-O2", "-msimd128") + $wasmLink)
    Add-Wasm "wasm_atomics_o2"     "wasm_atomics.c" "wasm" "wasm32" (@("-O2", "-matomics", "-mbulk-memory") + $wasmLink + @("-Wl,--shared-memory", "-Wl,--max-memory=1048576"))
    Add-Wasm "wasm_tail_mv_o2"     "wasm_tail_mv.c" "wasm" "wasm32" (@("-O2", "-mtail-call", "-mmultivalue", "-Xclang", "-target-abi", "-Xclang", "experimental-mv") + $wasmLink)
}

# ---- Parallel wave runner ----
if ($Jobs -le 0) {
    $Jobs = [Math]::Max(2, [Environment]::ProcessorCount)
}

$WorkerScript = {
    param($Task)

    function Quote-Arg([string]$a) {
        if ($null -eq $a) { return '""' }
        if ($a.Length -eq 0) { return '""' }
        if ($a -notmatch '[\s"]') { return $a }
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        $bs = 0
        for ($i = 0; $i -lt $a.Length; $i++) {
            $ch = $a[$i]
            if ($ch -eq '\') {
                $bs++
            } elseif ($ch -eq '"') {
                [void]$sb.Append('\', $bs * 2 + 1)
                [void]$sb.Append('"')
                $bs = 0
            } else {
                if ($bs -gt 0) { [void]$sb.Append('\', $bs); $bs = 0 }
                [void]$sb.Append($ch)
            }
        }
        if ($bs -gt 0) { [void]$sb.Append('\', $bs * 2) }
        [void]$sb.Append('"')
        return $sb.ToString()
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    foreach ($step in $Task.Steps) {
        switch ($step.Op) {
            "rm" {
                foreach ($rp in $step.Paths) {
                    if ([System.IO.File]::Exists($rp)) { [System.IO.File]::Delete($rp) }
                }
            }
            "mkdir" {
                foreach ($dp in $step.Paths) {
                    if (-not [System.IO.Directory]::Exists($dp)) { [void][System.IO.Directory]::CreateDirectory($dp) }
                }
            }
            "copy" {
                [System.IO.File]::Copy($step.Src, $step.Dst, $true)
            }
            "publics" {
                $text = [System.IO.File]::ReadAllText($step.In)
                $matches = [regex]::Matches($text, '`[^`\r\n]+`')
                $sb = New-Object System.Text.StringBuilder
                foreach ($m in $matches) {
                    $v = $m.Value
                    [void]$sb.Append($v.Substring(1, $v.Length - 2)).Append("`n")
                }
                [System.IO.File]::WriteAllText($step.Out, $sb.ToString(), $utf8NoBom)
            }
            "exec" {
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $step.Exe
                $argList = @()
                foreach ($a in $step.ArgList) { $argList += (Quote-Arg $a) }
                $psi.Arguments = ($argList -join " ")
                if ($step.Cwd) { $psi.WorkingDirectory = $step.Cwd }
                if ($step.Env) {
                    foreach ($k in $step.Env.Keys) {
                        $psi.EnvironmentVariables[$k] = $step.Env[$k]
                    }
                }
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true
                if ($step.Stdin) { $psi.RedirectStandardInput = $true }

                $proc = [System.Diagnostics.Process]::Start($psi)
                $errTask = $proc.StandardError.ReadToEndAsync()
                $outFs = $null
                $outTask = $null
                $tmpOut = if ($step.Stdout) { "$($step.Stdout).tmp" } else { $null }
                try {
                    if ($tmpOut) {
                        $outFs = New-Object System.IO.FileStream($tmpOut, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                        $outTask = $proc.StandardOutput.BaseStream.CopyToAsync($outFs)
                    } else {
                        $outTask = $proc.StandardOutput.ReadToEndAsync()
                    }
                    if ($step.Stdin) {
                        $inBytes = [System.IO.File]::ReadAllBytes($step.Stdin)
                        $proc.StandardInput.BaseStream.Write($inBytes, 0, $inBytes.Length)
                        $proc.StandardInput.BaseStream.Flush()
                        $proc.StandardInput.Close()
                    }
                    $outTask.Wait()
                    $errTask.Wait()
                    $proc.WaitForExit()
                } finally {
                    if ($outFs) { $outFs.Dispose() }
                }

                $code = $proc.ExitCode
                $stderr = $errTask.Result
                $stdout = if ($tmpOut) { "" } else { $outTask.Result }
                $proc.Dispose()

                if ($code -ne 0 -and -not $step.IgnoreExit) {
                    if ($tmpOut -and [System.IO.File]::Exists($tmpOut)) { [System.IO.File]::Delete($tmpOut) }
                    return @{
                        Ok   = $false
                        Name = $Task.Name
                        Msg  = "FAILED ($code): $($step.Exe) $($psi.Arguments)`n$stdout$stderr"
                    }
                }
                if ($tmpOut) {
                    if ([System.IO.File]::Exists($step.Stdout)) { [System.IO.File]::Delete($step.Stdout) }
                    [System.IO.File]::Move($tmpOut, $step.Stdout)
                }
            }
        }
    }
    return @{ Ok = $true; Name = $Task.Name; Msg = "" }
}

function Test-TaskDirty($Task) {
    $oldestOut = [DateTime]::MaxValue
    foreach ($o in $Task.Outputs) {
        if (-not [System.IO.File]::Exists($o)) { return $true }
        $t = [System.IO.File]::GetLastWriteTimeUtc($o)
        if ($t -lt $oldestOut) { $oldestOut = $t }
    }
    foreach ($i in $Task.Inputs) {
        if (-not [System.IO.File]::Exists($i)) { return $true }
        $t = [System.IO.File]::GetLastWriteTimeUtc($i)
        if ($t -gt $oldestOut) { return $true }
    }
    return $false
}

function Run-Wave($Wave, [string]$Label, $Pool) {
    $dirty = @()
    foreach ($t in $Wave) {
        if (Test-TaskDirty $t) { $dirty += $t }
    }
    if ($dirty.Count -eq 0) { return 0 }

    $handles = New-Object System.Collections.ArrayList
    foreach ($t in $dirty) {
        $ps = [powershell]::Create()
        $ps.RunspacePool = $Pool
        [void]$ps.AddScript($WorkerScript).AddArgument($t)
        [void]$handles.Add(@{ Ps = $ps; Async = $ps.BeginInvoke(); Name = $t.Name })
    }

    $errors = New-Object System.Collections.ArrayList
    foreach ($h in $handles) {
        try {
            $res = $h.Ps.EndInvoke($h.Async)
            if ($h.Ps.HadErrors) {
                $errMsgs = ($h.Ps.Streams.Error | ForEach-Object { $_.ToString() }) -join "`n"
                [void]$errors.Add("$($h.Name): $errMsgs")
            } elseif ($res.Count -gt 0 -and -not $res[0].Ok) {
                [void]$errors.Add($res[0].Msg)
            }
        } catch {
            [void]$errors.Add("$($h.Name): $($_.Exception.Message)")
        } finally {
            $h.Ps.Dispose()
        }
    }

    if ($errors.Count -gt 0) {
        foreach ($e in $errors) { [Console]::Error.WriteLine($e) }
        throw "Fixture $Label failed ($($errors.Count) error(s))"
    }
    return $dirty.Count
}

$Pool = [runspacefactory]::CreateRunspacePool(1, $Jobs)
$Pool.Open()
try {
    $ran = 0
    $ran += Run-Wave $Wave1 "wave 1" $Pool
    $ran += Run-Wave $Wave2 "wave 2" $Pool
    $ran += Run-Wave $Wave3 "wave 3" $Pool
} finally {
    $Pool.Close()
    $Pool.Dispose()
}

$StampPath = Join-Path $FixDir ".stamp"
[System.IO.File]::WriteAllText($StampPath, "ok`n", $Utf8NoBom)
if ($ran -gt 0) {
    Write-Output "fixtures: built $ran task(s)"
}
