# Regenerates the wrapper / container / installer fixtures of docs/MANAGED.md (section 5, tests of 3.8-3.14):
# Python wrappers, NSIS, Inno Setup, MSI / CAB, Node wrappers, Perl PAR, Ruby OCRAN, Java exe wrappers.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_managed_fixtures_b.ps1 [-Only kind,kind] [-Keep]
#
# Every fixture tool runs through the main checkout's tools\toolchains.ps1 (.toolchains/ is only there). Output:
#   tests/fixtures/managed/<kind>/<file>      fixtures <= 6 MiB and every ground-truth file (committed)
#   %PEREGRINE_CORPUS%/<kind>/<file>          larger fixtures (default: <main checkout>\.corpus, not committed);
#                                             tools/slim_fixtures.py then commits <file>.zst copies of them
#   tests/fixtures/managed/index_b.tsv        one row per fixture: where it is, the tool, its ground truth
#   tests/fixtures/managed/README_b.md        the same as a table (generated)
# A fixture path in the index is relative to both roots: a test looks in tests/fixtures/managed first, then in
# %PEREGRINE_CORPUS%, and skips with a note when the file is in neither.
# Work files go to build\managed_fixtures_b (deleted at the end unless -Keep). A failing tool does not stop the
# run: the kind gets a 'gap' row with the reason.
param(
    [string[]]$Only = @(),
    [switch]$Keep,
    [string]$Corpus = ""
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Src = Join-Path $PSScriptRoot "managed_fixtures_b"
# The toolchains live only in the main checkout; a worktree finds it through git's common dir.
$Main = $Root
if (-not (Test-Path (Join-Path $Root ".toolchains"))) {
    $common = (& git -C $Root rev-parse --path-format=absolute --git-common-dir).Trim()
    $Main = Split-Path $common -Parent
}
$TC = Join-Path $Main "tools\toolchains.ps1"
$TCDir = Join-Path $Main ".toolchains"
if (-not (Test-Path $TCDir)) { throw "no toolchains at $TCDir" }
if (-not $Corpus) { $Corpus = if ($env:PEREGRINE_CORPUS) { $env:PEREGRINE_CORPUS } else { Join-Path $Main ".corpus" } }
$Fix = Join-Path $Root "tests\fixtures\managed"
$Work = Join-Path $Root "build\managed_fixtures_b"
# Fixtures up to 6 MiB are committed; larger ones get a committed slim / compressed copy (tools/slim_fixtures.py).
$CommitCap = 6MB
# The tools write their temporary directory into the output (cx_Freeze BUILD_CONSTANTS, linker command lines):
# a neutral one under the toolchains instead of the user's profile.
$NeutralTmp = Join-Path $TCDir "cache\fx\tmp"
$UserTmp = [IO.Path]::GetTempPath().TrimEnd('\')       # still sanitized out of tool logs (Copy-Sanitized)
New-Item -ItemType Directory -Force $Fix, $Corpus, $Work, $NeutralTmp | Out-Null
$env:TEMP = $NeutralTmp; $env:TMP = $NeutralTmp
$Log = Join-Path $Root ("build\managed_fixtures_b_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".log")
Set-Content -Encoding utf8 $Log ""

$script:Rows = New-Object System.Collections.ArrayList

function Say([string]$m) { Write-Host "[gen-b] $m"; Add-Content -Encoding utf8 $Log "[gen-b] $m" }

# Runs a native command; output goes to the log. Throws on a non-zero exit code unless -AllowFail.
function Run {
    param([string]$Exe, [string[]]$ArgList = @(), [string]$Cwd = "", [switch]$AllowFail, [string]$OutFile = "")
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    if ($Cwd) { Push-Location $Cwd }
    try {
        Add-Content -Encoding utf8 $Log ("> " + $Exe + " " + ($ArgList -join " "))
        if ($OutFile) {
            $text = @(& $Exe @ArgList 2>>$Log | ForEach-Object { "$_" })
            Write-Text $OutFile $text
        } else {
            & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Add-Content -Encoding utf8 $Log
        }
        $code = $LASTEXITCODE
    } finally {
        if ($Cwd) { Pop-Location }
        $ErrorActionPreference = $old
    }
    if ($code -ne 0 -and -not $AllowFail) { throw "exit $code from $Exe $($ArgList -join ' ')" }
    return $code
}

# Runs a tool through toolchains.ps1: Tc @('-Python','3.12') pyinstaller --onefile ...
function Tc {
    param([string[]]$Opts, [string[]]$ArgList, [string]$Cwd = "", [switch]$AllowFail, [string]$OutFile = "")
    $a = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $TC) + $Opts + $ArgList
    return Run -Exe "powershell.exe" -ArgList $a -Cwd $Cwd -AllowFail:$AllowFail -OutFile $OutFile
}

# Writes a file with '\n' line ends, UTF-8 without BOM.
function Write-Text([string]$Path, [string[]]$Lines) {
    [IO.File]::WriteAllText($Path, (($Lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))
}

function Get-Sha256([string]$Path) { (Get-FileHash -Algorithm SHA256 $Path).Hash.ToLowerInvariant() }

# Copies a tool log into the fixtures with machine-specific paths replaced (<work>, <src>, <toolchains>, <root>).
function Copy-Sanitized([string]$From, [string]$To) {
    $t = [IO.File]::ReadAllText($From)
    foreach ($p in @(@($Work, "<work>"), @($Src, "<src>"), @($TCDir, "<toolchains>"), @($Root, "<root>"), @($UserTmp, "<tmp>"),
                     @((New-Object IO.DirectoryInfo $UserTmp).FullName, "<tmp>"))) {
        foreach ($form in @($p[0], ($p[0] -replace "\\", "/"))) {
            $t = $t.Replace($form, $p[1]).Replace($form.ToLowerInvariant(), $p[1])
        }
    }
    [IO.File]::WriteAllText($To, $t, (New-Object Text.UTF8Encoding $false))
}

function Reset-Kind([string]$Kind) {
    foreach ($d in (Join-Path $Fix $Kind), (Join-Path $Corpus $Kind)) {
        if (Test-Path $d) { Remove-Item -Recurse -Force $d }
        New-Item -ItemType Directory -Force $d | Out-Null
    }
    $w = Join-Path $Work $Kind
    if (Test-Path $w) { Remove-Item -Recurse -Force $w }
    New-Item -ItemType Directory -Force $w | Out-Null
    return $w
}

# Places a fixture file (committed when small, corpus otherwise) and records its index row.
function Publish {
    param([string]$Kind, [string]$File, [string]$Name, [string]$Tool, [string]$Truth, [string]$Note = "",
          [switch]$ForceCorpus)
    $size = (Get-Item $File).Length
    $loc = if ($size -le $CommitCap -and -not $ForceCorpus) { "committed" } else { "corpus" }
    $dst = if ($loc -eq "committed") { Join-Path $Fix "$Kind\$Name" } else { Join-Path $Corpus "$Kind\$Name" }
    New-Item -ItemType Directory -Force (Split-Path $dst -Parent) | Out-Null
    Copy-Item -Force $File $dst
    [void]$script:Rows.Add([pscustomobject]@{ kind = $Kind; name = $Name; location = $loc; path = "$Kind/$Name";
        size = $size; sha256 = (Get-Sha256 $dst); tool = $Tool; truth = $Truth; note = $Note })
    Say "  $Kind/$Name ($size bytes, $loc)"
}

# Places a whole directory fixture (always corpus: these are runtime trees with DLLs).
function Publish-Dir {
    param([string]$Kind, [string]$Dir, [string]$Name, [string]$Tool, [string]$Truth, [string]$Note = "")
    $dst = Join-Path $Corpus "$Kind\$Name"
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    Copy-Item -Recurse -Force $Dir $dst
    $size = (Get-ChildItem -Recurse -File $dst | Measure-Object -Sum Length).Sum
    [void]$script:Rows.Add([pscustomobject]@{ kind = $Kind; name = "$Name/"; location = "corpus"; path = "$Kind/$Name/";
        size = $size; sha256 = "-"; tool = $Tool; truth = $Truth; note = $Note })
    Say "  $Kind/$Name/ ($size bytes, corpus dir)"
}

function Add-Gap([string]$Kind, [string]$Name, [string]$Tool, [string]$Reason) {
    [void]$script:Rows.Add([pscustomobject]@{ kind = $Kind; name = $Name; location = "gap"; path = "-"; size = 0;
        sha256 = "-"; tool = $Tool; truth = "-"; note = ($Reason -replace "[`t`r`n]+", " ") })
    Say "  GAP $Kind/$Name : $Reason"
}

# Copies a ground-truth / source file into the committed fixture dir.
function Add-Truth([string]$Kind, [string]$File, [string]$Name = "") {
    if (-not $Name) { $Name = Split-Path $File -Leaf }
    Copy-Item -Force $File (Join-Path $Fix "$Kind\$Name")
    return $Name
}

# ---- small native binaries shared by the installers (payload EXE, NSIS plugin, MSI custom-action DLL) ----------

$script:Bin = $null
function Get-NativeBins {
    if ($script:Bin) { return $script:Bin }
    $o = Join-Path $Work "native"
    New-Item -ItemType Directory -Force $o | Out-Null
    $flags = @("-nologo", "-O1", "-GS-", "-clang:-ffreestanding", "-fuse-ld=lld")
    $s = Join-Path $Src "src"
    $jobs = @(
        @("i686", "payload.c", "payload32.exe", @(), @("-entry:pg_start", "-subsystem:console")),
        @("x86_64", "payload.c", "payload64.exe", @(), @("-entry:pg_start", "-subsystem:console")),
        @("i686", "nsplug.c", "pgplug_a.dll", @("-LD"), @("-entry:DllMain")),
        @("i686", "nsplug.c", "pgplug_u.dll", @("-LD", "-DPG_UNICODE"), @("-entry:DllMain")),
        @("i686", "cadll.c", "cadll32.dll", @("-LD"), @("-entry:DllMain")),
        @("x86_64", "cadll.c", "cadll64.dll", @("-LD"), @("-entry:DllMain")))
    foreach ($j in $jobs) {
        $obj = Join-Path $o ([IO.Path]::GetFileNameWithoutExtension($j[2]) + ".obj")
        $a = @("--target=$($j[0])-pc-windows-msvc") + $flags + $j[3] +
             @((Join-Path $s $j[1]), "-Fo$obj", "-Fe$(Join-Path $o $j[2])", "-link", "-nodefaultlib") + $j[4] +
             @("kernel32.lib")
        Run clang-cl $a | Out-Null
    }
    $script:Bin = $o
    return $o
}

# ---- Python wrappers (MANAGED.md 3.8) ---------------------------------------------------------------------------

$PyApp = Join-Path $Src "py\app"
$GtPy = Join-Path $Src "py\gt.py"

function Get-ToolVersion([string[]]$Opts, [string[]]$ArgList) {
    $f = Join-Path $Work "ver.txt"
    Tc $Opts $ArgList -OutFile $f -AllowFail | Out-Null
    return ((Get-Content $f -ErrorAction SilentlyContinue) -join " ").Trim()
}

function Gen-PyInstaller {
    $k = "pyinstaller"; $w = Reset-Kind $k
    # Onefile builds leave out the extension modules the app never imports (and the OpenSSL / Tcl DLLs they pull
    # in): the archive is then python3XY.dll + the C runtime + base_library.zip + the PYZ, small enough to commit.
    $slim = @()
    foreach ($m in "_hashlib", "hashlib", "_ssl", "ssl", "unicodedata", "_decimal", "decimal", "_lzma", "lzma", "_bz2", "bz2",
                   "_socket", "socket", "select", "selectors", "_ctypes", "ctypes", "_multiprocessing", "multiprocessing",
                   "_asyncio", "asyncio", "_overlapped", "_queue", "pyexpat", "xml", "_elementtree", "_uuid", "uuid",
                   "_sqlite3", "sqlite3", "_tkinter", "tkinter", "_wmi") {
        $slim += @("--exclude-module", $m)
    }
    $specs = @(
        @{ name = "pyi6_onefile"; py = "3.12"; mode = "--onefile"; extra = $slim },
        @{ name = "pyi6_onedir"; py = "3.12"; mode = "--onedir"; extra = @() },
        # The plain 5.13 build differs from the --key one only in the PYZ encryption: corpus only.
        @{ name = "pyi513_onefile"; py = "3.10"; mode = "--onefile"; extra = $slim; corpus = $true },
        @{ name = "pyi513_onefile_key"; py = "3.10"; mode = "--onefile"; extra = $slim + @("--key", "PgFixtureKey0123") })
    foreach ($s in $specs) {
        $n = $s.name
        try {
            $ver = Get-ToolVersion @("-Python", $s.py) @("python", "-I", "-c", "import PyInstaller,sys;print(PyInstaller.__version__, sys.version.split()[0])")
            $tool = "PyInstaller $($ver -replace ' ', ' / Python ')"
            $env:PYTHONPATH = ""
            if ($s.extra -contains "--key") {
                # Bytecode encryption needs tinyaes (removed in PyInstaller 6): installed into a private target dir.
                $deps = Join-Path $w "pydeps$($s.py)"
                Tc @() @("uv", "pip", "install", "--quiet", "--python", $s.py, "--target", $deps, "tinyaes") | Out-Null
                $env:PYTHONPATH = $deps
            }
            $a = @("pyinstaller", $s.mode, "--name", $n, "--noconfirm", "--clean", "--log-level", "WARN",
                   "--distpath", (Join-Path $w "dist"), "--workpath", (Join-Path $w "build_$n"),
                   "--specpath", (Join-Path $w "spec_$n"), "--paths", $PyApp,
                   "--add-data", ((Join-Path $PyApp "pgdemo\data.txt") + ";pgdemo")) + $s.extra + @((Join-Path $PyApp "hello_app.py"))
            Tc @("-Python", $s.py) $a | Out-Null
            $env:PYTHONPATH = ""
            $exe = if ($s.mode -eq "--onefile") { Join-Path $w "dist\$n.exe" } else { Join-Path $w "dist\$n\$n.exe" }
            $toc = Join-Path $Fix "$k\$n.toc.txt"
            Tc @("-Python", $s.py) @("python", "-I", $GtPy, "pyi-toc", $exe, $toc) | Out-Null
            $note = if ($s.extra -contains "--key") { "PYZ entries AES-encrypted, key 'PgFixtureKey0123' (CArchive member pyimod00_crypto_key)" } else { "" }
            if ($s.mode -eq "--onefile") {
                Publish $k $exe "$n.exe" $tool "$n.toc.txt" $note -ForceCorpus:($s.ContainsKey("corpus"))
            } else {
                Tc @("-Python", $s.py) @("python", "-I", $GtPy, "tree", (Join-Path $w "dist\$n"), (Join-Path $Fix "$k\$n.tree.txt")) | Out-Null
                Publish-Dir $k (Join-Path $w "dist\$n") $n $tool "$n.toc.txt, $n.tree.txt" "exe at $n/$n.exe, runtime in $n/_internal"
            }
        } catch {
            $env:PYTHONPATH = ""
            Add-Gap $k $n "PyInstaller" "$_"
        }
    }
    # Small committed twins: PyInstaller's own archive writers, minimal entries, a 2 KB stub (py/pyi_synth.py).
    $bin = Get-NativeBins
    foreach ($py in "3.12", "3.10") {
        $n = "pyi$(if ($py -eq '3.12') { '6' } else { '513' })_synthetic"
        try {
            $ver = Get-ToolVersion @("-Python", $py) @("python", "-I", "-c", "import PyInstaller,sys;print(PyInstaller.__version__, sys.version.split()[0])")
            $exe = Join-Path $w "$n.exe"
            Tc @("-Python", $py) @("python", "-I", (Join-Path $Src "py\pyi_synth.py"), (Join-Path $bin "payload64.exe"), $PyApp, (Join-Path $bin "cadll64.dll"), $exe) | Out-Null
            Tc @("-Python", $py) @("python", "-I", $GtPy, "pyi-toc", $exe, (Join-Path $Fix "$k\$n.toc.txt")) | Out-Null
            Publish $k $exe "$n.exe" "PyInstaller $($ver -replace ' ', ' / Python ') writers (pyi_synth.py)" "$n.toc.txt" "synthetic: real CArchive / PYZ format, minimal entries, 2 KB stub instead of the bootloader (not runnable)"
        } catch { Add-Gap $k $n "PyInstaller writers" "$_" }
    }
}

# ---- NSIS (MANAGED.md 3.9) -----------------------------------------------------------------------------------------

$Files = Join-Path $Src "files"

# Expected member list of one installer: [files] rows (output path, size, sha256, source) + the hand-written actions.
function Write-ExpectedFiles([string]$Out, [string]$Header, [object[]]$Members, [string]$ActionsFile) {
    $l = @("# expected members (written from the source script; size / sha256 of the file that goes in)", $Header,
           "[files]`tpath`tsize`tsha256`tsource")
    foreach ($m in $Members) { $l += "$($m[0])`t$((Get-Item $m[1]).Length)`t$(Get-Sha256 $m[1])`t$($m[2])" }
    if ($ActionsFile) { $l += @(Get-Content -Encoding utf8 $ActionsFile) }
    Write-Text $Out $l
}

function Gen-Nsis {
    $k = "nsis"; $w = Reset-Kind $k
    $bin = Get-NativeBins
    Add-Truth $k (Join-Path $Src "nsis\demo.nsi") | Out-Null
    $variants = @()
    foreach ($c in "zlib", "bzip2", "lzma") {
        foreach ($solid in $false, $true) {
            $variants += @{ ver = "2.46"; cs = "a"; comp = $c; solid = $solid }
            $variants += @{ ver = "3.11"; cs = "a"; comp = $c; solid = $solid }
            $variants += @{ ver = "3.11"; cs = "u"; comp = $c; solid = $solid }
        }
    }
    foreach ($v in $variants) {
        $tag = if ($v.ver -eq "2.46") { "nsis246" } else { "nsis311$($v.cs)" }
        $n = "$tag`_$($v.comp)$(if ($v.solid) { '_solid' })"
        try {
            $home_ = Join-Path $TCDir "nsis\$($v.ver)"
            $plug = Join-Path $w "plug_$($v.cs)"
            New-Item -ItemType Directory -Force $plug | Out-Null
            Copy-Item -Force (Join-Path $bin "pgplug_$($v.cs).dll") (Join-Path $plug "pgplug.dll")
            $out = Join-Path $w "$n.exe"
            $a = @("/V3", "/DCOMP=$($v.comp)", "/DOUTFILE=$out", "/DPAYLOAD=$(Join-Path $bin 'payload32.exe')",
                   "/DFILESDIR=$Files", "/DPLUGDIR=$plug")
            if ($v.solid) { $a += "/DSOLID" }
            if ($v.cs -eq "u") { $a += "/DUNI" }
            $a += (Join-Path $Src "nsis\demo.nsi")
            Tc @() (@((Join-Path $home_ "makensis.exe")) + $a) -OutFile (Join-Path $w "$n.log") | Out-Null
            Copy-Sanitized (Join-Path $w "$n.log") (Join-Path $Fix "$k\$n.makensis.txt")
            $pdir = if ($v.ver -eq "2.46") { Join-Path $home_ "Plugins" } else { Join-Path $home_ ("Plugins\x86-" + $(if ($v.cs -eq "u") { "unicode" } else { "ansi" })) }
            $members = @(
                @('$INSTDIR\app.exe', (Join-Path $bin "payload32.exe"), "payload32.exe"),
                @('$INSTDIR\readme.txt', (Join-Path $Files "readme.txt"), "readme.txt"),
                @('$INSTDIR\data\config.ini', (Join-Path $Files "config.ini"), "config.ini"),
                @('$INSTDIR\extras\extra.exe', (Join-Path $bin "payload32.exe"), "payload32.exe"),
                @('$PLUGINSDIR\nsExec.dll', (Join-Path $pdir "nsExec.dll"), "NSIS $($v.ver) plugin"),
                @('$PLUGINSDIR\System.dll', (Join-Path $pdir "System.dll"), "NSIS $($v.ver) plugin"),
                @('$PLUGINSDIR\pgplug.dll', (Join-Path $plug "pgplug.dll"), "pgplug_$($v.cs).dll (tools/managed_fixtures_b/src/nsplug.c)"))
            $hdr = "# makensis $($v.ver) $(if ($v.cs -eq 'u') { 'Unicode' } else { 'ANSI' }), SetCompressor $(if ($v.solid) { '/SOLID ' })$($v.comp)"
            Write-ExpectedFiles (Join-Path $Fix "$k\$n.files.txt") $hdr $members (Join-Path $Src "nsis\demo.actions.txt")
            Publish $k $out "$n.exe" "makensis $($v.ver) ($(if ($v.cs -eq 'u') { 'Unicode' } else { 'ANSI' }))" "demo.nsi, $n.files.txt, $n.makensis.txt"
        } catch { Add-Gap $k $n "makensis $($v.ver)" "$_" }
    }
}

# ---- Inno Setup (MANAGED.md 3.10) --------------------------------------------------------------------------------

# Encryption in Inno < 6.4 needs the separately distributed ISCrypt.dll next to ISCC.exe. The generator never
# downloads it: it is used when present in .toolchains\inno\<ver>\app or named by env PG_ISCRYPT (the compiler is
# then copied into the work dir so the shared toolchain stays untouched). Without it the encrypted variants are gaps.
function Get-InnoCompiler([string]$Ver, [string]$W, [switch]$Crypt) {
    $app = Join-Path $TCDir "inno\$Ver\app"
    if (-not $Crypt -or (Test-Path (Join-Path $app "ISCrypt.dll"))) { return (Join-Path $app "ISCC.exe") }
    if (-not $env:PG_ISCRYPT -or -not (Test-Path $env:PG_ISCRYPT)) {
        throw "Encryption=yes needs ISCrypt.dll (Inno < 6.4): not in .toolchains\inno\$Ver\app and env PG_ISCRYPT not set (never downloaded by the generator)"
    }
    $dst = Join-Path $W "inno_$Ver"
    if (-not (Test-Path $dst)) { Copy-Item -Recurse $app $dst }
    Copy-Item -Force $env:PG_ISCRYPT (Join-Path $dst "ISCrypt.dll")
    return (Join-Path $dst "ISCC.exe")
}

function Gen-Inno {
    $k = "inno"; $w = Reset-Kind $k
    $bin = Get-NativeBins
    Add-Truth $k (Join-Path $Src "inno\demo.iss") | Out-Null
    $variants = @()
    # Inno's names: zip = zlib (deflate), bzip = bzip2, lzma, lzma2.
    foreach ($ver in "5.5.9", "5.6.1", "6.0.5") {
        $variants += @{ ver = $ver; comp = "zip"; solid = "no"; enc = $false }
        $variants += @{ ver = $ver; comp = "lzma2"; solid = "yes"; enc = $false }
    }
    $variants += @{ ver = "5.6.1"; comp = "bzip"; solid = "no"; enc = $false }
    $variants += @{ ver = "6.0.5"; comp = "lzma"; solid = "no"; enc = $false }
    $variants += @{ ver = "5.5.9"; comp = "lzma2"; solid = "yes"; enc = $true }
    $variants += @{ ver = "6.0.5"; comp = "zip"; solid = "no"; enc = $true }
    foreach ($v in $variants) {
        $n = "inno$($v.ver -replace '\.', '')_$($v.comp)$(if ($v.solid -eq 'yes') { '_solid' })$(if ($v.enc) { '_enc' })"
        try {
            $iscc = Get-InnoCompiler $v.ver $w -Crypt:$v.enc
            $a = @("/Q", "/DCOMP=$($v.comp)", "/DSOLID=$($v.solid)", "/DOUTDIR=$w", "/DOUTNAME=$n",
                   "/DPAYLOAD=$(Join-Path $bin 'payload32.exe')", "/DPAYLOAD64=$(Join-Path $bin 'payload64.exe')",
                   "/DHELPERDLL=$(Join-Path $bin 'cadll32.dll')", "/DFILESDIR=$Files")
            if ($v.enc) { $a += "/DENC" }
            $a += (Join-Path $Src "inno\demo.iss")
            Tc @() (@($iscc) + $a) | Out-Null
            $out = Join-Path $w "$n.exe"
            $members = @(
                @('{app}\app.exe', (Join-Path $bin "payload32.exe"), "payload32.exe"),
                @('{app}\readme.txt', (Join-Path $Files "readme.txt"), "readme.txt"),
                @('{app}\data\config.ini', (Join-Path $Files "config.ini"), "config.ini"),
                @('{app}\bin\tool64.exe', (Join-Path $bin "payload64.exe"), "payload64.exe"),
                @('{app}\helper.dll', (Join-Path $bin "cadll32.dll"), "cadll32.dll"),
                @('{tmp}\codehelper.dll', (Join-Path $bin "cadll32.dll"), "cadll32.dll (dontcopy)"))
            $hdr = "# ISCC $($v.ver), Compression=$($v.comp), SolidCompression=$($v.solid)$(if ($v.enc) { ', Password=pgfixture, Encryption=yes' })"
            Write-ExpectedFiles (Join-Path $Fix "$k\$n.files.txt") $hdr $members (Join-Path $Src "inno\demo.actions.txt")
            $ie = @("innoextract", "--list")
            if ($v.enc) { $ie += @("--password", "pgfixture") }
            Tc @() ($ie + @($out)) -OutFile (Join-Path $Fix "$k\$n.innoextract.txt") -AllowFail | Out-Null
            $note = if ($v.enc) { "files encrypted (ARCFOUR via ISCrypt.dll), password 'pgfixture'" } else { "" }
            Publish $k $out "$n.exe" "Inno Setup $($v.ver) (ISCC)" "demo.iss, $n.files.txt, $n.innoextract.txt" $note
        } catch { Add-Gap $k $n "Inno Setup $($v.ver)" "$_" }
    }
}

# ---- the other kinds: one file per area -------------------------------------------------------------------------

foreach ($f in (Get-ChildItem (Join-Path $Src "steps") -Filter *.ps1 | Sort-Object Name)) { . $f.FullName }

# ---- driver -------------------------------------------------------------------------------------------------------

$Steps = [ordered]@{
    pyinstaller = { Gen-PyInstaller }
    py2exe = { Gen-Py2exe }
    cx_freeze = { Gen-CxFreeze }
    nuitka = { Gen-Nuitka }
    pyoxidizer = { Gen-PyOxidizer }
    pyz = { Gen-Pyz }
    nsis = { Gen-Nsis }
    inno = { Gen-Inno }
    msi = { Gen-Msi }
    cab = { Gen-Cab }
    node_sea = { Gen-NodeSea }
    pkg = { Gen-NodePkg }
    nexe = { Gen-NodeNexe }
    bun = { Gen-NodeBun }
    deno = { Gen-NodeDeno }
    asar = { Gen-NodeAsar }
    par = { Gen-Par }
    ocran = { Gen-Ocran }
    jar_exe = { Gen-JarExe }
}

$IndexPath = Join-Path $Fix "index_b.tsv"
$IndexCols = @("kind", "name", "location", "path", "size", "sha256", "tool", "truth", "note")
$selected = if ($Only.Count) { @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ }) } else { @($Steps.Keys) }
foreach ($s in $selected) { if (-not $Steps.Contains($s)) { throw "unknown kind '$s' (known: $($Steps.Keys -join ', '))" } }

Say "root=$Root toolchains=$TCDir corpus=$Corpus"
foreach ($s in $selected) {
    Say "== $s"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { & $Steps[$s] } catch { Add-Gap $s "*" $s "$_" }
    Say ("   {0} took {1:N0} s" -f $s, $sw.Elapsed.TotalSeconds)
}

# Merge with the rows of kinds not regenerated this run.
$old = @()
if (Test-Path $IndexPath) {
    $old = @(Get-Content -Encoding utf8 $IndexPath | Where-Object { $_ -and -not $_.StartsWith("#") -and -not $_.StartsWith("kind`t") } |
        ForEach-Object {
            $c = $_ -split "`t"; $o = [ordered]@{}
            for ($i = 0; $i -lt $IndexCols.Count; $i++) { $o[$IndexCols[$i]] = if ($i -lt $c.Count) { $c[$i] } else { "" } }
            [pscustomobject]$o
        } | Where-Object { $selected -notcontains $_.kind })
}
$all = @(@($old) + @($script:Rows) | Sort-Object kind, name)
$lines = @("# wrapper / container / installer fixtures (tools/gen_managed_fixtures_b.ps1). path is relative to tests/fixtures/managed (location committed) or %PEREGRINE_CORPUS% (location corpus); truth files are always in tests/fixtures/managed/<kind>/",
           ($IndexCols -join "`t"))
foreach ($r in $all) { $lines += (($IndexCols | ForEach-Object { [string]$r.$_ }) -join "`t") }
Write-Text $IndexPath $lines
& (Join-Path $Src "write_readme.ps1") -Index $IndexPath -Out (Join-Path $Fix "README_b.md")
if (-not $Keep) { Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue }
Say ("done: {0} fixtures, {1} gaps" -f @($script:Rows | Where-Object { $_.location -ne "gap" }).Count, @($script:Rows | Where-Object { $_.location -eq "gap" }).Count)
