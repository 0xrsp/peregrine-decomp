# Modern .NET fixtures built with the .NET SDK 10 from tests/fixtures/managed/dotnet/src/sdk/hello (called by
# gen_dotnet.ps1). Output: tests/fixtures/managed/dotnet/sdk/<variant>/ (files <= 256 KiB) or the corpus
# %PEREGRINE_CORPUS%\dotnet\sdk\<variant>\ (larger ones); ground truth stays next to the committed fixture.
#   il-embedded-pdb   framework-dependent hello.dll (Roslyn, DebugType=embedded: MPDB debug-directory entry)
#   sf-fdd            single-file bundle, framework-dependent (uncompressed): hello.exe = apphost + bundle
#   sf-sc             single-file bundle, self-contained + trimmed, uncompressed
#   sf-sc-compressed  single-file bundle, self-contained + trimmed, EnableCompressionInSingleFile (deflate)
#   r2r               ReadyToRun hello.dll (framework-dependent), crossgen2 --map / --mapcsv output as ground truth
#   aot, aot-nostack  NativeAOT hello.exe with / without stack-trace data (StackTraceSupport=false), size-optimized,
#                     + native PDB, `llvm-pdbutil dump --symbols` and the ILC map file
# Bundles: <name>.members.txt (mdump bundlecheck against the same app published without PublishSingleFile).
# Self-contained, ReadyToRun and NativeAOT need NuGet packages (runtime pack, crossgen2, ILCompiler): a variant that
# fails (offline machine) is reported and skipped; the others are still written.
param([string]$MdumpDll = "")
. (Join-Path $PSScriptRoot "common.ps1")

$fmt = "dotnet"
$fx = Get-FxDir $fmt
$proj = Join-Path $fx "src\sdk\hello"
$work = Get-Scratch "dotnet-sdk"
$pdbutil = "llvm-pdbutil"
$common = @("-c", "Release", "-r", "win-x64", "-nologo", "-v:q", "-p:Deterministic=true")

function Invoke-Publish([string]$variant, [string[]]$props) {
    $dir = Join-Path $work $variant
    New-Dir $dir | Out-Null
    Copy-Item (Join-Path $proj "*") $dir
    $out = Join-Path $dir "out"
    # NativeAOT links with the MSVC linker, which ILCompiler finds through vswhere.exe (not on PATH by default).
    $path = (Get-TcEnv @())["Path"]
    $vsInstaller = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer"
    if (Test-Path $vsInstaller) { $path = "$path;$vsInstaller" }
    Invoke-Tool -Exe dotnet -ArgList (@("publish", (Join-Path $dir "hello.csproj"), "-o", $out) + $common + $props) -Quiet `
        -ExtraEnv @{ Path = $path } | Out-Null
    return $out
}

function Invoke-Mdump([string[]]$a) { Invoke-Tool -Exe dotnet -ArgList (@($MdumpDll) + $a) -Quiet | Out-Null }

function Save-Variant([string]$variant, [string]$file, [string]$name = "") {
    if (-not $name) { $name = [IO.Path]::GetFileName($file) }
    return Save-Fixture $file $fmt "sdk\$variant\$name"
}

# Ground-truth text: next to the binary it describes (committed or corpus).
function Save-Truth([string]$variant, [string]$binDest, [string]$file, [string]$name) {
    $dst = Join-Path (Split-Path $binDest) $name
    Copy-Item -Force $file $dst
    $corpus = $binDest.StartsWith($script:CorpusRoot, [StringComparison]::OrdinalIgnoreCase)
    [void]$script:Placed.Add([pscustomobject]@{ Fmt = $fmt; Rel = "sdk\$variant\$name"; Size = (Get-Item $dst).Length; Corpus = $corpus })
}

foreach ($d in @((Join-Path $fx "sdk"), (Join-Path $script:CorpusRoot "$fmt\sdk"))) { if (Test-Path $d) { Remove-Item -Recurse -Force $d } }

$variants = @(
    @{ Name = "il-embedded-pdb"; Props = @("--self-contained", "false", "-p:DebugType=embedded", "-p:UseAppHost=false") },
    @{ Name = "sf-fdd"; Props = @("--self-contained", "false", "-p:PublishSingleFile=true", "-p:DebugType=none");
       Ref = @("--self-contained", "false", "-p:DebugType=none") },
    @{ Name = "sf-sc"; Props = @("--self-contained", "true", "-p:PublishSingleFile=true", "-p:PublishTrimmed=true", "-p:DebugType=none");
       Ref = @("--self-contained", "true", "-p:PublishTrimmed=true", "-p:DebugType=none") },
    @{ Name = "sf-sc-compressed"; Props = @("--self-contained", "true", "-p:PublishSingleFile=true", "-p:PublishTrimmed=true",
       "-p:EnableCompressionInSingleFile=true", "-p:DebugType=none");
       Ref = @("--self-contained", "true", "-p:PublishTrimmed=true", "-p:DebugType=none") },
    @{ Name = "r2r"; Props = @("--self-contained", "false", "-p:PublishReadyToRun=true", "-p:DebugType=none", "-p:UseAppHost=false",
       "-p:PublishReadyToRunCrossgen2ExtraArgs=--map%3B--mapcsv") },
    @{ Name = "aot"; Props = @("-p:PublishAot=true", "-p:OptimizationPreference=Size", "-p:IlcGenerateMapFile=true") },
    @{ Name = "aot-nostack"; Props = @("-p:PublishAot=true", "-p:OptimizationPreference=Size", "-p:IlcGenerateMapFile=true",
       "-p:StackTraceSupport=false") }
)
$failed = @()
foreach ($v in $variants) {
    $name = $v.Name
    Write-Step "dotnet sdk: $name"
    try {
        $out = Invoke-Publish $name $v.Props
        switch -Wildcard ($name) {
            "il-embedded-pdb" {
                $bin = Save-Variant $name (Join-Path $out "hello.dll")
                $t = Join-Path $work "$name.mdump.txt"
                Invoke-Mdump @("meta", $bin, $t)
                Save-Truth $name $bin $t "hello.dll.mdump.txt"
                $il = Join-Path $work "$name.il.txt"
                Invoke-Tool -Exe ilspycmd -ArgList @("-il", $bin) -Out $il -Quiet | Out-Null
                Convert-Dump $il -Replace @((Split-Path $bin), ".") -DropLinesMatching @('^// MVID', '^\s*// Timestamp', '^// Image base')
                Save-Truth $name $bin $il "hello.dll.il.txt"
            }
            "sf-*" {
                $bin = Save-Variant $name (Join-Path $out "hello.exe")
                $ref = Invoke-Publish "$name-ref" $v.Ref
                Remove-Item (Join-Path $ref "hello.exe") -ErrorAction SilentlyContinue
                $t = Join-Path $work "$name.members.txt"
                Invoke-Mdump @("bundlecheck", (Join-Path $out "hello.exe"), $ref, $t)
                Save-Truth $name $bin $t "hello.exe.members.txt"
                $listing = (Get-ChildItem $out -File | Sort-Object Name | ForEach-Object { "{0}`t{1}" -f $_.Name, $_.Length }) -join "`n"
                $lt = Join-Path $work "$name.publish.txt"
                Write-TextLf $lt ("# files next to the bundle after publish (name size)`n" + $listing + "`n")
                Save-Truth $name $bin $lt "publish-dir.txt"
            }
            "r2r" {
                $bin = Save-Variant $name (Join-Path $out "hello.dll")
                $t = Join-Path $work "$name.mdump.txt"
                Invoke-Mdump @("meta", (Join-Path $out "hello.dll"), $t)
                Save-Truth $name $bin $t "hello.dll.mdump.txt"
                foreach ($m in Get-ChildItem (Join-Path $work $name) -Recurse -Include *.map, *.map.csv, *.r2rmap -ErrorAction SilentlyContinue) {
                    Save-Truth $name $bin $m.FullName ($m.Name + ".txt")
                }
            }
            "aot*" {
                $bin = Save-Variant $name (Join-Path $out "hello.exe") -ForceCorpus
                $pdb = Join-Path $out "hello.pdb"
                if (Test-Path $pdb) {
                    Save-Truth $name $bin $pdb "hello.pdb"
                    $sym = Join-Path $work "$name.symbols.txt"
                    Invoke-Tool -Exe $pdbutil -ArgList @("dump", "--symbols", $pdb) -Out $sym -Quiet | Out-Null
                    Convert-Dump $sym -Replace @($out, ".")
                    Save-Truth $name $bin $sym "hello.pdb.symbols.txt"
                }
                foreach ($m in Get-ChildItem (Join-Path $work $name) -Recurse -Include *.map.xml, *.mstat -ErrorAction SilentlyContinue) {
                    Save-Truth $name $bin $m.FullName $m.Name
                }
            }
        }
    } catch {
        Write-Warn2 "dotnet sdk ${name}: $_"
        $failed += $name
    }
}
if ($failed.Count) { Write-Warn2 ("dotnet sdk variants skipped: " + ($failed -join ", ")) }
