# Node.js / JavaScript wrappers (docs/MANAGED.md 3.12): Node SEA, pkg, nexe, Bun --compile, Deno compile, asar.
# Dot-sourced by tools/gen_managed_fixtures_b.ps1. Ground truth: the input file trees + each tool's own listing.

$NodeSrc = Join-Path $Src "node"
$NodeApp = Join-Path $NodeSrc "app"

# Copy of the app in the work dir (tools write next to their inputs; the sources stay clean).
function Get-NodeWorkApp([string]$W) {
    $a = Join-Path $W "app"
    if (-not (Test-Path $a)) { Copy-Item -Recurse $NodeApp $a }
    return $a
}

# The node on PATH can be a version-manager shim (nvm): ask node itself for the real binary.
function Get-RealNode {
    $p = (& node -p "process.execPath" | Select-Object -First 1).Trim()
    if (-not $p -or -not (Test-Path $p)) { throw "node not found" }
    return $p
}

function Write-NodeTree([string]$Kind) {
    Tc @("-Python", "3.12") @("python", "-I", $GtPy, "tree", $NodeApp, (Join-Path $Fix "$Kind\node_app.tree.txt")) | Out-Null
}

# Bundles app/index.js (+ lib/util.js) into one CommonJS file: SEA can only require built-in modules.
function Get-NodeBundle([string]$W) {
    $out = Join-Path $W "bundle.js"
    if (-not (Test-Path $out)) {
        Tc @() @("bun", "build", (Join-Path (Get-NodeWorkApp $W) "index.js"), "--target=node", "--format=cjs", "--outfile", $out) | Out-Null
    }
    return $out
}

function Gen-NodeSea {
    $k = "node_sea"; $w = Reset-Kind $k
    Write-NodeTree $k
    $node = Get-RealNode
    $nodeVer = (& $node --version).Trim()
    $bundle = Get-NodeBundle $w
    Copy-Item $bundle (Join-Path $Fix "$k\bundle.js")
    $assetPath = (Join-Path $NodeApp "assets\data.txt") -replace "\\", "/"
    foreach ($cc in $false, $true) {
        $n = if ($cc) { "sea_codecache" } else { "sea" }
        try {
            $blob = Join-Path $w "$n.blob"
            $cfg = Join-Path $w "$n.json"
            $json = "{`n  `"main`": `"$($bundle -replace '\\', '/')`",`n  `"output`": `"$($blob -replace '\\', '/')`",`n" +
                    "  `"disableExperimentalSEAWarning`": true,`n  `"useSnapshot`": false,`n  `"useCodeCache`": $(if ($cc) { 'true' } else { 'false' }),`n" +
                    "  `"assets`": { `"data.txt`": `"$assetPath`" }`n}"
            Write-Text $cfg @($json)
            Run $node @("--experimental-sea-config", $cfg) -Cwd $w | Out-Null
            $exe = Join-Path $w "$n.exe"
            Copy-Item -Force $node $exe
            Tc @() @("postject", $exe, "NODE_SEA_BLOB", $blob, "--sentinel-fuse", "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2", "--overwrite") | Out-Null
            Copy-Sanitized $cfg (Join-Path $Fix "$k\$n.sea-config.json")
            Publish $k $blob "$n.blob" "node $nodeVer --experimental-sea-config" "$n.sea-config.json, bundle.js" "the NODE_SEA_BLOB resource of $n.exe, standalone"
            Publish $k $exe "$n.exe" "node $nodeVer + postject" "$n.sea-config.json, bundle.js, $n.blob, node_app.tree.txt" "$(if ($cc) { 'useCodeCache: V8 code cache in the blob' } else { 'main script as source' }); signature invalidated by postject"
        } catch { Add-Gap $k $n "node $nodeVer + postject" "$_" }
    }
}

function Gen-NodePkg {
    $k = "pkg"; $w = Reset-Kind $k
    Write-NodeTree $k
    $node = Get-RealNode
    $major = ((& $node --version).Trim() -replace "^v(\d+)\..*$", '$1')
    $app = Get-NodeWorkApp $w
    $ver = Get-ToolVersion @() @("pkg", "--version")
    $variants = @(
        @{ name = "pkg_bytecode"; extra = @() },
        @{ name = "pkg_source_gzip"; extra = @("--no-bytecode", "--public", "--public-packages", "*", "--compress", "GZip") },
        @{ name = "pkg_source_brotli"; extra = @("--no-bytecode", "--public", "--public-packages", "*", "--compress", "Brotli") })
    foreach ($v in $variants) {
        $n = $v.name
        try {
            $out = Join-Path $w "$n.exe"
            Tc @() (@("pkg", $app, "--targets", "node$major-win-x64", "--output", $out) + $v.extra) -Cwd $app | Out-Null
            Publish $k $out "$n.exe" "@yao-pkg/pkg $ver (node$major-win-x64)" "node_app.tree.txt" "$(if ($v.extra.Count) { 'sources, ' + $v.extra[-1] + ' compressed' } else { 'V8 bytecode, sources stripped' }); /snapshot virtual FS"
        } catch { Add-Gap $k $n "@yao-pkg/pkg $ver" "$_" }
    }
}

function Gen-NodeNexe {
    $k = "nexe"; $w = Reset-Kind $k
    Write-NodeTree $k
    $app = Get-NodeWorkApp $w
    $n = "nexe"
    try {
        $out = Join-Path $w "$n.exe"
        # nexe ships prebuilt runtimes only for old Node versions; 14.15.3 is the newest Windows x64 one.
        Tc @() @("nexe", (Join-Path $app "index.js"), "--target", "windows-x64-14.15.3", "--resource", "assets/**/*", "--output", $out) -Cwd $app | Out-Null
        Publish $k $out "$n.exe" "nexe 5 (windows-x64-14.15.3)" "node_app.tree.txt" "<nexe~~sentinel> trailer"
    } catch { Add-Gap $k $n "nexe" "$_" }
}

function Gen-NodeBun {
    $k = "bun"; $w = Reset-Kind $k
    Write-NodeTree $k
    $app = Get-NodeWorkApp $w
    $n = "bun_compile"
    try {
        $ver = Get-ToolVersion @() @("bun", "--version")
        $out = Join-Path $w "$n.exe"
        Tc @() @("bun", "build", "--compile", (Join-Path $app "index.js"), (Join-Path $app "assets\data.txt"), "--outfile", $out) -Cwd $app | Out-Null
        Publish $k $out "$n.exe" "bun $ver build --compile" "node_app.tree.txt" "index.js + lib/util.js bundled, assets/data.txt embedded; .bun section"
    } catch { Add-Gap $k $n "bun" "$_" }
}

function Gen-NodeDeno {
    $k = "deno"; $w = Reset-Kind $k
    Write-NodeTree $k
    Copy-Item (Join-Path $NodeSrc "deno_main.ts") (Join-Path $Fix "$k\deno_main.ts")
    $n = "deno_compile"
    try {
        $ver = Get-ToolVersion @() @("deno", "--version")
        $src = Join-Path $w "src"
        New-Item -ItemType Directory -Force $src | Out-Null
        Copy-Item -Recurse $NodeApp (Join-Path $src "app")
        Copy-Item (Join-Path $NodeSrc "deno_main.ts") $src
        $out = Join-Path $w "$n.exe"
        Tc @() @("deno", "compile", "--allow-read", "--include", "app/assets/data.txt", "--output", $out, "deno_main.ts") -Cwd $src | Out-Null
        Publish $k $out "$n.exe" "deno compile ($(($ver -split ' ')[0..1] -join ' '))" "deno_main.ts, node_app.tree.txt" "deno_main.ts + app/lib/util_esm.js + app/assets/data.txt embedded"
    } catch { Add-Gap $k $n "deno" "$_" }
}

function Gen-NodeAsar {
    $k = "asar"; $w = Reset-Kind $k
    Write-NodeTree $k
    $app = Get-NodeWorkApp $w
    $ver = Get-ToolVersion @() @("asar", "--version")
    foreach ($v in @(@{ name = "app"; extra = @() }, @{ name = "app_unpacked"; extra = @("--unpack-dir", "assets") })) {
        $n = $v.name
        try {
            $out = Join-Path $w "$n.asar"
            Tc @() (@("asar", "pack", $app, $out) + $v.extra) | Out-Null
            Tc @() @("asar", "list", $out) -OutFile (Join-Path $Fix "$k\$n.list.txt") | Out-Null
            Publish $k $out "$n.asar" "@electron/asar $ver" "$n.list.txt, node_app.tree.txt" "$(if ($v.extra.Count) { 'assets/ stored outside: ' + $n + '.asar.unpacked/' } else { '' })"
            if ($v.extra.Count) {
                $ud = "$out.unpacked"
                foreach ($f in (Get-ChildItem -Recurse -File $ud)) {
                    $rel = $f.FullName.Substring($ud.Length).TrimStart("\") -replace "\\", "/"
                    Publish $k $f.FullName "$n.asar.unpacked/$rel" "@electron/asar $ver" "$n.list.txt" "unpacked member of $n.asar"
                }
            }
        } catch { Add-Gap $k $n "@electron/asar" "$_" }
    }
}
