# Android fixtures (docs/MANAGED.md 3.3). Output: tests/fixtures/managed/android/
#   dex/fx-api<N>.dex     d8 of the Java fixture classes (java/src/j8) + the app classes at min-api N
#                         (21 -> dex 035, 24 -> 037, 26 -> 038, 28 -> 039, 36 -> newest d8 writes); -release variant
#   dex/*.dexdump.txt     `dexdump -d -f -h` (ground truth for the dex reader and the Dalvik decoder)
#   apk/fx.apk            aapt2-linked apk: binary AndroidManifest.xml, resources.arsc (+ fr / land-v24 configs),
#                         classes.dex + classes2.dex (multidex), lib/x86_64 + lib/arm64-v8a libfx.so, res/raw,
#                         zipaligned, signed by apksigner v1 + v2 + v3 (+ fx.apk.idsig, v4)
#   apk/fx-config.fr.apk  config split of the same link, signed
#   apk/fx.xapk, fx.apks  zips of the base + split apks (xapk with manifest.json, apks with splits/)
#   apk/*.txt             aapt2 dump badging / xmltree / resources / strings, apksigner verify, zip listings;
#                         AndroidManifest.axml + resources.arsc extracted standalone for the decoders
. (Join-Path $PSScriptRoot "common.ps1")

$fx = Get-FxDir "android"
$src = Join-Path $fx "src"
$work = Get-Scratch "android"
$jdk = @("-Jdk", "21")
$androidJar = Join-Path $script:TcDir "android\platforms\android-36\android.jar"
if (-not (Test-Path $androidJar)) { throw "android.jar not found: $androidJar" }

Write-Step "android: resources (aapt2 compile / link)"
$resZip = Join-Path $work "res.zip"
Invoke-Tool -Opts $jdk -Exe aapt2 -ArgList @("compile", "--dir", (Join-Path $src "res"), "-o", $resZip) | Out-Null
$gen = New-Dir (Join-Path $work "gen")
$linked = Join-Path $work "linked.apk"
$splitFr = Join-Path $work "split-fr.apk"
Invoke-Tool -Opts $jdk -Exe aapt2 -ArgList @("link", "-o", $linked, "-I", $androidJar, "--manifest", (Join-Path $src "AndroidManifest.xml"),
    "--java", $gen, "--min-sdk-version", "24", "--target-sdk-version", "36", "--version-code", "7", "--version-name", "1.2.3",
    "--split", "${splitFr};fr", $resZip) | Out-Null

Write-Step "android: javac + d8"
$classes = New-Dir (Join-Path $work "classes")
$files = @()
$files += Get-ChildItem (Join-Path $src "java") -Recurse -Filter *.java | ForEach-Object { $_.FullName }
$files += Get-ChildItem $gen -Recurse -Filter *.java | ForEach-Object { $_.FullName }
$files += Get-ChildItem (Join-Path $script:FxRoot "java\src\j8") -Recurse -Filter *.java | ForEach-Object { $_.FullName }
$argfile = Join-Path $work "javac.txt"
Write-TextLf $argfile ((($files | ForEach-Object { $_ -replace "\\", "/" }) -join "`n") + "`n")
Invoke-Tool -Opts $jdk -Exe javac -ArgList @("--release", "11", "-cp", $androidJar, "-encoding", "UTF-8", "-g", "-d", $classes,
    "-Xlint:none", "-nowarn", "@$argfile") | Out-Null
$appClasses = @(Get-ChildItem (Join-Path $classes "com\peregrine\apk") -Filter *.class | ForEach-Object { $_.FullName })
$fxClasses = @(Get-ChildItem (Join-Path $classes "com\peregrine\fx") -Filter *.class | ForEach-Object { $_.FullName })

$dexDir = Reset-Dir (Join-Path $fx "dex")
function Invoke-D8([string]$out, [string[]]$inputs, [string[]]$flags) {
    $od = Reset-Dir (Join-Path $work ("d8-" + [IO.Path]::GetFileNameWithoutExtension($out)))
    Invoke-Tool -Opts $jdk -Exe d8 -ArgList (@("--lib", $androidJar, "--output", $od) + $flags + $inputs) -Quiet | Out-Null
    Copy-Item (Join-Path $od "classes.dex") $out
}
function Write-Dexdump([string]$dex) {
    $o = "$dex.dexdump.txt"
    Invoke-Tool -Opts $jdk -Exe dexdump -ArgList @("-d", "-f", "-h", $dex) -Out $o -Quiet | Out-Null
    Convert-Dump $o -Replace @($dex, [IO.Path]::GetFileName($dex))
}
foreach ($api in @(21, 24, 26, 28, 36)) {
    $d = Join-Path $dexDir "fx-api$api.dex"
    Invoke-D8 $d ($appClasses + $fxClasses) @("--min-api", "$api")
    Write-Note ("fx-api{0}.dex: {1}" -f $api, [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($d), 0, 7).Replace("`n", " "))
}
Invoke-D8 (Join-Path $dexDir "fx-api28-release.dex") ($appClasses + $fxClasses) @("--min-api", "28", "--release")
# multidex pair for the apk: app classes in classes.dex, the Java fixture classes in classes2.dex
$dex1 = Join-Path $dexDir "multidex-classes.dex"
$dex2 = Join-Path $dexDir "multidex-classes2.dex"
Invoke-D8 $dex1 $appClasses @("--min-api", "24")
Invoke-D8 $dex2 $fxClasses @("--min-api", "24")
foreach ($d in Get-ChildItem $dexDir -Filter *.dex) { Write-Dexdump $d.FullName }

Write-Step "android: native libs"
$so64 = Join-Path $work "libfx-x86_64.so"
$soArm = Join-Path $work "libfx-arm64.so"
Invoke-Tool -Exe clang -ArgList @("--target=x86_64-linux-android24", "-shared", "-nostdlib", "-fuse-ld=lld", "-O2", "-fPIC",
    "-o", $so64, (Join-Path $src "native\fx.c")) | Out-Null
Invoke-Tool -Exe clang -ArgList @("--target=aarch64-linux-android24", "-shared", "-nostdlib", "-fuse-ld=lld", "-O2", "-fPIC",
    "-o", $soArm, (Join-Path $src "native\fx.c")) | Out-Null

Write-Step "android: apk (multidex, native libs, zipalign, apksigner v1 + v2 + v3 + v4)"
$apkDir = Reset-Dir (Join-Path $fx "apk")
$unaligned = Join-Path $work "fx-unaligned.apk"
New-Zip $unaligned @(
    @("deflated", "classes.dex", $dex1),
    @("deflated", "classes2.dex", $dex2),
    @("stored", "lib/x86_64/libfx.so", $so64),
    @("stored", "lib/arm64-v8a/libfx.so", $soArm),
    @("deflated", "assets/readme.txt", (Join-Path $src "res\raw\data.txt"))
) -Base $linked
$ks = New-TestKeystore $work
$signArgs = @("--ks", $ks, "--ks-pass", "pass:fixture-pass", "--ks-key-alias", "fixture", "--v1-signing-enabled", "true",
              "--v2-signing-enabled", "true", "--v3-signing-enabled", "true")
function Invoke-AlignSign([string]$in, [string]$out, [switch]$V4) {
    $aligned = Join-Path $work ("aligned-" + [IO.Path]::GetFileName($out))
    Invoke-Tool -Opts $jdk -Exe zipalign -ArgList @("-f", "-p", "4", $in, $aligned) -Quiet | Out-Null
    $v4args = if ($V4) { @("--v4-signing-enabled", "true") } else { @("--v4-signing-enabled", "false") }
    Invoke-Tool -Opts $jdk -Exe apksigner -ArgList (@("sign") + $signArgs + $v4args + @("--out", $out, $aligned)) -Quiet | Out-Null
    $vo = "$out.apksigner.txt"
    # --min-sdk-version 21 makes apksigner check the v1 (JAR) signature too; the idsig file adds the v4 check.
    $verifyArgs = @("verify", "--verbose", "--print-certs", "--min-sdk-version", "21")
    if ($V4) { $verifyArgs += @("--v4-signature-file", "$out.idsig") }
    Invoke-Tool -Opts $jdk -Exe apksigner -ArgList ($verifyArgs + @($out)) -Out $vo -Quiet | Out-Null
    Convert-Dump $vo -Replace @($apkDir, ".")
}
$apk = Join-Path $apkDir "fx.apk"
Invoke-AlignSign $unaligned $apk -V4
$split = Join-Path $apkDir "fx-config.fr.apk"
Invoke-AlignSign $splitFr $split

foreach ($d in @(@("badging", $apk), @("resources", $apk), @("strings", $apk), @("permissions", $apk), @("badging", $split))) {
    $o = "{0}.aapt2-{1}.txt" -f $d[1], $d[0]
    Invoke-Tool -Opts $jdk -Exe aapt2 -ArgList @("dump", $d[0], $d[1]) -Out $o -Quiet | Out-Null
    Convert-Dump $o -Replace @($apkDir, ".")
}
foreach ($x in @("AndroidManifest.xml", "res/layout/main.xml", "res/xml/config.xml", "res/drawable/icon.xml")) {
    $o = "$apk.aapt2-xmltree-" + ($x -replace "/", "_") + ".txt"
    Invoke-Tool -Opts $jdk -Exe aapt2 -ArgList @("dump", "xmltree", "--file", $x, $apk) -Out $o -Quiet | Out-Null
}
Export-ZipEntry $apk "AndroidManifest.xml" (Join-Path $apkDir "AndroidManifest.axml")
Export-ZipEntry $apk "resources.arsc" (Join-Path $apkDir "resources.arsc")
Export-ZipEntry $apk "res/layout/main.xml" (Join-Path $apkDir "layout_main.axml")
Export-ZipEntry $split "AndroidManifest.xml" (Join-Path $apkDir "split-fr.AndroidManifest.axml")

Write-Step "android: xapk / apks"
$manifestJson = Join-Path $work "manifest.json"
Write-TextLf $manifestJson ('{"xapk_version":2,"package_name":"com.peregrine.apk","name":"Peregrine Fixture","version_code":"7",' +
    '"version_name":"1.2.3","min_sdk_version":"24","target_sdk_version":"36","split_configs":["config.fr"],' +
    '"split_apks":[{"file":"com.peregrine.apk.apk","id":"base"},{"file":"config.fr.apk","id":"config.fr"}]}' + "`n")
New-Zip (Join-Path $apkDir "fx.xapk") @(
    @("deflated", "manifest.json", $manifestJson),
    @("stored", "com.peregrine.apk.apk", $apk),
    @("stored", "config.fr.apk", $split))
New-Zip (Join-Path $apkDir "fx.apks") @(
    @("stored", "splits/base-master.apk", $apk),
    @("stored", "splits/base-fr.apk", $split))
foreach ($z in @("fx.apk", "fx-config.fr.apk", "fx.xapk", "fx.apks")) {
    $p = Join-Path $apkDir $z
    Write-ZipList $p "$p.list.txt"
}
Register-FxFiles "android" "dex"
Register-FxFiles "android" "apk"
Write-PlacedList "android"
