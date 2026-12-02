# Java class-file and jar fixtures (docs/MANAGED.md 3.4). Output: tests/fixtures/managed/java/
#   classes/<set>/...X.class + X.class.javap.txt   javac sets: jdk8 (major 52), jdk17 (61), jdk17-g-none (61, no
#                                                  debug attributes), jdk21 (65, -parameters), jdk25 (69)
#   jars/*.jar + *.jar.list.txt (+ MANIFEST.MF copies, module-info javap)
# Ground truth: `javap -c -p -v` of JDK 25 for every class (one javap version for every class file version), with the
# absolute "Classfile" path made relative and the "Last modified" line dropped.
. (Join-Path $PSScriptRoot "common.ps1")

$fx = Get-FxDir "java"
$src = Join-Path $fx "src"
$work = Get-Scratch "java"
$date = "2026-01-01T00:00:00Z"

function Get-Sources([string[]]$dirs) {
    $files = @()
    foreach ($d in $dirs) { $files += Get-ChildItem (Join-Path $src $d) -Recurse -Filter *.java | ForEach-Object { $_.FullName } }
    return $files
}

function Invoke-Javac([string]$jdk, [string[]]$dirs, [string]$out, [string[]]$flags) {
    New-Dir $out | Out-Null
    $argfile = Join-Path $work ("javac-" + [IO.Path]::GetFileName($out) + ".txt")
    $files = Get-Sources $dirs
    Write-TextLf $argfile ((($files | ForEach-Object { $_ -replace "\\", "/" }) -join "`n") + "`n")
    Invoke-Tool -Opts @("-Jdk", $jdk) -Exe javac -ArgList (@("-encoding", "UTF-8", "-d", $out, "-Xlint:none", "-nowarn") + $flags + @("@$argfile")) | Out-Null
}

function Write-Javap([string]$class, [string]$relName) {
    $dump = "$class.javap.txt"
    Invoke-Tool -Opts @("-Jdk", "25") -Exe javap -ArgList @("-c", "-p", "-v", $class) -Out $dump -Quiet | Out-Null
    Convert-Dump $dump -Replace @(("/" + ($class -replace "\\", "/")), $relName, $class, $relName) -DropLinesMatching @('^\s*Last modified ')
}

function Save-ClassSet([string]$set, [string]$built) {
    $dst = Reset-Dir (Join-Path $fx "classes\$set")
    Copy-Item -Recurse (Join-Path $built "*") $dst
    foreach ($c in Get-ChildItem $dst -Recurse -Filter *.class) {
        $rel = $c.FullName.Substring($dst.Length + 1) -replace "\\", "/"
        Write-Javap $c.FullName $rel
    }
    foreach ($f in Get-ChildItem $dst -Recurse -File) {
        [void]$script:Placed.Add([pscustomobject]@{ Fmt = "java"; Rel = $f.FullName.Substring($fx.Length + 1); Size = $f.Length; Corpus = $false })
    }
}

Write-Step "java: javac 8 / 17 / 21 / 25 class sets"
$sets = @(
    @{ Name = "jdk8";         Jdk = "8";  Dirs = @("j8");                       Flags = @("-g") },
    @{ Name = "jdk17";        Jdk = "17"; Dirs = @("j8", "j17");                Flags = @("-g") },
    @{ Name = "jdk17-g-none"; Jdk = "17"; Dirs = @("j8");                       Flags = @("-g:none") },
    @{ Name = "jdk21";        Jdk = "21"; Dirs = @("j8", "j17", "j21");         Flags = @("-g", "-parameters") },
    @{ Name = "jdk25";        Jdk = "25"; Dirs = @("j8", "j17", "j21", "j25");  Flags = @("-g") }
)
foreach ($s in $sets) {
    Write-Note $s.Name
    $out = Join-Path $work "classes\$($s.Name)"
    Invoke-Javac $s.Jdk $s.Dirs $out $s.Flags
    Save-ClassSet $s.Name $out
}

Write-Step "java: jars"
$jars = New-Dir (Join-Path $fx "jars")
Get-ChildItem $jars -File | Remove-Item
$ks = New-TestKeystore $work

# app.jar: Java 8 classes, full manifest (main section + a per-entry section), a service file and a resource.
$res = New-Dir (Join-Path $work "appres")
New-Dir (Join-Path $res "META-INF\services") | Out-Null
New-Dir (Join-Path $res "res") | Out-Null
Write-TextLf (Join-Path $res "META-INF\services\java.lang.Runnable") "com.peregrine.fx.Main`n"
Write-TextLf (Join-Path $res "res\config.properties") "name=peregrine`nlevel=3`n"
$mf = Join-Path $work "app.mf"
Write-TextLf $mf ("Main-Class: com.peregrine.fx.Main`nClass-Path: lib/dep-a.jar lib/dep-b.jar`n" +
    "Implementation-Title: peregrine-fixture`nImplementation-Version: 1.2.3`nLauncher-Agent-Class: com.peregrine.fx.Main`n" +
    "Add-Opens: java.base/java.lang`n`nName: com/peregrine/fx/`nSealed: true`n")
$appJar = Join-Path $jars "app.jar"
Invoke-Tool -Opts @("-Jdk", "17") -Exe jar -ArgList @("--create", "--file", $appJar, "--manifest", $mf, "--date", $date,
    "-C", (Join-Path $work "classes\jdk8"), ".", "-C", $res, ".") | Out-Null

# app-signed.jar: the same jar signed by jarsigner (META-INF/*.SF + *.RSA).
$signedJar = Join-Path $jars "app-signed.jar"
Invoke-Tool -Opts @("-Jdk", "17") -Exe jarsigner -ArgList @("-keystore", $ks, "-storepass", "fixture-pass",
    "-signedjar", $signedJar, $appJar, "fixture") -Quiet | Out-Null
Invoke-Tool -Opts @("-Jdk", "17") -Exe jarsigner -ArgList @("-verify", "-verbose:summary", "-certs", $signedJar) `
    -Out "$signedJar.verify.txt" -Quiet | Out-Null
Convert-Dump "$signedJar.verify.txt" -Replace @($jars, ".")

# mod.jar: modular jar; the jar tool adds ModulePackages / ModuleMainClass / the module version to module-info.
$modOut = Join-Path $work "classes\mod"
Invoke-Javac "17" @("mod") $modOut @("-g")
$modJar = Join-Path $jars "mod.jar"
Invoke-Tool -Opts @("-Jdk", "17") -Exe jar -ArgList @("--create", "--file", $modJar, "--main-class", "com.peregrine.mod.api.App",
    "--module-version", "1.2.3", "--date", $date, "-C", $modOut, ".") | Out-Null
$mi = Join-Path $jars "mod.jar.module-info.class"
Export-ZipEntry $modJar "module-info.class" $mi
Write-Javap $mi "module-info.class"

# mr.jar: multi-release: Java 8 base classes + META-INF/versions/17 overlay of Strings.
$mrBase = Join-Path $work "classes\mr-base"
$mr17 = Join-Path $work "classes\mr-17"
Invoke-Javac "17" @("j8") $mrBase @("--release", "8")
Invoke-Javac "17" @("mr17") $mr17 @("--release", "17", "-cp", $mrBase)
$mrJar = Join-Path $jars "mr.jar"
Invoke-Tool -Opts @("-Jdk", "17") -Exe jar -ArgList @("--create", "--file", $mrJar, "--main-class", "com.peregrine.fx.Main",
    "--date", $date, "-C", $mrBase, ".", "--release", "17", "-C", $mr17, ".") | Out-Null
Copy-Item (Join-Path $mr17 "com\peregrine\fx\Strings.class") (Join-Path $jars "mr.jar.versions17.Strings.class")
Write-Javap (Join-Path $jars "mr.jar.versions17.Strings.class") "META-INF/versions/17/com/peregrine/fx/Strings.class"

# boot.jar: Spring-Boot-like fat jar: launcher classes at the root, application classes under BOOT-INF/classes,
# nested jars stored (uncompressed) under BOOT-INF/lib, classpath / layers indexes.
$bootOut = Join-Path $work "classes\boot"
Invoke-Javac "17" @("boot") $bootOut @("-g")
$bootMf = Join-Path $work "boot.MF"
Write-TextLf $bootMf ("Manifest-Version: 1.0`nCreated-By: peregrine gen_java.ps1`n" +
    "Main-Class: org.springframework.boot.loader.launch.JarLauncher`nStart-Class: com.peregrine.fx17.Modern17`n" +
    "Spring-Boot-Version: 3.3.0`nSpring-Boot-Classes: BOOT-INF/classes/`nSpring-Boot-Lib: BOOT-INF/lib/`n" +
    "Spring-Boot-Classpath-Index: BOOT-INF/classpath.idx`nSpring-Boot-Layers-Index: BOOT-INF/layers.idx`n`n")
$cpIdx = Join-Path $work "classpath.idx"
Write-TextLf $cpIdx "- `"BOOT-INF/lib/app.jar`"`n- `"BOOT-INF/lib/mr.jar`"`n"
$layers = Join-Path $work "layers.idx"
Write-TextLf $layers "- `"dependencies`":`n  - `"BOOT-INF/lib/`"`n- `"application`":`n  - `"BOOT-INF/classes/`"`n  - `"BOOT-INF/classpath.idx`"`n  - `"BOOT-INF/layers.idx`"`n  - `"META-INF/`"`n"
$entries = @(@("deflated", "META-INF/", "-"), @("deflated", "META-INF/MANIFEST.MF", $bootMf))
$launcher = Join-Path $bootOut "org\springframework\boot\loader\launch\JarLauncher.class"
$entries += , @("deflated", "org/springframework/boot/loader/launch/JarLauncher.class", $launcher)
$entries += , @("deflated", "BOOT-INF/", "-")
$entries += , @("deflated", "BOOT-INF/classes/", "-")
$j17 = Join-Path $work "classes\jdk17"
foreach ($c in Get-ChildItem (Join-Path $j17 "com\peregrine\fx17") -Filter *.class | Sort-Object Name) {
    $entries += , @("deflated", "BOOT-INF/classes/com/peregrine/fx17/$($c.Name)", $c.FullName)
}
$entries += , @("deflated", "BOOT-INF/lib/", "-")
$entries += , @("stored", "BOOT-INF/lib/app.jar", $appJar)
$entries += , @("stored", "BOOT-INF/lib/mr.jar", $mrJar)
$entries += , @("deflated", "BOOT-INF/classpath.idx", $cpIdx)
$entries += , @("deflated", "BOOT-INF/layers.idx", $layers)
$bootJar = Join-Path $jars "boot.jar"
New-Zip $bootJar $entries

foreach ($j in @($appJar, $signedJar, $modJar, $mrJar, $bootJar)) {
    Write-ZipList $j "$j.list.txt"
    Export-ZipEntry $j "META-INF/MANIFEST.MF" "$j.MANIFEST.MF"
}
foreach ($f in Get-ChildItem $jars -File) {
    [void]$script:Placed.Add([pscustomobject]@{ Fmt = "java"; Rel = "jars\$($f.Name)"; Size = $f.Length; Corpus = $false })
}
Write-PlacedList "java"
