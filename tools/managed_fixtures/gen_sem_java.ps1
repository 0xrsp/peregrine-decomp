# Semantic fixtures for the JVM and Dalvik decompilers (docs/MANAGED.md section 5, tests/vl_eval.h).
# Sources: tests/fixtures/managed/sem/java/src/{j8,j17,j21}/com/peregrine/sem/*.java (functions under test) and
# src/harness/com/peregrine/semrun/Truth.java (case list + truth writer, never part of a fixture module).
#
# Output: tests/fixtures/managed/sem/java/
#   sem-jdk<N>.jar, sem-jdk<N>-g-none.jar   javac 8 (j8 sources), 17 (+ j17), 21 and 25 (+ j21); -g and -g:none
#   truth-base.txt, truth-j17.txt, truth-j21.txt
#                                           `function|args|result` lines written by Truth running each jar on its own
#                                           JDK, split by language level (base = j8 classes); every run must agree
#         tests/fixtures/managed/sem/dalvik/
#   sem-api<N>-debug.dex, sem-api<N>-release.dex   d8 (build-tools 37) of the javac 21 classes, min-api 21 / 26 / 34
#   sem-r8-api26.dex                               R8 (same jar) keeping the public static functions, names kept
# The dex files run the same truth files (the same classes; Dalvik semantics equal the JVM's for everything used).
. (Join-Path $PSScriptRoot "common.ps1")

$semRoot = New-Dir (Join-Path $script:FxRoot "sem")
$fxJava = New-Dir (Join-Path $semRoot "java")
$fxDex = Reset-Dir (Join-Path $semRoot "dalvik")
$src = Join-Path $fxJava "src"
$work = Get-Scratch "sem_java"
$date = "2026-01-01T00:00:00Z"

function Invoke-SemJavac([string]$jdk, [string[]]$dirs, [string]$out, [string[]]$flags) {
    New-Dir $out | Out-Null
    $files = @()
    foreach ($d in $dirs) { $files += Get-ChildItem (Join-Path $src $d) -Recurse -Filter *.java | Sort-Object FullName | ForEach-Object { $_.FullName } }
    $argfile = Join-Path $work ("javac-" + [IO.Path]::GetFileName($out) + ".txt")
    Write-TextLf $argfile ((($files | ForEach-Object { $_ -replace "\\", "/" }) -join "`n") + "`n")
    Invoke-Tool -Opts @("-Jdk", $jdk) -Exe javac -ArgList (@("-encoding", "UTF-8", "-d", $out, "-Xlint:none", "-nowarn") + $flags + @("@$argfile")) | Out-Null
}

# Truth output split by language level: base (j8 classes), j17 (Modern17), j21 (Modern21).
function Split-Truth([string]$path) {
    $parts = @{ "base" = New-Object System.Text.StringBuilder; "j17" = New-Object System.Text.StringBuilder; "j21" = New-Object System.Text.StringBuilder }
    foreach ($l in ([IO.File]::ReadAllText($path) -split "`n")) {
        if (-not $l -or $l.StartsWith("#")) { continue }
        $k = if ($l.StartsWith("com.peregrine.sem.Modern17.")) { "j17" } elseif ($l.StartsWith("com.peregrine.sem.Modern21.")) { "j21" } else { "base" }
        [void]$parts[$k].Append($l).Append("`n")
    }
    return $parts
}

Write-Step "sem java: harness (javac 8)"
$harness = Join-Path $work "harness"
Invoke-SemJavac "8" @("harness") $harness @("-g")

Write-Step "sem java: javac 8 / 17 / 21 / 25 jars + truth"
$sets = @(
    @{ Jdk = "8";  Dirs = @("j8") },
    @{ Jdk = "17"; Dirs = @("j8", "j17") },
    @{ Jdk = "21"; Dirs = @("j8", "j17", "j21") },
    @{ Jdk = "25"; Dirs = @("j8", "j17", "j21") }
)
Get-ChildItem $fxJava -File | Remove-Item
$truth = @{}
$classes21 = $null
foreach ($s in $sets) {
    foreach ($g in @("-g", "-g:none")) {
        $name = "sem-jdk$($s.Jdk)" + $(if ($g -eq "-g:none") { "-g-none" } else { "" })
        $out = Join-Path $work "classes\$name"
        Invoke-SemJavac $s.Jdk $s.Dirs $out @($g)
        if ($name -eq "sem-jdk21") { $classes21 = $out }
        $jar = Join-Path $fxJava "$name.jar"
        Invoke-Tool -Opts @("-Jdk", "17") -Exe jar -ArgList @("--create", "--file", $jar, "--date", $date, "-C", $out, ".") | Out-Null
        $t = Join-Path $work "$name.truth.txt"
        Invoke-Tool -Opts @("-Jdk", $s.Jdk) -Exe java -ArgList @("-cp", "$jar;$harness", "com.peregrine.semrun.Truth", $t) | Out-Null
        $parts = Split-Truth $t
        foreach ($k in $parts.Keys) {
            $text = $parts[$k].ToString()
            if (-not $text) { continue }
            if (-not $truth.ContainsKey($k)) { $truth[$k] = $text }
            elseif ($truth[$k] -ne $text) { throw "truth '$k' of $name differs from the earlier runs" }
        }
        Write-Note ("{0}: {1} bytes, truth parts {2}" -f $name, (Get-Item $jar).Length, (($parts.Keys | Where-Object { $parts[$_].Length } | Sort-Object) -join " "))
    }
}
$header = "# Semantic truth (tests/vl_eval.h) for com.peregrine.sem.*; tools/managed_fixtures/gen_sem_java.ps1: written by`n" +
          "# com.peregrine.semrun.Truth on JDK 8 / 17 / 21 / 25 (identical on each). Part:"
foreach ($k in @("base", "j17", "j21")) {
    $file = if ($k -eq "base") { "truth-base.txt" } else { "truth-$k.txt" }
    Write-TextLf (Join-Path $fxJava $file) ("$header $k`n" + $truth[$k])
}

Write-Step "sem dalvik: d8 / R8 (build-tools 37) of the javac 21 classes"
$androidJar = Join-Path $script:TcDir "android\platforms\android-36\android.jar"
if (-not (Test-Path $androidJar)) { throw "android.jar not found: $androidJar" }
$d8Jar = Get-ChildItem (Join-Path $script:TcDir "android\build-tools") -Recurse -Filter d8.jar | Sort-Object FullName | Select-Object -Last 1
$inputs = @(Get-ChildItem $classes21 -Recurse -Filter *.class | Sort-Object FullName | ForEach-Object { $_.FullName })
function Invoke-Dex([string]$main, [string]$out, [string[]]$flags) {
    $od = Reset-Dir (Join-Path $work ("dex-" + [IO.Path]::GetFileNameWithoutExtension($out)))
    $argfile = Join-Path $work ("d8-" + [IO.Path]::GetFileNameWithoutExtension($out) + ".txt")
    Write-TextLf $argfile ((($inputs | ForEach-Object { $_ -replace "\\", "/" }) -join "`n") + "`n")
    Invoke-Tool -Opts @("-Jdk", "21") -Exe java -ArgList (@("-cp", $d8Jar.FullName, $main, "--lib", $androidJar, "--output", $od) + $flags + @("@$argfile")) -Quiet | Out-Null
    $dexes = @(Get-ChildItem $od -Filter *.dex)
    if ($dexes.Count -ne 1) { throw "$main produced $($dexes.Count) dex files" }
    Copy-Item $dexes[0].FullName $out
    Write-Note ("{0}: {1} bytes" -f [IO.Path]::GetFileName($out), (Get-Item $out).Length)
}
foreach ($api in @(21, 26, 34)) {
    Invoke-Dex "com.android.tools.r8.D8" (Join-Path $fxDex "sem-api$api-debug.dex") @("--debug", "--min-api", "$api")
    Invoke-Dex "com.android.tools.r8.D8" (Join-Path $fxDex "sem-api$api-release.dex") @("--release", "--min-api", "$api")
}
$keep = Join-Path $work "keep.pro"
Write-TextLf $keep ("-keep public class com.peregrine.sem.** { public static *; }`n-dontobfuscate`n-keepattributes SourceFile,LineNumberTable`n" +
    "-dontwarn java.lang.invoke.**`n")
Invoke-Dex "com.android.tools.r8.R8" (Join-Path $fxDex "sem-r8-api26.dex") @("--release", "--min-api", "26", "--pg-conf", $keep, "--no-minification")

foreach ($d in @($fxJava, $fxDex)) {
    foreach ($f in Get-ChildItem $d -File) {
        $hits = Select-String -Path $f.FullName -Pattern @("zz_8mu", 'source\peregrine', "source/peregrine") -SimpleMatch -List
        if ($hits) { throw "machine path in $($f.Name)" }
        [void]$script:Placed.Add([pscustomobject]@{ Fmt = "sem"; Rel = $f.FullName.Substring($semRoot.Length + 1); Size = $f.Length; Corpus = $false })
    }
}
$rows = $script:Placed | Where-Object { $_.Fmt -eq "sem" -and $_.Rel -notlike "*FILES.txt" } | Sort-Object Rel
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append("# Generated by tools/managed_fixtures/gen_sem_java.ps1: path, size`n")
foreach ($r in $rows) { [void]$sb.Append(("{0}`t{1}`n" -f ($r.Rel -replace "\\", "/"), $r.Size)) }
Write-TextLf (Join-Path $fxJava "FILES.txt") $sb.ToString()
