# Perl PAR::Packer (MANAGED.md 3.13), Ruby OCRAN (3.14) and synthetic Java exe wrappers (3.4 exe wrappers).
# Dot-sourced by tools/gen_managed_fixtures_b.ps1. Ground truth: the input file lists + the members each tool wrote.

function Gen-Par {
    $k = "par"; $w = Reset-Kind $k
    $src = Join-Path $Src "perl"
    Tc @("-Python", "3.12") @("python", "-I", $GtPy, "tree", $src, (Join-Path $Fix "$k\perl_src.tree.txt")) | Out-Null
    $n = "par_app"
    try {
        $ver = Get-ToolVersion @() @("perl", "-e", 'use PAR::Packer; print qq{PAR::Packer $PAR::Packer::VERSION / perl $^V}')
        $out = Join-Path $w "$n.exe"
        $a = @("pp", "-I", (Join-Path $src "lib"), "-M", "PgDemo", "-a", ((Join-Path $src "data.txt") + ";data.txt"), "-o", $out, (Join-Path $src "hello.pl"))
        Tc @() $a -Cwd $src | Out-Null
        Tc @("-Python", "3.12") @("python", "-I", $GtPy, "zip-list", $out, (Join-Path $Fix "$k\$n.zip.txt")) | Out-Null
        Publish $k $out "$n.exe" $ver "perl_src.tree.txt, $n.zip.txt" "FILE records (shared libs) + embedded zip (script/hello.pl, lib/PgDemo.pm, data.txt) + \nPAR.pm\n trailer"
    } catch { Add-Gap $k $n "PAR::Packer" "$_" }
}

function Gen-Ocran {
    $k = "ocran"; $w = Reset-Kind $k
    $src = Join-Path $Src "ruby"
    Tc @("-Python", "3.12") @("python", "-I", $GtPy, "tree", $src, (Join-Path $Fix "$k\ruby_src.tree.txt")) | Out-Null
    $rver = Get-ToolVersion @() @("ruby", "-e", "print RUBY_VERSION")
    $over = Get-ToolVersion @() @("gem", "list", "^ocran$")
    foreach ($v in @(@{ name = "ocran_lzma"; extra = @() }, @{ name = "ocran_nolzma"; extra = @("--no-lzma") })) {
        $n = $v.name
        try {
            $out = Join-Path $w "$n.exe"
            $log = Join-Path $w "$n.log"
            Tc @() (@("ocran", "hello.rb", "lib/pg_demo.rb", "data.txt", "--output", $out, "--verbose") + $v.extra) -Cwd $src -OutFile $log | Out-Null
            Copy-Sanitized $log (Join-Path $Fix "$k\$n.ocran.txt")
            Publish $k $out "$n.exe" "$over / Ruby $rver" "ruby_src.tree.txt, $n.ocran.txt" "OCRA op stream, signature 41 B6 BA 4E; $(if ($v.extra.Count) { 'uncompressed' } else { 'LZMA' })"
        } catch { Add-Gap $k $n "ocran" "$_" }
    }
}

function Gen-JarExe {
    $k = "jar_exe"; $w = Reset-Kind $k
    $bin = Get-NativeBins
    $src = Join-Path $Src "java"
    $n = "launch4j_style"
    try {
        $jv = Get-ToolVersion @("-Jdk", "21") @("javac", "-version")
        $cls = Join-Path $w "classes"
        New-Item -ItemType Directory -Force $cls | Out-Null
        Tc @("-Jdk", "21") @("javac", "--release", "11", "-d", $cls, (Join-Path $src "pg\Hello.java")) | Out-Null
        Copy-Item (Join-Path $src "pg\data.txt") (Join-Path $cls "pg\data.txt")
        $jar = Join-Path $w "app.jar"
        Tc @("-Jdk", "21") @("jar", "--create", "--file", $jar, "--main-class", "pg.Hello", "-C", $cls, ".") | Out-Null
        Tc @("-Python", "3.12") @("python", "-I", $GtPy, "zip-list", $jar, (Join-Path $Fix "$k\app.jar.zip.txt")) | Out-Null
        Publish $k $jar "app.jar" "$jv (jar)" "app.jar.zip.txt" "the jar wrapped by the exes below"
        $shifted = Join-Path $w "${n}_shifted.exe"; $abs = Join-Path $w "${n}_absolute.exe"
        Tc @("-Python", "3.12") @("python", "-I", (Join-Path $src "make_jar_exe.py"), (Join-Path $bin "payload64.exe"), $jar, $shifted, $abs) | Out-Null
        foreach ($p in @(@($shifted, "${n}_shifted", "stub + jar unchanged: zip offsets relative to the jar start (Launch4j wrap mode)"),
                         @($abs, "${n}_absolute", "stub + zip rewritten with absolute offsets (zip -A style)"))) {
            Tc @("-Python", "3.12") @("python", "-I", $GtPy, "zip-list", $p[0], (Join-Path $Fix "$k\$($p[1]).zip.txt")) | Out-Null
            Publish $k $p[0] "$($p[1]).exe" "synthetic (make_jar_exe.py; stub payload64.exe)" "$($p[1]).zip.txt, app.jar.zip.txt" $p[2]
        }
    } catch { Add-Gap $k $n "JDK + make_jar_exe.py" "$_" }
}
