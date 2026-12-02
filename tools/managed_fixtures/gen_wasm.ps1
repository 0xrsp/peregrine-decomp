# WebAssembly .wat fixtures (docs/MANAGED.md 3.1), assembled offline with wabt. Output: tests/fixtures/managed/wasm/
#   wat/<name>.wasm                  wat2wasm --enable-all --debug-names (name section: functions, locals, labels, ...)
#   wat/<name>.wasm.wasm-objdump.txt wasm-objdump -h -x -d (sections, details, disassembly)
#   wat/<name>.wasm.llvm-objdump.txt llvm-objdump -d -h (only where LLVM decodes every opcode of the file)
#   wat/<name>.wasm.wat.txt          wasm2wat --enable-all (flat text format: reference for the listing syntax)
#   wat/component.wasm               hand-assembled component-model binary wrapping a core module (detect only)
# The C fixtures for clang / wasm-ld are built by the build instead (tests/fixtures/wasm.cmake).
. (Join-Path $PSScriptRoot "common.ps1")

$fx = Get-FxDir "wasm"
$src = Join-Path $fx "src\wat"
$out = Reset-Dir (Join-Path $fx "wat")

Write-Step "wasm: wat2wasm + dumps"
foreach ($w in Get-ChildItem $src -Filter *.wat | Sort-Object Name) {
    $wasm = Join-Path $out ($w.BaseName + ".wasm")
    Invoke-Tool -Exe wat2wasm -ArgList @("--enable-all", "--debug-names", "-o", $wasm, $w.FullName) | Out-Null
    $d = "$wasm.wasm-objdump.txt"
    Invoke-Tool -Exe wasm-objdump -ArgList @("-h", "-x", "-d", $wasm) -Out $d -Quiet | Out-Null
    Convert-Dump $d -Replace @($wasm, ($w.BaseName + ".wasm"))
    $t = "$wasm.wat.txt"
    Invoke-Tool -Exe wasm2wat -ArgList @("--enable-all", $wasm) -Out $t -Quiet | Out-Null
    Convert-Dump $t
    $l = "$wasm.llvm-objdump.txt"
    $rc = Invoke-Tool -Exe llvm-objdump -ArgList @("-d", "-h", $wasm) -Out $l -Quiet -AllowFail
    $text = [IO.File]::ReadAllText($l)
    if ($rc -ne 0 -or $text -match "<unknown>|invalid|error") {
        Remove-Item $l
        Write-Note "$($w.Name): llvm-objdump does not decode it, wasm-objdump only"
    } else {
        Convert-Dump $l -Replace @($wasm, ($w.BaseName + ".wasm"))
    }
}

# Component: preamble (\0asm, version 0x0d, layer 1) + one core:module section (id 1) holding a core module.
$core = [IO.File]::ReadAllBytes((Join-Path $out "tail_multivalue.wasm"))
$ms = New-Object IO.MemoryStream
$ms.Write([byte[]](0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00), 0, 8)
$ms.WriteByte(0x01)
$n = $core.Length
do { $b = $n -band 0x7f; $n = $n -shr 7; if ($n) { $b = $b -bor 0x80 }; $ms.WriteByte([byte]$b) } while ($n)
$ms.Write($core, 0, $core.Length)
[IO.File]::WriteAllBytes((Join-Path $out "component.wasm"), $ms.ToArray())
Write-TextLf (Join-Path $out "component.wasm.txt") ("component-model binary: preamble 00 61 73 6d 0d 00 01 00, one core:module section " +
    "(id 1, size $($core.Length)) containing tail_multivalue.wasm byte for byte`n")

Register-FxFiles "wasm" "wat"
Write-PlacedList "wasm"
