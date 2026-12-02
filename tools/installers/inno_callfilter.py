"""The file installed by tools/installers/gen_inno_callfilter.ps1: 256 KiB of x86-like bytes (seeded, no third-party
code) named .exe so ISCC applies its call-instruction filter, with E8 / E9 opcodes throughout and one call planted
across each of the first three 64 KiB boundaries, straddling it by a different amount."""
import sys

SIZE = 0x40000
b = bytearray(SIZE)
x = 0x2545F4914F6CDD1D
for i in range(SIZE):
    x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
    x ^= x >> 7
    x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
    r = x & 0xFF
    # Mostly small opcodes / operands, an E8 or E9 about every 24 bytes (relative targets the filter rewrites).
    b[i] = 0xE8 if r < 8 else 0xE9 if r < 11 else (r * 7) & 0x7F
# ISCC filters only x86 / x64 executables (IsX86OrX64Executable: 'MZ', e_lfanew -> 'PE\0\0' + machine 0x14C).
b[0:0x100] = bytes(0x100)
b[0:2] = b"MZ"
b[0x3C:0x40] = (0x80).to_bytes(4, "little")
b[0x80:0x86] = b"PE\0\0\x4c\x01"
for base, back in ((0x10000, 2), (0x20000, 4), (0x30000, 5)):
    for i in range(base - 24, base + 24):
        if b[i] in (0xE8, 0xE9):
            b[i] = 0x90
    pos = base - back
    b[pos:pos + 5] = bytes((0xE8, 0x34, 0x12, 0x05, 0x00))
open(sys.argv[1], "wb").write(b)
