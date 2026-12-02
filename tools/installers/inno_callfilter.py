import sys
b = bytearray(open('C:/Windows/SysWOW64/notepad.exe', 'rb').read())
# One call per 64 KiB boundary, straddling it by a different amount: E8 + 3 low bytes + high byte 00.
for base, back in ((0x10000, 2), (0x20000, 4), (0x30000, 5)):
    for i in range(base - 24, base + 24):
        if b[i] in (0xE8, 0xE9): b[i] = 0x90
    pos = base - back
    b[pos] = 0xE8
    b[pos + 1] = 0x34
    b[pos + 2] = 0x12
    b[pos + 3] = 0x05
    b[pos + 4] = 0x00
open(sys.argv[1], 'wb').write(b)
