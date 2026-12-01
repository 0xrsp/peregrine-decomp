// Legacy option ROM fixture (tests/fixtures/raw.cmake): 55 AA, size in 512-byte blocks, init entry at offset 3,
// PCI data structure pointer at 0x18. Linked at 0 as a flat binary; the loader maps it at 0xC0000.
    .code16
    .text
    .globl _start
_start:
    .byte 0x55, 0xAA
    .byte 4                     // 4 * 512 = 2 KiB
    jmp init                    // init entry (BIOS calls far ROM:0003)

    .org 0x18
    .word pcir

    .org 0x20
    .globl init
init:
    push %ds
    push %ax
    push %cs
    pop %ds
    call setup
    call hook_int
    pop %ax
    pop %ds
    lret                        // far return to the BIOS

    .globl setup
setup:
    mov $0x1234, %ax
    mov %ax, scratch
    ret

    .globl hook_int
hook_int:
    xor %ax, %ax
    mov %ax, %es
    movw $int_handler, %es:0x100
    mov %cs, %es:0x102
    ret

    .globl int_handler
int_handler:
    push %ax
    mov $0x20, %al
    out %al, $0x20
    pop %ax
    iret

scratch:
    .word 0

pcir:
    .ascii "PCIR"
    .word 0x8086                // vendor
    .word 0x1234                // device
    .word 0
    .word 0x18                  // structure length
    .byte 0                     // revision
    .byte 0, 0, 3               // class code (display)
    .word 4                     // image length in 512-byte blocks
    .word 1                     // code revision
    .byte 0                     // code type: x86 PC-AT
    .byte 0x80                  // last image
    .word 0

    .org 2047
    .byte 0                     // checksum byte (not fixed up: the loader reports the mismatch)
