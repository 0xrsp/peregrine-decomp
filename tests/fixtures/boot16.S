// 16-bit boot sector fixture (tests/fixtures/raw.cmake): linked at 0x7C00 as a flat binary, 0x55AA at offset 510.
// Exercises real-mode decoding: far jump (segment reload), near calls, BIOS interrupts, int 0x19 (reboot).
    .code16
    .text
    .globl _start
_start:
    cli
    xor %ax, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov $0x7C00, %sp
    sti
    ljmp $0, $main              // normalize CS:IP to 0000:7Cxx

    .globl main
main:
    mov $msg, %si
    call print
    call wait_key
    int $0x19                   // bootstrap loader: does not return

    .globl print
print:
    lodsb
    test %al, %al
    jz 1f
    mov $0x0E, %ah
    mov $0x0007, %bx
    int $0x10
    jmp print
1:  ret

    .globl wait_key
wait_key:
    xor %ah, %ah
    int $0x16
    ret

msg:
    .asciz "Peregrine boot sector"

    .org 510
    .word 0xAA55
