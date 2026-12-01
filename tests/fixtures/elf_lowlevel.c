// Fixture: low-level code facts (analysis/lowlevel.h): system calls with the number set in the block or in the single
// predecessor block (x86-64 `syscall`, i386 `int 0x80` and `call *%gs:0x10`), and an overlapping instruction stream
// (`jmp` into its own second byte: EB FF C0 = jmp $+1 / inc eax).
#if defined(__x86_64__)
__asm__(".text\n"
        ".globl fx_sys_write\n.type fx_sys_write,@function\nfx_sys_write:\n"
        "  mov $1, %eax\n  mov $1, %edi\n  syscall\n  ret\n"
        ".globl fx_sys_getpid\n.type fx_sys_getpid,@function\nfx_sys_getpid:\n"
        "  mov $39, %eax\n  jmp 1f\n  nop\n1:\n  syscall\n  ret\n"
        ".globl fx_overlap\n.type fx_overlap,@function\nfx_overlap:\n"
        "  .byte 0xEB, 0xFF, 0xC0\n  ret\n"
        ".globl _start\n.type _start,@function\n_start:\n"
        "  call fx_sys_write\n  call fx_sys_getpid\n  call fx_overlap\n  mov $60, %eax\n  xor %edi, %edi\n  syscall\n  hlt\n");
#else
__asm__(".text\n"
        ".globl fx_sys_write\n.type fx_sys_write,@function\nfx_sys_write:\n"
        "  push %ebx\n  mov $4, %eax\n  mov $1, %ebx\n  int $0x80\n  pop %ebx\n  ret\n"
        ".globl fx_sys_getpid\n.type fx_sys_getpid,@function\nfx_sys_getpid:\n"
        "  mov $20, %eax\n  jmp 1f\n  nop\n1:\n  call *%gs:0x10\n  ret\n"
        ".globl fx_overlap\n.type fx_overlap,@function\nfx_overlap:\n"
        "  .byte 0xEB, 0xFF, 0xC0\n  ret\n"
        ".globl _start\n.type _start,@function\n_start:\n"
        "  call fx_sys_write\n  call fx_sys_getpid\n  call fx_overlap\n  mov $1, %eax\n  xor %ebx, %ebx\n  int $0x80\n  hlt\n");
#endif
