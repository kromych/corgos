/* x86_64 16-bit -> 32-bit -> 64-bit SMP AP bootstrap trampoline.
 * Copied to physical 0x8000; mailbox data lives at 0x8100.
 */

.section .rodata
.align 16
.global x64_ap_tramp_start
.global x64_ap_tramp_end

x64_ap_tramp_start:
.code16
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax

    /* Load temporary 3-entry GDT descriptor stored at physical 0x8120 */
    lgdt [0x8120]

    /* Enter 32-bit protected mode */
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    /* Far jump to 32-bit protected mode (exact label offset resolved by assembler) */
    .byte 0x66, 0xEA
    .long 0x8000 + (ap_pm32 - x64_ap_tramp_start)
    .word 0x0008

.code32
.align 8
ap_pm32:
    mov ax, 0x18
    mov ds, ax
    mov es, ax
    mov ss, ax

    /* Enable `PAE` (`CR4.PAE` = bit 5) */
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax

    /* Load kernel PML4 physical address from [0x8100] */
    mov eax, [0x8100]
    mov cr3, eax

    /* Enable Long Mode (`LME` bit 8) and NX (`NXE` bit 11) in `IA32_EFER` */
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x900
    wrmsr

    /* Enable Paging (`PG` bit 31) and Write Protect (`WP` bit 16) */
    mov eax, cr0
    or eax, 0x80010000
    mov cr0, eax

    /* Far jump to 64-bit long mode (exact label offset resolved by assembler) */
    .byte 0xEA
    .long 0x8000 + (ap_lm64 - x64_ap_tramp_start)
    .word 0x0010

.code64
.align 8
ap_lm64:
    mov ax, 0x18
    mov ds, ax
    mov es, ax
    mov ss, ax

    mov rsp, [0x8108]
    mov rdi, [0x8118]
    mov rax, [0x8110]
    xor rbp, rbp
    jmp rax

x64_ap_tramp_end:
