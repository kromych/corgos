/* x86-64-v3 Trap, IRQ, SYSCALL/SYSRET, Context Switch, and Ring-3 Entry Stubs */

.section .text

.macro PUSH_GPRS
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
.endm

.macro POP_GPRS
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
.endm

.global x64_isr_common
x64_isr_common:
    /* x86-64 IDT interrupt gates preserve RFLAGS.DF; clear DF per System V AMD64 ABI
       so kernel rep-string ops (memcpy/memset) never run backwards when preempting a
       userspace backward memmove. iretq restores the interrupted RFLAGS on return. */
    cld
    PUSH_GPRS
    /* Check if interrupted from Ring 3: saved CS is at offset 18 * 8 = 144 */
    test qword ptr [rsp + 144], 3
    jz 1f
    swapgs
1:
    mov rdi, rsp
    mov rbx, rsp
    and rsp, -16
    call x64_rust_trap_handler
    mov rsp, rbx
    test qword ptr [rsp + 144], 3
    jz 2f
    swapgs
2:
    POP_GPRS
    add rsp, 16 /* pop vector + err_code */
    iretq

.global x64_syscall_entry
x64_syscall_entry:
    /* Entered from Ring 3: rcx = user RIP, r11 = user RFLAGS, rsp = user RSP */
    cld
    swapgs
    mov gs:[16], rsp        /* save user RSP in CpuLocal.user_rsp_scratch */
    mov rsp, gs:[8]         /* load CpuLocal.kernel_rsp */

    /* Build a TrapFrame identical in layout to IDT interrupts */
    push 0x23               /* ss = USER_DS */
    push qword ptr gs:[16]  /* user rsp */
    push r11                /* rflags */
    push 0x2B               /* cs = USER_CS */
    push rcx                /* rip */
    push 0                  /* err_code */
    push 0x80               /* vector = syscall marker */
    PUSH_GPRS

    /* Enable interrupts inside kernel syscall execution */
    sti
    mov rdi, rsp
    mov rbx, rsp
    and rsp, -16
    call x64_rust_syscall_handler
    mov rsp, rbx
    cli

    POP_GPRS
    add rsp, 16             /* skip vector + err_code */
    pop rcx                 /* user RIP */
    add rsp, 8              /* skip cs */
    pop r11                 /* user RFLAGS */
    pop rsp                 /* restore user RSP */
    swapgs
    sysretq

.global x64_enter_userspace
x64_enter_userspace:
    /* rdi = *const TrapFrame; build iretq frame on current kernel stack */
    cli
    mov rsp, rdi
    swapgs
    POP_GPRS
    add rsp, 16
    iretq

.global x64_switch_context
x64_switch_context:
    /* rdi = *mut KernelContext (prev), rsi = *const KernelContext (next) */
    mov [rdi + 0], r15
    mov [rdi + 8], r14
    mov [rdi + 16], r13
    mov [rdi + 24], r12
    mov [rdi + 32], rbx
    mov [rdi + 40], rbp
    mov [rdi + 48], rsp

    mov r15, [rsi + 0]
    mov r14, [rsi + 8]
    mov r13, [rsi + 16]
    mov r12, [rsi + 24]
    mov rbx, [rsi + 32]
    mov rbp, [rsi + 40]
    mov rsp, [rsi + 48]
    ret

/* Generate all 256 ISR stubs */
.altmacro
.macro ISR_NOERR num
.align 16
isr_stub_\num:
    push 0
    push \num
    jmp x64_isr_common
.endm

.macro ISR_ERR num
.align 16
isr_stub_\num:
    push \num
    jmp x64_isr_common
.endm

ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31

.set v, 32
.rept 224
    ISR_NOERR %v
    .set v, v + 1
.endr

.section .data.rel.ro.x64_isr_stub_table,"aw",@progbits
.align 8
.global x64_isr_stub_table
x64_isr_stub_table:
.macro ISR_ENTRY num
    .quad isr_stub_\num
.endm

.set v, 0
.rept 256
    ISR_ENTRY %v
    .set v, v + 1
.endr
