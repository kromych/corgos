/* ARMv8.4-A EL1 Exception Vectors with Dedicated Per-CPU Fault & SError Stacks,
 * Context Switch, EL0 Entry, and PSCI AP Trampoline.
 *
 * CpuLocal fixed offsets accessed via TPIDR_EL1:
 *   #16: user_rsp_scratch (temporary saved x0 during stack switch)
 *   #24: fault_stack_top  (dedicated per-CPU synchronous fault stack)
 *   #32: serror_stack_top (dedicated per-CPU SError/`FIQ` stack)
 *   #40: fault_scratch_x1 (temporary saved x1 during stack switch)
 */

.arch armv8.4-a
.section .text

/* TrapFrame layout (288 bytes):
 *   0..240: x0..x29
 *   240:    x30
 *   248:    sp_el0 (or faulting sp_el1 saved for EL1 faults)
 *   256:    elr_el1
 *   264:    spsr_el1
 *   272:    tpidr_el0
 *   280:    prev_sp_el1 (restored on return from separate fault stack)
 */
.macro SAVE_TRAP_FRAME
    sub sp, sp, #288
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x10, SP_EL0
    stp x30, x10, [sp, #240]
    mrs x11, ELR_EL1
    mrs x12, SPSR_EL1
    stp x11, x12, [sp, #256]
    mrs x13, TPIDR_EL0
    str x13, [sp, #272]
    str xzr, [sp, #280]
.endm

/* Switch to the dedicated per-CPU fault/SError stack via TPIDR_EL1 without touching incoming SP.
 * Even if incoming SP_EL1 overflowed into an unmapped guard page, no store uses incoming SP.
 */
.macro ENTER_SEPARATE_FAULT_STACK stack_off
    msr TPIDRRO_EL0, x0           /* stash x0 temporarily without touching SP */
    mrs x0, TPIDR_EL1
    cbz x0, 99f                   /* early boot before TPIDR_EL1: stay on current SP */
    str x1, [x0, #40]             /* save x1 in CpuLocal.fault_scratch_x1 */
    mov x1, sp                    /* capture faulting SP_EL1 */
    ldr x0, [x0, #\stack_off]     /* load dedicated fault/SError stack top */
    cbz x0, 98f
    mov sp, x0                    /* switch to dedicated fault stack */
    sub sp, sp, #288
    str x1, [sp, #280]            /* record faulting SP_EL1 for diagnostics/return */
    mrs x0, TPIDR_EL1
    ldr x1, [x0, #40]             /* restore original x1 */
    mrs x0, TPIDRRO_EL0           /* restore original x0 */
    stp x0,  x1,  [sp, #0]
    b 97f
98:
    mrs x0, TPIDR_EL1
    ldr x1, [x0, #40]
99:
    mrs x0, TPIDRRO_EL0
    sub sp, sp, #288
    stp x0,  x1,  [sp, #0]
    str xzr, [sp, #280]
97:
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x10, SP_EL0
    stp x30, x10, [sp, #240]
    mrs x11, ELR_EL1
    mrs x12, SPSR_EL1
    stp x11, x12, [sp, #256]
    mrs x13, TPIDR_EL0
    str x13, [sp, #272]
.endm

/* Separate-stack restore without clobbering x1 */
.macro RESTORE_FROM_FAULT_STACK
    ldr x13, [sp, #272]
    msr TPIDR_EL0, x13
    ldp x11, x12, [sp, #256]
    msr ELR_EL1, x11
    msr SPSR_EL1, x12
    ldp x30, x10, [sp, #240]
    msr SP_EL0, x10
    ldp x28, x29, [sp, #224]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8,  x9,  [sp, #64]
    ldp x6,  x7,  [sp, #48]
    ldp x4,  x5,  [sp, #32]
    ldp x2,  x3,  [sp, #16]
    ldr x0, [sp, #280]
    cbz x0, 91f
    /* Save x0 (original SP_EL1) in TPIDR_EL1 scratch, load x0/x1, then switch sp */
    mrs x1, TPIDR_EL1
    str x0, [x1, #40]
    ldp x0, x1, [sp, #0]
    msr TPIDRRO_EL0, x0
    mrs x0, TPIDR_EL1
    ldr x0, [x0, #40]
    mov sp, x0
    mrs x0, TPIDRRO_EL0
    b 92f
91:
    ldp x0, x1, [sp, #0]
    add sp, sp, #288
92:
.endm

.balign 2048
.global arm64_exception_vectors
arm64_exception_vectors:
    /* Current EL with SP0 */
    .balign 128
    b el1_sync_stub
    .balign 128
    b el1_irq_stub
    .balign 128
    b el1_fiq_stub
    .balign 128
    b el1_serror_stub

    /* Current EL with SPx (EL1h) */
    .balign 128
    b el1_sync_stub
    .balign 128
    b el1_irq_stub
    .balign 128
    b el1_fiq_stub
    .balign 128
    b el1_serror_stub

    /* Lower EL using AArch64 (EL0) */
    .balign 128
    b el0_sync_stub
    .balign 128
    b el0_irq_stub
    .balign 128
    b el0_fiq_stub
    .balign 128
    b el0_serror_stub

    /* Lower EL using AArch32 (unsupported) */
    .balign 128
    b el0_serror_stub
    .balign 128
    b el0_serror_stub
    .balign 128
    b el0_serror_stub
    .balign 128
    b el0_serror_stub

/* EL1 synchronous fault: always switches to dedicated per-CPU fault stack (offset 24). */
el1_sync_stub:
    ENTER_SEPARATE_FAULT_STACK 24
    mov x0, sp
    mov x1, #0
    bl arm64_rust_sync_handler
    RESTORE_FROM_FAULT_STACK
    eret

el1_irq_stub:
    SAVE_TRAP_FRAME
    mov x0, sp
    mov x1, #0
    bl arm64_rust_irq_handler
    RESTORE_FROM_FAULT_STACK
    eret

/* EL1 `FIQ` / SError: always switches to dedicated per-CPU SError stack (offset 32). */
el1_fiq_stub:
el1_serror_stub:
    ENTER_SEPARATE_FAULT_STACK 32
    mov x0, sp
    mov x1, #0
    bl arm64_rust_serror_handler
    RESTORE_FROM_FAULT_STACK
    eret

/* EL0 synchronous: `svc #0` stays on thread kernel stack; EL0 faults switch to fault stack. */
el0_sync_stub:
    msr TPIDRRO_EL0, x0
    mrs x0, ESR_EL1
    lsr x0, x0, #26
    cmp x0, #0x15                 /* EC_SVC64? */
    mrs x0, TPIDRRO_EL0
    b.ne el0_fault_on_separate_stack
    SAVE_TRAP_FRAME
    mov x0, sp
    mov x1, #1
    bl arm64_rust_sync_handler
    RESTORE_FROM_FAULT_STACK
    eret

el0_fault_on_separate_stack:
    ENTER_SEPARATE_FAULT_STACK 24
    mov x0, sp
    mov x1, #1
    bl arm64_rust_sync_handler
    RESTORE_FROM_FAULT_STACK
    eret

el0_irq_stub:
    SAVE_TRAP_FRAME
    mov x0, sp
    mov x1, #1
    bl arm64_rust_irq_handler
    RESTORE_FROM_FAULT_STACK
    eret

el0_fiq_stub:
el0_serror_stub:
    ENTER_SEPARATE_FAULT_STACK 32
    mov x0, sp
    mov x1, #1
    bl arm64_rust_serror_handler
    RESTORE_FROM_FAULT_STACK
    eret

.global arm64_enter_userspace
arm64_enter_userspace:
    /* x0 = *const TrapFrame */
    msr daifset, #0xf
    ldr x13, [x0, #272]
    msr TPIDR_EL0, x13
    ldp x11, x12, [x0, #256]
    msr ELR_EL1, x11
    msr SPSR_EL1, x12
    ldp x30, x10, [x0, #240]
    msr SP_EL0, x10
    ldp x28, x29, [x0, #224]
    ldp x26, x27, [x0, #208]
    ldp x24, x25, [x0, #192]
    ldp x22, x23, [x0, #176]
    ldp x20, x21, [x0, #160]
    ldp x18, x19, [x0, #144]
    ldp x16, x17, [x0, #128]
    ldp x14, x15, [x0, #112]
    ldp x12, x13, [x0, #96]
    ldp x10, x11, [x0, #80]
    ldp x8,  x9,  [x0, #64]
    ldp x6,  x7,  [x0, #48]
    ldp x4,  x5,  [x0, #32]
    ldp x2,  x3,  [x0, #16]
    ldp x0,  x1,  [x0, #0]
    eret

.global arm64_switch_context
arm64_switch_context:
    /* x0 = *mut KernelContext (prev), x1 = *const KernelContext (next) */
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]

    ldp x19, x20, [x1, #0]
    ldp x21, x22, [x1, #16]
    ldp x23, x24, [x1, #32]
    ldp x25, x26, [x1, #48]
    ldp x27, x28, [x1, #64]
    ldp x29, x30, [x1, #80]
    ldr x9, [x1, #96]
    mov sp, x9
    ret

/* Save all 32 NEON/FP 128-bit registers (`q0..q31`), `FPCR`, and `FPSR` into `FpState` (528 bytes, align 16). */
.global arm64_save_fp
arm64_save_fp:
    stp q0,  q1,  [x0, #0]
    stp q2,  q3,  [x0, #32]
    stp q4,  q5,  [x0, #64]
    stp q6,  q7,  [x0, #96]
    stp q8,  q9,  [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    stp q16, q17, [x0, #256]
    stp q18, q19, [x0, #288]
    stp q20, q21, [x0, #320]
    stp q22, q23, [x0, #352]
    stp q24, q25, [x0, #384]
    stp q26, q27, [x0, #416]
    stp q28, q29, [x0, #448]
    stp q30, q31, [x0, #480]
    mrs x9, FPCR
    mrs x10, FPSR
    str x9, [x0, #512]
    str x10, [x0, #520]
    ret

/* Restore all 32 NEON/FP 128-bit registers (`q0..q31`), `FPCR`, and `FPSR` from `FpState`. */
.global arm64_restore_fp
arm64_restore_fp:
    ldp q0,  q1,  [x0, #0]
    ldp q2,  q3,  [x0, #32]
    ldp q4,  q5,  [x0, #64]
    ldp q6,  q7,  [x0, #96]
    ldp q8,  q9,  [x0, #128]
    ldp q10, q11, [x0, #160]
    ldp q12, q13, [x0, #192]
    ldp q14, q15, [x0, #224]
    ldp q16, q17, [x0, #256]
    ldp q18, q19, [x0, #288]
    ldp q20, q21, [x0, #320]
    ldp q22, q23, [x0, #352]
    ldp q24, q25, [x0, #384]
    ldp q26, q27, [x0, #416]
    ldp q28, q29, [x0, #448]
    ldp q30, q31, [x0, #480]
    ldr x9, [x0, #512]
    ldr x10, [x0, #520]
    msr FPCR, x9
    msr FPSR, x10
    ret

/* TTBR0 maps exactly one RX page for the MMU transition. Read every
 * boot parameter before enabling translation, including the upper stack. */
.balign 4096
.global arm64_ap_trampoline
arm64_ap_trampoline:
.Lap_trampoline_start:
    msr daifset, #0xf
    msr TPIDR_EL1, xzr
    msr TPIDR_EL0, xzr
    ldr x1, [x0, #0]
    msr MAIR_EL1, x1
    ldr x1, [x0, #8]
    msr TCR_EL1, x1
    ldr x1, [x0, #16]
    msr TTBR0_EL1, x1
    ldr x1, [x0, #24]
    msr TTBR1_EL1, x1
    ldr x2, [x0, #32]
    ldr x3, [x0, #40]
    ldr x4, [x0, #48]
    dsb ish
    isb
    tlbi vmalle1
    dsb ish
    isb

    mrs x1, SCTLR_EL1
    orr x1, x1, #(1 << 0)
    orr x1, x1, #(1 << 2)
    orr x1, x1, #(1 << 12)
    msr SCTLR_EL1, x1
    isb

    mov sp, x2
    mov x29, xzr
    mov x30, xzr
    mov x0, x4
    br x3
/* Reserve the rest of the page. A backwards .org is an assembly error
 * if the trampoline ever grows beyond its one-page identity mapping. */
.org .Lap_trampoline_start + 4096, 0
