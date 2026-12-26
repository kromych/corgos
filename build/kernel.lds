/* CorgOS upper-half static PIE (x86-64 and AArch64).
 * These are link-time addresses. UEFI chooses the runtime placement.
 */

ENTRY(kernel_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R | X */
    rodata PT_LOAD FLAGS(4); /* R */
    data   PT_LOAD FLAGS(6); /* R | W */
    dynamic PT_DYNAMIC FLAGS(4);
}

SECTIONS
{
    . = 0xFFFFFFFF80000000;
    _kernel_start = .;

    .text : ALIGN(4K) {
        _text_start = .;
        KEEP(*(.text.entry))
        *(.text .text.*)
        . = ALIGN(4K);
        _text_end = .;
    } :text

    .rodata : ALIGN(4K) {
        _rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4K);
        _rodata_end = .;
    } :rodata

    .note.gnu.build-id : ALIGN(4) {
        __kernel_build_id = .;
        KEEP(*(.note.gnu.build-id))
    } :rodata
    ASSERT(SIZEOF(.note.gnu.build-id) == 36, "kernel build ID must be a 20-byte GNU note")
    .corgos.target : ALIGN(4) { KEEP(*(.corgos.target)) } :rodata

    .initrd : ALIGN(4K) {
        _initrd_start = .;
        KEEP(*(.initrd .initrd.*))
        _initrd_end = .;
        . = ALIGN(4K);
    } :rodata

    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .hash : { *(.hash) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .rela.dyn : ALIGN(8) { *(.rela.dyn) } :rodata
    .dynamic : ALIGN(8) { *(.dynamic) } :rodata :dynamic

    /* Only the loader writes this tail of the R segment, before publication. */
    .data.rel.ro : ALIGN(8) {
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
    } :rodata

    .data : ALIGN(4K) {
        _data_start = .;
        *(.data .data.*)
        . = ALIGN(8);
        _data_end = .;
    } :data

    .bss (NOLOAD) : ALIGN(4K) {
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4K);
        _bss_end = .;
    } :data

    _kernel_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
        *(.ARM.exidx*)
    }
}
