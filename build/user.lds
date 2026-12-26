/* CorgOS Userspace Static PIE Linker Script (x86_64-v3 & aarch64-v8.4)
 * Enforces strict page-aligned W^X PT_LOAD segments with image-relative symbols.
 */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FILEHDR PHDRS FLAGS(5); /* R | X */
    rodata PT_LOAD FLAGS(4); /* R */
    corgos 0x6f434f52 FLAGS(4); /* native ABI marker and relocation table */
    data   PT_LOAD FLAGS(6); /* R | W */
    dynamic PT_DYNAMIC FLAGS(4);
}

SECTIONS
{
    . = SIZEOF_HEADERS;

    .text : ALIGN(4K) {
        KEEP(*(.text.entry))
        *(.text .text.*)
        . = ALIGN(4K);
    } :text

    .rodata : ALIGN(4K) {
        *(.rodata .rodata.*)
        . = ALIGN(4K);
    } :rodata

    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .hash : { *(.hash) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .rela.dyn : ALIGN(8) {
        *(.rela.dyn)
    } :rodata :corgos

    /* The loader resolves all pointers before these pages become visible. */
    .dynamic : ALIGN(8) { *(.dynamic) } :rodata :dynamic
    .data.rel.ro : ALIGN(8) {
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
    } :rodata

    .data : ALIGN(4K) {
        *(.data .data.*)
        . = ALIGN(8);
    } :data

    .bss (NOLOAD) : ALIGN(4K) {
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4K);
        _bss_end = .;
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}
