/* CorgOS Userspace Static ELF64 Linker Script (x86_64-v3 & aarch64-v8.4)
 * Enforces strict page-aligned W^X PT_LOAD segments at 0x0000_0000_0040_0000.
 */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R | X */
    rodata PT_LOAD FLAGS(4); /* R */
    data   PT_LOAD FLAGS(6); /* R | W */
}

SECTIONS
{
    . = 0x0000000000400000;

    .text : ALIGN(4K) {
        KEEP(*(.text.entry))
        *(.text .text.*)
        . = ALIGN(4K);
    } :text

    .rodata : ALIGN(4K) {
        *(.rodata .rodata.*)
        . = ALIGN(4K);
    } :rodata

    .data : ALIGN(4K) {
        *(.data .data.*)
        *(.got .got.*)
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
