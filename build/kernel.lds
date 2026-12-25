/* CorgOS Upper-Half Microkernel Linker Script (x86_64-v3 & aarch64-v8.4)
 * Enforces strict page-aligned W^X PT_LOAD segments at 0xFFFF_FFFF_8000_0000.
 */

ENTRY(kernel_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R | X */
    rodata PT_LOAD FLAGS(4); /* R */
    data   PT_LOAD FLAGS(6); /* R | W */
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

    .initrd : ALIGN(4K) {
        _initrd_start = .;
        KEEP(*(.initrd .initrd.*))
        _initrd_end = .;
        . = ALIGN(4K);
    } :rodata

    .data : ALIGN(4K) {
        _data_start = .;
        *(.data .data.*)
        *(.got .got.*)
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
