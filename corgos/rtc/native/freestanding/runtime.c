// Private C runtime for Snout. Rust provides allocation and mem* builtins.
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

size_t strlen(const char *s) {
    const char *start = s;
    while (*s) ++s;
    return s - start;
}
int strncmp(const char *a, const char *b, size_t n) {
    while (n-- != 0) {
        if (*a != *b) return (unsigned char)*a - (unsigned char)*b;
        if (!*a) break;
        ++a;
        ++b;
    }
    return 0;
}
int strcmp(const char *a, const char *b) { return strncmp(a, b, SIZE_MAX); }
char *strncpy(char *dst, const char *src, size_t n) {
    for (size_t i = 0; i < n; ++i) dst[i] = *src ? *src++ : 0;
    return dst;
}
char *strchr(const char *s, int c) {
    do {
        if (*s == (char)c) return (char *)s;
    } while (*s++);
    return NULL;
}
char *strstr(const char *s, const char *pat) {
    if (!*pat) return (char *)s;
    size_t n = strlen(pat);
    for (; *s; ++s) if (!strncmp(s, pat, n)) return (char *)s;
    return NULL;
}

// libSRTP's power-on self-test uses rand() for test vectors only. All
// protocol randomness comes from the kernel or Mbed TLS CTR_DRBG.
int rand(void) {
    static uint32_t state = 1;
    state = state * 1664525u + 1013904223u;
    return (int)(state >> 1);
}

// No error sink is installed. Fail closed if a library asks to format text.
int vsnprintf(char *s, size_t n, const char *fmt, va_list args) {
    if (n) s[0] = 0;
    return -1;
}
int snprintf(char *s, size_t n, const char *fmt, ...) {
    if (n) s[0] = 0;
    return -1;
}
int vfprintf(FILE *f, const char *fmt, va_list args) { return -1; }

// libvpx returns from decoder errors via setjmp within its own C stack.
// Save the ABI's callee-saved registers plus stack and return address.
#if defined(__x86_64__)
__asm__(
".text\n.globl setjmp\nsetjmp:\n"
"movq %rbx,0(%rdi)\nmovq %rbp,8(%rdi)\nmovq %r12,16(%rdi)\nmovq %r13,24(%rdi)\n"
"movq %r14,32(%rdi)\nmovq %r15,40(%rdi)\nleaq 8(%rsp),%rax\nmovq %rax,48(%rdi)\n"
"movq (%rsp),%rax\nmovq %rax,56(%rdi)\nxorl %eax,%eax\nret\n"
".globl longjmp\nlongjmp:\n"
"movq 0(%rdi),%rbx\nmovq 8(%rdi),%rbp\nmovq 16(%rdi),%r12\nmovq 24(%rdi),%r13\n"
"movq 32(%rdi),%r14\nmovq 40(%rdi),%r15\nmovq 48(%rdi),%rsp\n"
"cmpl $1,%esi\nadcl $0,%esi\nmovl %esi,%eax\njmp *56(%rdi)\n");
#elif defined(__aarch64__)
__asm__(
".text\n.globl setjmp\nsetjmp:\n"
"stp x19,x20,[x0]\nstp x21,x22,[x0,#16]\nstp x23,x24,[x0,#32]\nstp x25,x26,[x0,#48]\n"
"stp x27,x28,[x0,#64]\nstp x29,x30,[x0,#80]\nmov x1,sp\nstr x1,[x0,#96]\n"
"stp d8,d9,[x0,#112]\nstp d10,d11,[x0,#128]\nstp d12,d13,[x0,#144]\nstp d14,d15,[x0,#160]\n"
"mov w0,#0\nret\n"
".globl longjmp\nlongjmp:\n"
"ldp x19,x20,[x0]\nldp x21,x22,[x0,#16]\nldp x23,x24,[x0,#32]\nldp x25,x26,[x0,#48]\n"
"ldp x27,x28,[x0,#64]\nldp x29,x30,[x0,#80]\nldr x2,[x0,#96]\nmov sp,x2\n"
"ldp d8,d9,[x0,#112]\nldp d10,d11,[x0,#128]\nldp d12,d13,[x0,#144]\nldp d14,d15,[x0,#160]\n"
"cmp w1,#0\ncsinc w0,w1,wzr,ne\nret\n");
#else
#error Unsupported CorgOS target
#endif
