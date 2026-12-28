#pragma once
#include <stdint.h>
typedef uint64_t jmp_buf[22];
__attribute__((returns_twice)) int setjmp(jmp_buf);
_Noreturn void longjmp(jmp_buf, int);
