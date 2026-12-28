#pragma once
#include <stddef.h>
void *malloc(size_t);
void *calloc(size_t, size_t);
void free(void *);
static inline int abs(int a) { return __builtin_abs(a); }
int rand(void);
_Noreturn void exit(int);
