#pragma once
#include <stdarg.h>
#include <stddef.h>
typedef void FILE;
int snprintf(char *, size_t, const char *, ...);
int vsnprintf(char *, size_t, const char *, va_list);
int vfprintf(FILE *, const char *, va_list);
int sscanf(const char *,const char *, ...);
