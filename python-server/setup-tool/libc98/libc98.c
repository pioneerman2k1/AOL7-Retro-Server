/* See libc98.h. */
#include <windows.h>
#include "libc98.h"

void *malloc(size_t size) { return HeapAlloc(GetProcessHeap(), 0, size ? size : 1); }
void *calloc(size_t count, size_t size) {
    return size && count > 0x7FFFFFFF / size ? NULL : HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, count * size + 1);
}
void free(void *memory) { if (memory) HeapFree(GetProcessHeap(), 0, memory); }
void *memcpy(void *to, const void *from, size_t size) {
    void *d = to;
    size_t words = size / 4, rest = size % 4;
    __asm__ volatile("rep movsl\n\tmovl %3, %%ecx\n\trep movsb" : "+D"(d), "+S"(from), "+c"(words) : "r"(rest) : "memory");
    return to;
}
void *memmove(void *to, const void *from, size_t size) {
    char *d = to;
    const char *s = from;
    if (d <= s || d >= s + size) return memcpy(to, from, size);
    while (size) size--, ((volatile char *)d)[size] = s[size];
    return to;
}
void *memset(void *to, int value, size_t size) {
    void *d = to;
    __asm__ volatile("rep stosb" : "+D"(d), "+c"(size) : "a"(value) : "memory");
    return to;
}
int memcmp(const void *a, const void *b, size_t size) {
    const BYTE *x = a, *y = b;
    for (; size; size--, x++, y++) if (*x != *y) return *x - *y;
    return 0;
}
size_t strlen(const char *s) { const volatile char *p = s; while (*p) p++; return (const char *)p - s; }
int strncmp(const char *a, const char *b, size_t size) {
    for (; size && *a && *a == *b; size--, a++, b++) {}
    return size ? (BYTE)*a - (BYTE)*b : 0;
}
int strcmp(const char *a, const char *b) { return strncmp(a, b, (size_t)-1); }
char *strchr(const char *s, int c) { for (; *s != (char)c; s++) if (!*s) return NULL; return (char *)s; }
char *strdup(const char *s) { size_t size = strlen(s) + 1; char *to = malloc(size); return to ? memcpy(to, s, size) : NULL; }
void abort(void) { ExitProcess(3); }
int posix_memalign(void **to, size_t align, size_t size) { (void)to, (void)align, (void)size; return 12; } /* only for special CPU code */
int vsnprintf(char *to, size_t size, const char *format, va_list args) { (void)format, (void)args; if (size) *to = 0; return 0; }
int snprintf(char *to, size_t size, const char *format, ...) { return vsnprintf(to, size, format, NULL); }
int sprintf(char *to, const char *format, ...) { return vsnprintf(to, 1, format, NULL); }
int gettimeofday(struct timeval *now, struct timezone *zone) {
    FILETIME time;
    ULONGLONG t;
    (void)zone;
    GetSystemTimeAsFileTime(&time);
    t = ((ULONGLONG)time.dwHighDateTime << 32 | time.dwLowDateTime) / 10 - 11644473600000000ULL;
    now->tv_sec = (long)(t / 1000000);
    now->tv_usec = (long)(t % 1000000);
    return 0;
}
void *memchr(const void *s, int c, size_t size) { const BYTE *p = s; for (; size; size--, p++) if (*p == (BYTE)c) return (void *)p; return NULL; }
