/* The few C library functions the encryption libraries need, for programs that run on
   Windows 98 without a C runtime. libc98.c has them. */
#ifndef LIBC98_H
#define LIBC98_H
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#define ssize_t int
void *malloc(size_t size);
void *calloc(size_t count, size_t size);
void free(void *memory);
void *memcpy(void *to, const void *from, size_t size);
void *memmove(void *to, const void *from, size_t size);
void *memset(void *to, int value, size_t size);
int memcmp(const void *a, const void *b, size_t size);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t size);
void *memchr(const void *s, int c, size_t size);
char *strchr(const char *s, int c);
char *strdup(const char *s);
void abort(void);
int posix_memalign(void **to, size_t align, size_t size);
int snprintf(char *to, size_t size, const char *format, ...); /* these write nothing: only debug output uses them */
int sprintf(char *to, const char *format, ...);
int vsnprintf(char *to, size_t size, const char *format, va_list args);
#define fprintf(...) ((void)0)
#define perror(s) ((void)0)
#define assert(x) ((x) ? (void)0 : abort())
struct timezone;
struct timeval;
#ifndef LIBC98_NET
struct timeval { long tv_sec, tv_usec; };
#endif
int gettimeofday(struct timeval *now, struct timezone *zone);
#endif
#ifndef LIBC98_NET /* only named by library code that is not used; the programs include winsock.h instead */
#define LIBC98_NET
#define AF_INET 2
#define AF_INET6 23
struct sockaddr { unsigned short sa_family; };
struct sockaddr_in { unsigned short sin_family, sin_port; unsigned int sin_addr; char unused[8]; };
struct sockaddr_in6 { unsigned short sin6_family, sin6_port; unsigned int flow; struct in6_addr { unsigned char s6_addr[16]; } sin6_addr; unsigned int scope; };
static inline int inet_pton(int kind, const char *text, void *to) { (void)kind, (void)text, (void)to; return 0; }
#endif
