/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "cctype.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern int rustbox_n(const char *, const char *, size_t);
extern int rustbox_s(const char *, const char *);
static unsigned bounded, unbounded;

static void compare_n(const char *a, const char *b, size_t n)
{
    if (c_strncasecmp(a, b, n) != rustbox_n(a, b, n)) abort();
    ++bounded;
}

static void compare_s(const char *a, const char *b)
{
    if (c_strcasecmp(a, b) != rustbox_s(a, b)) abort();
    ++unbounded;
}

int main(void)
{
    for (int x = 0; x <= 255; ++x) {
        for (int y = 0; y <= 255; ++y) {
            const char a[] = {'A', (char)x, 'b', 0};
            const char b[] = {'a', (char)y, 'C', 0};
            for (size_t n = 0; n <= 4; ++n) compare_n(a, b, n);
            compare_n(a, b, SIZE_MAX);
            compare_s(a, b);
        }
    }
    size_t pg = (size_t) sysconf(_SC_PAGESIZE);
    char *mem = mmap(NULL, pg * 4, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED || mprotect(mem + pg, pg, PROT_NONE) ||
        mprotect(mem + pg * 3, pg, PROT_NONE)) abort();
    char *a_end = mem + pg, *b_end = mem + pg * 3;
    compare_n(a_end, b_end, 0);
    for (size_t n = 1; n <= 64; ++n) {
        char *a = a_end - n, *b = b_end - n;
        memset(a, 'q', n);
        memset(b, 'Q', n);
        compare_n(a, b, n);
        compare_n(a, b, n-1);
        a[n-1] = 0;
        b[n-1] = 0;
        compare_n(a, b, SIZE_MAX);
        compare_s(a, b);
        b[n-1] = '!';
        compare_n(a, b, SIZE_MAX);
        compare_s(a, b);
        a[n-1] = 'Z';
        compare_n(a, b, SIZE_MAX);
        compare_s(a, b);
        compare_n(a_end, a_end, n);
        compare_s(a_end, a_end);
    }
    if (munmap(mem, pg * 4)) abort();
    printf("%u %u\n", bounded, unbounded);
}
