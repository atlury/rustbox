/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "filename.h"
#include "upstream.inc"

extern char *rust_last_component(const char *);
extern size_t rust_base_len(const char *);
static unsigned cases;

static void compare(const unsigned char *bytes, size_t size, char *path)
{
    memcpy(path, bytes, size);
    path[size] = 0;
    errno = EBUSY;
    char *base = last_component(path);
    size_t length = base_len(path);
    int native_errno = errno;
    errno = EBUSY;
    assert(rust_last_component(path) == base);
    assert(rust_base_len(path) == length);
    assert(errno == native_errno);
    assert(memcmp(path, bytes, size) == 0 && path[size] == 0);
    ++cases;
}

int main(void)
{
    long page = sysconf(_SC_PAGESIZE);
    assert(page >= 4096);
    char *mem = mmap(NULL, 3 * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(mem != MAP_FAILED && mprotect(mem + page, page, PROT_READ | PROT_WRITE) == 0);
    unsigned char bytes[4095];
    const unsigned char alphabet[] = {'/', 'a', '.', ':', 0x80, 0xff};
    size_t patterns = 1;
    for (size_t len = 0; len <= 5; ++len) {
        for (size_t i = 0; i < patterns; ++i) {
            size_t value = i;
            for (size_t j = 0; j < len; ++j, value /= sizeof alphabet)
                bytes[j] = alphabet[value % sizeof alphabet];
            compare(bytes, len, mem + page);
            compare(bytes, len, mem + 2 * page - len - 1);
        }
        patterns *= sizeof alphabet;
    }
    for (unsigned value = 1; value <= 255; ++value) {
        unsigned char sample[] = {'/', value, '/', '/', value, value, '/', '/'};
        compare(sample, sizeof sample, mem + 2 * page - sizeof sample - 1);
    }
    const size_t lengths[] = {31, 32, 33, 63, 64, 65, 255, 256, 257, sizeof bytes};
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; ++i) {
        size_t len = lengths[i];
        for (unsigned pattern = 0; pattern < 4; ++pattern) {
            for (size_t j = 0; j < len; ++j)
                bytes[j] = pattern == 0 || (pattern == 1 && j % 3) || (pattern == 2 && j >= len/2) ? '/' : 0xff;
            compare(bytes, len, mem + 2 * page - len - 1);
        }
    }
    assert(munmap(mem, 3 * page) == 0);
    printf("%u\n", cases);
    return 0;
}
