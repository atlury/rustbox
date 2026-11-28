// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
#include "libnetlink.h"

#define DECLARE(bits) extern __u##bits rustbox_u##bits(const struct rtattr *);
DECLARE(8)
DECLARE(16)
DECLARE(32)
DECLARE(64)

#define CHECK(bits) do {                                                     \
    __u##bits value = (__u##bits)word;                                       \
    memcpy(RTA_DATA(attr), &value, sizeof(value));                           \
    if (rta_getattr_u##bits(attr) != value || rustbox_u##bits(attr) != value)\
        exit(3);                                                             \
} while (0)

static void compare(struct rtattr *attr, uint64_t word, unsigned width)
{
    // These four accessors only read the payload. Vary both header fields.
    attr->rta_len = (unsigned short)(word >> 16);
    attr->rta_type = (unsigned short)(word >> 32);
    switch (width) {
    case 1: CHECK(8); break;
    case 2: CHECK(16); break;
    case 4: CHECK(32); break;
    case 8: CHECK(64); break;
    default: abort();
    }
}

int main(void)
{
    _Static_assert(sizeof(struct rtattr) == 4 && RTA_ALIGNTO == 4, "unexpected header");
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    unsigned char *area = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED || mprotect(area + page, page, PROT_NONE) != 0)
        return 2;
    uint64_t state = UINT64_C(0x42536aab18e);
    unsigned cases = 0, guarded = 0;
    for (unsigned i = 0; i < 10240; ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        uint64_t word = i < 64 ? UINT64_C(1) << i : i == 64 ? 0 : i == 65 ? UINT64_MAX : state;
        for (unsigned width = 1; width <= 8; width *= 2) {
            compare((struct rtattr *)(area + 4 * (i % 16)), word, width);
            ++cases;
        }
    }
    for (unsigned width = 1; width <= 8; width *= 2) {
        compare((struct rtattr *)(area + page - RTA_ALIGN(RTA_LENGTH(width))), state, width);
        ++guarded;
    }
    if (munmap(area, page * 2) != 0)
        return 4;
    printf("%u %u\n", cases, guarded);
    return 0;
}
