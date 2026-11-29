/* SPDX-License-Identifier: LGPL-2.0-only */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ext2fs/ext2fs.h>
#include <ext2fs/ext2_ext_attr.h>

extern ptrdiff_t rust_entries_end(const unsigned char *, size_t);
static ptrdiff_t canonical(struct ext2_ext_attr_entry *entries, unsigned storage_size)
{
    struct ext2_ext_attr_entry *end;
    unsigned remain;
    /* UPSTREAM_FIND_END */
    return (unsigned char *)end - (unsigned char *)entries;
}
static unsigned cases;
static void check(unsigned char *buffer, unsigned len)
{
    ptrdiff_t want = canonical((void *)buffer, len);
    if (want == EXT2_ET_EA_BAD_NAME_LEN)
        want = -1;
    ptrdiff_t got = rust_entries_end(buffer, len);
    if (got != want) {
        fprintf(stderr, "length %u: got %td, expected %td\n", len, got, want);
        exit(1);
    }
    cases++;
}
int main(void)
{
    _Static_assert(sizeof(struct ext2_ext_attr_entry) == 16, "entry ABI");
    _Static_assert(offsetof(struct ext2_ext_attr_entry, e_name_len) == 0, "name ABI");
    _Alignas(struct ext2_ext_attr_entry) unsigned char buffer[1024];
    for (unsigned name = 0; name < 256; name++) {
        memset(buffer, 0, sizeof(buffer));
        buffer[0] = name;
        buffer[1] = 1;
        unsigned next = EXT2_EXT_ATTR_LEN(name);
        buffer[next] = (unsigned char)(255 - name);
        buffer[next + 1] = 2;
        for (unsigned len = 0; len <= 560; len++)
            check(buffer, len);
    }
    for (unsigned marker = 0; marker < 4; marker++) {
        memset(buffer, 0, sizeof(buffer));
        buffer[marker] = 1;
        for (unsigned len = 0; len <= 32; len++)
            check(buffer, len);
    }
    memset(buffer, 0, sizeof(buffer));
    for (unsigned len = 0; len <= 32; len++)
        check(buffer, len);
    printf("%u\n", cases);
    return cases != 256 * 561 + 5 * 33;
}
