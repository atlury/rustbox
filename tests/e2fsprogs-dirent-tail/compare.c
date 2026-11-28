/* SPDX-License-Identifier: LGPL-2.0-only */
#include "csum.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern int64_t rustbox_dirent_tail_probe(unsigned, unsigned char *, unsigned char **, int);

_Static_assert(sizeof(struct ext2_dir_entry_tail) == 12, "tail size");
_Static_assert(offsetof(struct ext2_dir_entry, rec_len) == 4, "directory record length offset");
_Static_assert(offsetof(struct ext2_dir_entry_tail, det_reserved_zero1) == 0, "reserved offset");
_Static_assert(offsetof(struct ext2_dir_entry_tail, det_rec_len) == 4, "tail length offset");
_Static_assert(offsetof(struct ext2_dir_entry_tail, det_reserved_name_len) == 6, "tail name offset");
static unsigned long totals[4];

static void compare(unsigned size, unsigned char *block, int swab, int want_output)
{
    struct struct_ext2_filsys fs = { .blocksize = size };
    struct ext2_dir_entry_tail *expected = (void *)block;
    unsigned char *actual = block;
    errcode_t code = __get_dirent_tail(&fs, (void *)block, want_output ? &expected : NULL, swab);
    int tag;
    switch (code) {
    case 0:                        tag = 0; break;
    case EXT2_FILSYS_CORRUPTED:    tag = 1; break;
    case EXT2_ET_DIR_CORRUPTED:    tag = 2; break;
    case EXT2_ET_DIR_NO_SPACE_FOR_CSUM: tag = 3; break;
    default: abort();
    }
    if (rustbox_dirent_tail_probe(size, block, want_output ? &actual : NULL, swab) != tag ||
        (void *)expected != actual ||
        (want_output && tag == 0 && actual != block + size - sizeof(*expected))) {
        fprintf(stderr, "directory tail differs for size %u, swap %d, output %d, C result %d\n",
                size, swab, want_output, tag);
        exit(1);
    }
    totals[tag]++;
}

static void variants(unsigned size, unsigned char *block)
{
    for (int swab = 0; swab <= 1; ++swab)
        for (int output = 0; output <= 1; ++output)
            compare(size, block, swab, output);
}

int main(void)
{
    /* The canonical C walker can advance beyond its logical block before
       rejecting a length. Keep that pointer inside the actual allocated object. */
    unsigned char *block = calloc(262144 + 65536, 1);
    if (!block) return 1;
    for (unsigned n = 0; n < 1024; ++n)
        variants(n, NULL);
    /* Include every encoded length at the first header. */
    struct ext2_dir_entry *first = (void *)block;
    for (unsigned n = 0; n <= UINT16_MAX; ++n) {
        first->rec_len = n;
        variants(1024, block);
    }
    for (unsigned size = 1024; size <= 262144; size *= 2) {
        memset(block, 0, size);
        struct ext2_dir_entry_tail *tail = EXT2_DIRENT_TAIL(block, size);
        size_t offset = 0, end = size - sizeof(*tail);
        while (offset < end) {
            unsigned step = end - offset > 512 ? 512 : end - offset;
            struct ext2_dir_entry *entry = (void *)(block + offset);
            entry->rec_len = step;
            offset += step;
        }
        tail->det_rec_len = sizeof(*tail);
        tail->det_reserved_name_len = EXT2_DIR_NAME_LEN_CSUM;
        variants(size, block);
        for (unsigned bit = 0; bit < 32; ++bit) {
            tail->det_reserved_zero1 = UINT32_C(1) << bit;
            variants(size, block);
        }
        tail->det_reserved_zero1 = 0;
        for (unsigned bit = 0; bit < 16; ++bit) {
            tail->det_rec_len ^= 1u << bit;
            variants(size, block);
            tail->det_rec_len ^= 1u << bit;
            tail->det_reserved_name_len ^= 1u << bit;
            variants(size, block);
            tail->det_reserved_name_len ^= 1u << bit;
        }
    }
    for (int i = 0; i < 4; ++i)
        if (!totals[i]) return 1;
    printf("%lu %lu %lu %lu\n", totals[0], totals[1], totals[2], totals[3]);
    free(block);
    return 0;
}
