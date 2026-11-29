/* SPDX-License-Identifier: LGPL-2.0-only */
#include "csum.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int64_t rustbox_dx_probe(unsigned, unsigned char *, unsigned char **, int *, int);
_Static_assert(offsetof(struct ext2_dir_entry, rec_len) == 4, "rec_len");
_Static_assert(offsetof(struct ext2_dir_entry, name_len) == 6, "name_len");
_Static_assert(sizeof(struct ext2_dx_root_info) == 8, "root");
_Static_assert(offsetof(struct ext2_dx_root_info, reserved_zero) == 0, "root reserved");
_Static_assert(offsetof(struct ext2_dx_root_info, info_length) == 5, "root info length");
_Static_assert(sizeof(struct ext2_dx_entry) == 8, "entry");
_Static_assert(offsetof(struct ext2_dx_countlimit, limit) == 0, "limit");
_Static_assert(offsetof(struct ext2_dx_countlimit, count) == 2, "count");
static unsigned totals[3];

static void word(unsigned char *bytes, unsigned offset, uint16_t value)
{
    memcpy(bytes + offset, &value, sizeof(value));
}

static void compare(unsigned size, unsigned char *block, int expected_at)
{
    struct struct_ext2_filsys fs = { .blocksize = size };
    for (int swab = 0; swab <= 1; ++swab) {
        for (int outputs = 0; outputs < 4; ++outputs) {
            struct ext2_dx_countlimit *c = (void *)block;
            unsigned char *rust = block;
            int co = -1, ro = -1;
            errcode_t code = __get_dx_countlimit(&fs, (void *)block, outputs & 1 ? &c : NULL,
                                                outputs & 2 ? &co : NULL, swab);
            int tag = code == 0 ? 0 : code == EXT2_ET_DB_NOT_FOUND ? 1 :
                      code == EXT2_ET_DIR_NO_SPACE_FOR_CSUM ? 2 : -1;
            if (tag < 0 || rustbox_dx_probe(size, block, outputs & 1 ? &rust : NULL,
                                            outputs & 2 ? &ro : NULL, swab) != tag ||
                rust != (unsigned char *)c || ro != co ||
                (tag == 0 && (outputs & 2) && ro != expected_at))
                abort();
            ++totals[tag];
        }
    }
}

int main(void)
{
    for (unsigned size = 1024; size <= 65536; size *= 2) {
        /* Unused fields and payload remain uninitialized for Memcheck. */
        unsigned char *block = malloc(size);
        if (!block) abort();
        for (int root = 0; root < 2; ++root) {
            int at = root ? 32 : 8;
            unsigned max = (size - at) / 8;
            uint16_t values[] = {0, 1, max, max + 1, UINT16_MAX};
            for (int mode = 0; mode < 8; ++mode) {
                word(block, 4, mode == 1 ? 7 : root ? 12 : size);
                word(block, 6, mode == 2);
                word(block, 16, size - (mode == 2 ? 13 : 12));
                memset(block + 24, 0, 4);
                if (mode >= 3 && mode <= 6) block[24 + mode - 3] = 1;
                block[29] = mode == 7 ? 0 : 8;
                for (size_t i = 0; i < 5; ++i)
                    for (size_t j = 0; j < 5; ++j) {
                        word(block, at, ext2fs_cpu_to_le16(values[i]));
                        word(block, at + 2, ext2fs_cpu_to_le16(values[j]));
                        compare(size, block, at);
                    }
            }
        }
        free(block);
    }
    printf("%u %u %u\n", totals[0], totals[1], totals[2]);
}
