/* SPDX-License-Identifier: LGPL-2.0-only */
#include "ext_attr.c"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

extern errcode_t rust_encode(const void *, size_t, void *, size_t *);
extern errcode_t rust_decode(const void *, size_t, void **, size_t *);
_Static_assert(sizeof(posix_acl_xattr_entry) == 8 && sizeof(ext4_acl_entry_short) == 4 &&
               sizeof(ext4_acl_entry) == 8 && sizeof(ext4_acl_header) == 4 &&
               sizeof(posix_acl_xattr_header) == 4, "ACL layout");
static unsigned encoded, decoded, truncated;

static void compare_decode(const unsigned char *input, size_t length)
{
    void *expected = NULL, *actual = NULL;
    size_t asize = SIZE_MAX, bsize = SIZE_MAX;
    errcode_t a = convert_disk_buffer_to_posix_acl(input, length, &expected, &asize);
    errcode_t b = rust_decode(input, length, &actual, &bsize);
    assert(a == b && asize == bsize);
    if (a == 0) {
        assert(expected && actual && memcmp(expected, actual, asize) == 0);
        ext2fs_free_mem(&expected);
        ext2fs_free_mem(&actual);
    } else {
        assert(expected == NULL && actual == NULL && asize == SIZE_MAX);
    }
    ++decoded;
}

static void compare_encode(const unsigned char *input, size_t length)
{
    _Alignas(8) unsigned char expected[64], actual[64];
    assert(length <= sizeof(expected));
    memset(expected, 0xa5, sizeof(expected));
    memcpy(actual, expected, sizeof(actual));
    size_t asize = SIZE_MAX, bsize = SIZE_MAX;
    errcode_t a = convert_posix_acl_to_disk_buffer(input, length, expected, &asize);
    errcode_t b = rust_encode(input, length, actual, &bsize);
    assert(a == b && asize == bsize && memcmp(expected, actual, sizeof(expected)) == 0);
    if (!a) compare_decode(actual, asize);
    ++encoded;
}

int main(void)
{
    _Alignas(8) unsigned char data[64] = {0};
    const uint16_t tags[] = {ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_GROUP, ACL_MASK, ACL_OTHER, 0xffff};
    compare_encode(NULL, 0);
    compare_decode(NULL, 0);
    for (unsigned version = 0; version < 4; ++version) {
        data[0] = version;
        for (unsigned n = 0; n <= 15; ++n) {
            compare_encode(data, n);
            if (version != EXT4_ACL_VERSION || n <= 4) compare_decode(data, n);
        }
    }
    data[0] = POSIX_ACL_XATTR_VERSION;
    for (unsigned pattern = 0; pattern < 2401; ++pattern) {
        unsigned val = pattern;
        for (unsigned i = 0; i < 4; ++i) {
            unsigned char *entry = data + 4 + i * 8;
            uint16_t tag = tags[val % 7];
            val /= 7;
            uint16_t perm = (uint16_t)(pattern * 73 + i);
            uint32_t id = UINT32_MAX - (pattern * 17 + i);
            memcpy(entry, &tag, 2);
            memcpy(entry + 2, &perm, 2);
            memcpy(entry + 4, &id, 4);
            compare_encode(data, 4 + (i + 1) * 8);
        }
    }
    data[0] = EXT4_ACL_VERSION;
    for (unsigned t = 0; t < 7; ++t) {
        memcpy(data + 4, &tags[t], 2);
        compare_decode(data, (t == 1 || t == 3) ? 12 : 8);
        for (unsigned n = 1; n < (t == 1 || t == 3 ? 8 : 4); ++n) {
            size_t size = SIZE_MAX;
            void *out = NULL;
            assert(rust_decode(data, 4 + n, &out, &size) == EINVAL && !out && size == SIZE_MAX);
            ++truncated;
        }
    }
    printf("%u %u %u\n", encoded, decoded, truncated);
}
