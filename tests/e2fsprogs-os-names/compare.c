/* SPDX-License-Identifier: LGPL-2.0-only */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *canonical_os2string(int), *e2p_os2string(int);
int canonical_string2os(char *), e2p_string2os(char *);
void *__real_malloc(size_t);
static int observing, reject;
static size_t allocations, allocation_size;
static unsigned cases;

void *__wrap_malloc(size_t size) {
    if (observing) {
        ++allocations;
        allocation_size = size;
        if (reject) {
            errno = ENOMEM;
            return NULL;
        }
    }
    return __real_malloc(size);
}

static char *allocate(char *(*lookup)(int), int id, size_t *size, int *error) {
    errno = EBUSY;
    allocations = 0;
    observing = 1;
    char *name = lookup(id);
    observing = 0;
    *error = errno;
    assert(allocations == 1);
    *size = allocation_size;
    return name;
}

static void forward(int id) {
    for (reject = 0; reject < 2; ++reject) {
        int aerr, berr;
        size_t asize, bsize;
        char *a = allocate(canonical_os2string, id, &asize, &aerr);
        char *b = allocate(e2p_os2string, id, &bsize, &berr);
        assert(aerr == berr && asize == bsize);
        if (reject) {
            assert(!a && !b && aerr == ENOMEM);
        } else {
            assert(a && b && a != b && strlen(a) + 1 == asize && !memcmp(a, b, asize));
            char *second = e2p_os2string(id);
            assert(second && second != b);
            b[0] ^= 1;
            assert(!strcmp(a, second));
            free(second);
            free(a);
            free(b);
        }
        ++cases;
    }
    reject = 0;
}

static void reverse(char *input) {
    errno = EBUSY;
    int a = canonical_string2os(input), saved = errno;
    errno = EBUSY;
    int b = e2p_string2os(input);
    assert(a == b && saved == errno);
    ++cases;
}

int main(int argc, char **argv) {
    assert(argc == 2 && setlocale(LC_ALL, argv[1]));
    forward(INT_MIN);
    forward(INT_MAX);
    for (int i = -32; i <= 255; ++i) forward(i);
    char input[32] = {0};
    for (int id = 0; id < 5; ++id) {
        char *name = canonical_os2string(id);
        size_t length = strlen(name);
        for (unsigned mask = 0; mask < (1u << length); ++mask) {
            for (size_t i = 0; i < length; ++i)
                input[i] = (char)(name[i] ^ ((mask & (1u << i)) ? 32 : 0));
            input[length] = 0;
            input[length + 1] = (char)255;
            reverse(input);
        }
        for (size_t i = 0; i <= length; ++i) {
            for (unsigned byte = 0; byte <= 255; ++byte) {
                strcpy(input, name);
                input[i] = (char)byte;
                input[length + 1] = 0;
                reverse(input);
            }
        }
        free(name);
    }
    printf("%u\n", cases);
    return 0;
}
