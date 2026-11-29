/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef void counted(FILE *, const char *, const char *, const char *, const char *const *, size_t);
typedef void variadic(FILE *, const char *, const char *, const char *, va_list);
extern counted canonical_counted, rust_counted;
extern variadic canonical_variadic, rust_variadic;
const char version_etc_copyright[] = "Copyright %s %d Free Software Foundation, Inc.";
static const char *const raw[] = {"", "Q", "\377\200", "abcd", "\303\264", "x\ny", "%s", "%10$d", "nine", "ten"};
struct capture {
    char bytes[2048];
    size_t len;
    const char **names;
    int mutate;
    int calls;
};

static ssize_t record(void *cookie, const char *buf, size_t n) {
    struct capture *c = cookie;
    if (n > sizeof(c->bytes) - c->len) abort();
    if (c->mutate && c->calls == 0) c->names[0] = "changed during stdio";
    ++c->calls;
    memcpy(c->bytes + c->len, buf, n);
    c->len += n;
    return n;
}

static void apply(variadic *fn, FILE *fp, const char *command, ...) {
    va_list ap;
    va_start(ap, command);
    fn(fp, command, "GNU utility", "31.2", ap);
    va_end(ap);
}

static void run(struct capture *c, int which, size_t n, int via_va, const char *command, int sentinel, int *error) {
    FILE *fp = fopencookie(c, "w", (cookie_io_functions_t){.write=record});
    if (!fp || setvbuf(fp, NULL, _IONBF, 0) != 0) abort();
    errno = sentinel;
    if (via_va) {
        // Ten real variadic slots and an explicit sentinel. No eleventh read is necessary.
        const char *arg[11] = {0};
        size_t used = n < 10 ? n : 10;
        for (size_t i = 0; i < used; ++i) arg[i] = raw[i];
        apply(which ? rust_variadic : canonical_variadic, fp, command,
              arg[0], arg[1], arg[2], arg[3], arg[4], arg[5], arg[6], arg[7], arg[8], arg[9], arg[10]);
    } else {
        (which ? rust_counted : canonical_counted)(fp, command, "GNU utility", "31.2", c->names, n);
    }
    *error = errno;
    if (fclose(fp) || !c->len) abort();
}

int main(int argc, char **argv) {
    long page = sysconf(_SC_PAGESIZE);
    if (page < 1024) return 1;
    unsigned char *mapping = mmap(NULL, 2 * (size_t)page, PROT_READ|PROT_WRITE,
                                  MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED || mprotect(mapping + page, (size_t)page, PROT_NONE)) return 2;
    static const size_t counts[] = {0,1,2,3,4,5,6,7,8,9,10,11,42,SIZE_MAX};
    static const int errors[] = {0, EINVAL, INT_MIN, INT_MAX};
    size_t compared = 0;
    for (int loc = 1; loc < argc; ++loc) {
        if (!setlocale(LC_ALL, argv[loc])) return 3;
        for (size_t i = 0; i < sizeof counts / sizeof counts[0]; ++i) {
            size_t n = counts[i], visible = n > 9 ? 9 : n;
            const char **slots = visible ? (const char **)(mapping + page) - visible : NULL;
            for (int via_va = 0; via_va < 2; ++via_va)
                for (int named = 0; named < 2; ++named)
                    for (int mutate = 0; mutate <= (!via_va && visible > 0); ++mutate)
                        for (size_t e = 0; e < sizeof errors / sizeof errors[0]; ++e) {
                            struct capture seen[2] = {0};
                            int err[2];
                            for (int side = 0; side < 2; ++side) {
                                for (size_t j = 0; j < visible; ++j) slots[j] = raw[j];
                                seen[side].names = slots;
                                seen[side].mutate = mutate;
                                run(&seen[side], side, n, via_va, named ? "tool" : NULL, errors[e], &err[side]);
                            }
                            if (err[0] != err[1] || seen[0].len != seen[1].len || seen[0].calls != seen[1].calls ||
                                memcmp(seen[0].bytes, seen[1].bytes, seen[0].len)) {
                                fprintf(stderr, "locale %s count %zu variadic %d named %d mutate %d errno %d/%d\n",
                                        argv[loc], n, via_va, named, mutate, err[0], err[1]);
                                return 4;
                            }
                            ++compared;
                        }
        }
    }
    if (munmap(mapping, 2 * (size_t)page)) return 5;
    printf("%zu\n", compared);
}
