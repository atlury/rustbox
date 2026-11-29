/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <acl/libacl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <unistd.h>

/* Trap an accidental binding from the system archive to a multicall symbol. */
void __acl_init_obj(void) { abort(); }
void __acl_free_acl_obj(void) { abort(); }

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    errno = 0;
    acl_t a = acl_from_text(argv[1]);
    if (!a) { printf("parse %d\n", errno); return 0; }
    int validity = acl_valid(a);
    if (validity < 0) { printf("invalid %d\n", errno); acl_free(a); return 0; }
    acl_t dup = acl_dup(a);
    ssize_t n = acl_size(a);
    if (!dup || n <= 0) return 2;
    void *buf = malloc((size_t)n);
    if (!buf || acl_copy_ext(buf, a, n) < 0) return 3;
    acl_t copy = acl_copy_int(buf);
    mode_t mode = 0;
    ssize_t length = 0;
    char *text = acl_to_text(a, &length);
    int equivalent = acl_equiv_mode(a, &mode);
    if (!copy || !text || equivalent < 0 || acl_cmp(dup, a) || acl_cmp(copy, a)) return 4;
    printf("%d %o %zd\n", equivalent, (unsigned)mode, length);
    if (fwrite(text, 1, (size_t)length, stdout) != (size_t)length) return 5;
    FILE *file = tmpfile();
    if (!file || acl_set_fd(fileno(file), a)) return 6;
    acl_t disk = acl_get_fd(fileno(file));
    if (!disk || acl_cmp(a, disk)) return 7;
    acl_free(disk); fclose(file); acl_free(text); acl_free(copy);
    free(buf); acl_free(dup); acl_free(a);
    return 0;
}
