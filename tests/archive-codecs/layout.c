// Independent Linux consumer of two regular members from the installed writers.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long number(const unsigned char *p, size_t n, int base) {
    char text[16] = {0};
    assert(n < sizeof text);
    memcpy(text, p, n);
    char *end;
    unsigned long v = strtoul(text, &end, base);
    assert(end == text + n);
    return v;
}

static void check(const unsigned char *p, size_t len, int tar) {
    const char *names[] = {"x", "after"};
    size_t cursor = 0;
    for (int i = 0; i != 2; ++i) {
        size_t size, align;
        size_t name = strlen(names[i]) + 1;
        if (tar) {
            assert(cursor + 512 <= len);
            const unsigned char *h = p + cursor;
            assert(!memcmp(h, names[i], name));
            unsigned long sum = 0;
            for (unsigned j = 0; j != 512; ++j)
                sum += j >= 148 && j < 156 ? 32 : h[j];
            assert(number(h + 148, 6, 8) == sum);
            size = number(h + 124, 11, 8);
            cursor += 512;
            align = 512;
        } else {
            assert(cursor + 110 + name <= len);
            const unsigned char *h = p + cursor;
            assert(!memcmp(h, "070701", 6));
            assert(number(h + 94, 8, 16) == name);
            assert(!memcmp(h + 110, names[i], name));
            size = number(h + 54, 8, 16);
            cursor += 110 + name;
            align = 4;
            while (cursor % align) { assert(cursor < len && !p[cursor]); ++cursor; }
        }
        assert(size <= len - cursor);
        FILE *file = fopen(names[i], "rb");
        assert(file);
        for (size_t j = 0; j != size; ++j) assert(fgetc(file) == p[cursor++]);
        assert(fgetc(file) == EOF && !ferror(file));
        fclose(file);
        while (cursor % align) { assert(cursor < len && !p[cursor]); ++cursor; }
    }
    if (tar) {
        assert(len - cursor >= 1024);
    } else {
        assert(len - cursor >= 124);
        assert(!memcmp(p + cursor + 110, "TRAILER!!!", 11));
        cursor += 124;
    }
    while (cursor != len) assert(!p[cursor++]);
}

int main(void) {
    static unsigned char data[131072];
    const char *paths[] = {"test.cpio", "test.tar"};
    for (int t = 0; t != 2; ++t) {
        FILE *f = fopen(paths[t], "rb");
        assert(f);
        size_t n = fread(data, 1, sizeof data, f);
        assert(n && n % 512 == 0 && feof(f) && !ferror(f));
        fclose(f);
        check(data, n, t);
    }
}
