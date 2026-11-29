#include <locale.h>
#include <stdio.h>
#include <wchar.h>
int main(void) {
    if (!setlocale(LC_ALL, "")) return 3;
    wint_t c;
    while ((c = getwchar()) != WEOF)
        if (putwchar(c) == WEOF) return 4;
    return ferror(stdin) || ferror(stdout) || fflush(stdout);
}
