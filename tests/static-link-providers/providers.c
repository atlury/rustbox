#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <libeconf.h>
#include <xtables.h>

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    econf_file *file = NULL;
    econf_err error = econf_readFile(&file, argv[1], "=", "#");
    printf("read %d\n", (int)error);
    if (error == ECONF_SUCCESS) {
        const char *groups[] = {NULL, "account", "absent"};
        const char *keys[] = {"name", "count", "empty", "missing"};
        for (size_t g = 0; g < 3; ++g) {
            for (size_t k = 0; k < 4; ++k) {
                char *value = NULL;
                error = econf_getStringValue(file, groups[g], keys[k], &value);
                printf("%zu %zu %d %s\n", g, k, (int)error, value ? value : "(null)");
                free(value);
            }
        }
        econf_free(file);
    }
    const char *numbers[] = {"", "0", "1", "15", "255", "256", "-1", "0xff", "010", "17x", "12 ", "4294967297"};
    for (size_t i = 0; i < sizeof(numbers)/sizeof(numbers[0]); ++i) {
        char *end = NULL;
        unsigned int value = 999;
        int ok = xtables_strtoui(numbers[i], &end, &value, 0, 255);
        printf("number %zu %d %u %td\n", i, ok, value, end ? end - numbers[i] : -1);
    }
    const char *masks[] = {"0.0.0.0", "255.255.255.255", "255.255.255.0", "255.0.255.0"};
    for (size_t i = 0; i < 4; ++i) {
        struct in_addr mask;
        if (inet_pton(AF_INET, masks[i], &mask) != 1) return 3;
        printf("mask %s\n", xtables_ipmask_to_numeric(&mask));
    }
    return 0;
}
