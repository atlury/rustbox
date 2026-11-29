/* SPDX-License-Identifier: curl */
#include <curl/curl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
extern size_t layout(size_t);
extern int64_t visit(struct curl_httppost *, struct curl_slist *);
#define RECORD(T) sizeof(struct T), _Alignof(struct T)
#define FIELD(T, NAME) offsetof(struct T, NAME), sizeof(((struct T *)0)->NAME)
#define FORM(NAME) FIELD(curl_httppost, NAME)

int main(void)
{
    const size_t values[] = {
        RECORD(curl_slist), FIELD(curl_slist, data), FIELD(curl_slist, next),
        RECORD(curl_httppost), FORM(next), FORM(name), FORM(namelength), FORM(contents),
        FORM(contentslength), FORM(buffer), FORM(bufferlength), FORM(contenttype), FORM(contentheader),
        FORM(more), FORM(flags), FORM(showfilename), FORM(userp), FORM(contentlen)
    };
    for (size_t i = 0; i < sizeof(values)/sizeof(values[0]); ++i)
        if (values[i] != layout(i)) return 1;
    const curl_off_t lengths[] = {0, -3, INT64_C(1) << 40, INT64_MAX};
    for (size_t i = 0; i < sizeof(lengths)/sizeof(lengths[0]); ++i) {
        struct curl_slist list = {0};
        struct curl_httppost tail = {0};
        char name[] = "name";
        struct curl_httppost head = {.next = &tail, .name = name, .contentslength = 9,
                                    .contentheader = &list, .flags = 4, .contentlen = lengths[i]};
        if (visit(&head, &list) != lengths[i] || head.more != &tail || head.flags != 5 ||
            list.data != name || list.next != NULL) return 2;
    }
    printf("%zu\n", sizeof(values)/sizeof(values[0]));
    return 0;
}
