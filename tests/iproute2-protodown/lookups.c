/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "rt_names.h"

extern int numeric;

static void forward(int reason, int capacity)
{
	char bytes[24];
	memset(bytes, 'Z', sizeof(bytes));
	errno = EDOM;
	int result = protodown_reason_n2a(reason, bytes + 1, capacity);
	int saved = errno;
	printf("F %d %d %d %d %d ", numeric, reason, capacity, result, saved);
	for (size_t i = 0; i < sizeof(bytes); i++)
		printf("%02x", (unsigned char) bytes[i]);
	putchar('\n');
}

static void reverse(const char *name)
{
	uint32_t id = 0xabcd1234;
	errno = EDOM;
	int rc = protodown_reason_a2n(&id, name);
	int saved = errno;
	printf("R %s %d %u %d\n", name, rc, id, saved);
}

int main(int argc, char **argv)
{
	if (argc != 2)
		return 2;
	if (!strcmp(argv[1], "numeric")) {
		numeric = 1;
		forward(1, 20);
	} else if (!strcmp(argv[1], "reverse")) {
		reverse("dup");
	}
	for (numeric = 0; numeric <= 1; numeric++) {
		for (int id = -1; id <= 32; id++) {
			for (int cap = 0; cap <= 3; cap++)
				forward(id, cap);
			forward(id, 20);
		}
	}
	const char *queries[] = { "dup", "dup", "017", "dup", "bad", "dup", "0x20", "dup",
		"0", "31", "32", "01", "raw-\377", "boot", "last", "hidden", "upper", "shadow",
		"0x1f", " 4", "+7", "-1", "08", "", "0 ", "18446744073709551616", "dup" };
	for (size_t i = 0; i < sizeof(queries) / sizeof(*queries); i++)
		reverse(queries[i]);
	return 0;
}
