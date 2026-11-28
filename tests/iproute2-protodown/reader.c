/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "rt_names.c"

void rustbox_protodown_directory(const char *name, char **slots, int last);
void rustbox_protodown_directory(const char *name, char **slots, int last)
{
	rtnl_tab_initialize_dir(name, slots, last);
}
