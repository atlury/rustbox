/* Dynamically linked musl stdio probe for cross-libc stdbuf verification. */
/* Copyright (C) 2026 Rbox contributors. GPL-3.0-or-later. */
#include <stdio.h>
#include <unistd.h>

int
main (void)
{
  fputs ("one\n", stdout);
  sleep (1);
  fputs ("two\n", stdout);
  return 0;
}
