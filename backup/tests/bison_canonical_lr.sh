#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The states after ac and bc share their LR(0) items, but reduce differently.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat >split.y <<'GRAMMAR'
%{
#include <stdio.h>
static const char *input;
static int yylex(void) { return *input ? *input++ : 0; }
static void yyerror(const char *s) { (void)s; }
%}
%define lr.type canonical-lr
%expect 0
%%
start: 'a' left 'd'  { puts("ald"); }
     | 'b' left 'e'  { puts("ble"); }
     | 'a' right 'e' { puts("are"); }
     | 'b' right 'd' { puts("brd"); };
left: 'c';
right: 'c';
%%
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    input = argv[1];
    return yyparse();
}
GRAMMAR
"$binary" bison -o split.c split.y
cc split.c -o split
test "$(./split acd)" = ald
test "$(./split bce)" = ble
test "$(./split ace)" = are
test "$(./split bcd)" = brd
if ./split acc; then exit 1; fi
sed 's/canonical-lr/lalr/' split.y > merged.y
if "$binary" bison -v -d -o merged.c merged.y 2>failure; then exit 1; fi
test ! -e merged.c
test ! -e merged.h
grep -q 'reduce/reduce conflicts: 2 found, 0 expected' failure
grep -q 'conflicts: 2 reduce/reduce' merged.output
cp merged.y input-copy
if "$binary" bison --report=states --report-file=merged.y -o merged.c merged.y 2>collision; then exit 1; fi
cmp input-copy merged.y
ln merged.y alias.y
ln -s merged.y symlink.y
for report in ./merged.y alias.y symlink.y; do
    if "$binary" bison -v --report-file="$report" -o merged.c merged.y 2>collision; then exit 1; fi
    cmp input-copy merged.y
done
rm merged.output
if "$binary" bison -fsyntax-only -v -o merged.c merged.y 2>failure; then exit 1; fi
test ! -e merged.output
cp split.y valid-copy
ln split.y valid-alias.y
if "$binary" bison -v --report-file=valid-alias.y -o named.c split.y 2>collision; then exit 1; fi
grep -Fq valid-alias.y collision
if "$binary" bison -v --report-file=valid-alias.y -o stdin.c - <split.y 2>collision; then exit 1; fi
grep -Fq valid-alias.y collision
cmp valid-copy split.y
test ! -e named.c
test ! -e stdin.c
