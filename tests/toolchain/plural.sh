#!/usr/bin/env bash
# Compare the actual plural.y parse trees, consumption and failures.
set -euo pipefail
candidate=$(realpath "${1:?Rustbox bison}")
src=$(realpath "${2:?glibc 2.39 source}")/intl
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cd "$work"
cat >check.c <<'C'
#include <stdio.h>
#include "plural-exp.h"
static void show(const struct expression *e) {
    printf(" (%d", e->operation);
    if (e->operation == num) printf(" %lu", e->val.num);
    for (int i = 0; i < e->nargs; i++) show(e->val.args[i]);
    putchar(')');
}
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        struct parse_args a = {.cp = argv[i]};
        int rc = PLURAL_PARSE(&a);
        printf("%d %td", rc, a.cp - argv[i]);
        if (!rc) {
            show(a.res);
            FREE_EXPRESSION(a.res);
        }
        putchar('\n');
    }
}
C
inputs=('n' '123' 'n+2*3' 'n?1:n<2?3:4' 'n==2&&n!=4||n%10>=7' '!(n-2)' 'n/(3+5);rest'
        '' 'n?' 'n&&' '(n' '1 = 1' 'n | 2' 'n+*2' '0?1:2?3:4' 'n && !!!n')
for source in reference candidate; do
    parser=/usr/bin/bison
    if [[ $source == candidate ]]; then parser=$candidate; fi
    "$parser" --yacc --no-lines --name-prefix=__gettext --output "$source.c" "$src/plural.y"
    cc -O2 -I"$src" "$source.c" check.c -o "$source"
    "./$source" "${inputs[@]}" >"$source.out"
done
cmp reference.out candidate.out
grep -q '^0 ' candidate.out
grep -q '^1 ' candidate.out
sed 's/^%expect 7$/%expect 6/' "$src/plural.y" >bad.y
if "$candidate" --output should-not-exist.c bad.y 2>bad.log; then exit 1; fi
test ! -e should-not-exist.c
grep -q 'expected 6 shift/reduce conflicts' bad.log
echo "${#inputs[@]} plural expressions matched and incorrect conflict count rejected"
