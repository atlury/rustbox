#!/bin/sh
# Compile the generated C as an independent consumer of M4's eval results.
set -eu
export LC_ALL=C
m4=$(realpath "${1:?installed bin directory}/m4")
test ! "$m4" -ef /usr/bin/m4
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
ops='+ - * / % << >> < <= > >= == != & ^ | && ||'
set -f
{
    echo 'int main(void) {'
    for triple in '5 3 2' '3 3 3' '2 1 1' '9 4 2'; do
        set -- $triple
        echo "{ volatile int a=$1, b=$2, c=$3;"
        for x in $ops; do
            for y in $ops; do
                echo "if ((a $x b $y c) != eval($1 $x $2 $y $3)) return 1;"
            done
        done
        echo '}'
    done
    echo 'return 0; }'
} >probe.m4
/usr/bin/m4 probe.m4 >expected
"$m4" probe.m4 >probe.c
cmp expected probe.c
test "$(grep -c '^if ' probe.c)" = 1296
gcc -O0 --coverage -fsanitize=undefined -fno-sanitize-recover=undefined probe.c -o probe
./probe
gcov probe.c
echo '1296 C precedence comparisons passed'
