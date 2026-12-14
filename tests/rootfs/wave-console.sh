#!/bin/sh
# Run inside a disposable Linux guest with the installed command links in /rb.
set -eu
work=$(mktemp -d /tmp/console.XXXXXX)
cd "$work"
printf 'abc\000d\377' > bytes
[ "$(/rb/xxd -p bytes)" = 6162630064ff ]
/rb/xxd bytes | /rb/xxd -r | cmp - bytes
/rb/xxd -p -c1 bytes | /rb/xxd -rp | cmp - bytes
[ "$(/rb/xxd -s 1 -l 2 -p bytes)" = 6263 ]
if printf abc | /rb/xxd -rp >/dev/null; then exit 1; fi
/rb/hexdump -C bytes > dump
grep -F '61 62 63 00 64 ff' dump
grep -F '|abc.d.|' dump
grep '^00000006$' dump
head -c 48 /dev/zero | /rb/hexdump -C > dump
grep '^\*$' dump
[ "$(printf 'abcd' | /rb/hexdump -n 2 | head -1 | awk '{print $2}')" = 6261 ]
[ "$(printf 'abc' | /rb/rev)" = cba ]
printf 'x\303\251\00012\000' | LC_ALL=C.UTF-8 /rb/rev -0 > reverse
printf '\303\251x\00021\000' | cmp - reverse
printf 'one:1\ntwice:2\n' | /rb/column -ts : > table
printf 'one    1\ntwice  2\n' | cmp - table
[ "$(/rb/uuidgen -s -n @dns -N www.widgets.com)" = 21f7f8de-8051-5b89-8680-0195ef798b6a ]
[ "$(/rb/uuidgen -m -n @dns -N www.widgets.com)" = 3d813cbb-47fb-32ba-91df-831e1593ac29 ]
/rb/uuidgen -C 3 > ids
[ "$(sort -u ids | wc -l)" -eq 3 ]
[ "$(/rb/uuidparse -no TYPE < ids | grep -c '^random$')" = 3 ]
[ "$(/rb/uuidgen -7 | /rb/uuidparse -no TYPE)" = time-v7 ]
[ "$(/rb/uuidparse -no TIME 00000000-0000-7000-8000-000000000000)" = '1970-01-01 00:00:00,000000+00:00' ]
/rb/clear -x > screen
printf '\033[H\033[2J' | cmp - screen
/rb/reset </dev/null > screen
printf '\033c' | cmp - screen
mkdir -p pages/man1
cat >page <<'EOF'
.TH HELLO 1
.SH NAME
hello \- say hello
EOF
/rb/nroff -man page > rendered
grep -Fx 'hello - say hello' rendered
gzip -c page >pages/man1/hello.1.gz
/rb/man -M "$work/pages" 1 hello | cmp - rendered
if /rb/man -lw missing >/dev/null; then exit 1; fi
[ "$(/rb/man -w -M "$work/pages" hello)" = "$work/pages/man1/hello.1.gz" ]
if printf '.so nonexistent\n' | /rb/nroff >/dev/null; then exit 1; fi
printf 'iabc\033:wq\n' | /rb/vi note
[ "$(cat note)" = abc ]
printf 'A!\033ZZ' | /rb/vi note
[ "$(cat note)" = 'abc!' ]
printf 'dd:q!\n' | /rb/vi note
if printf 'dd:wq\n' | /rb/vi -R note; then exit 1; fi
[ "$(cat note)" = 'abc!' ]
[ "$(/rb/dc -e '2 100 ^ p')" = 1267650600228229401496703205376 ]
[ "$(printf '5k 7 2 / p\n' | /rb/dc)" = 3.50000 ]
[ "$(/rb/dc -e '[2*]sa 21 la xp')" = 42 ]
[ "$(/rb/dc -e '16i FF 1 + p')" = 256 ]
[ "$(/rb/dc -e '16o 255 p')" = FF ]
if /rb/dc -e '1 0 / p'; then exit 1; fi
echo CONSOLE_PASS
