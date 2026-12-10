#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Compile and run a scanner with overlapping start conditions and literal hyphens.
set -eu
binary=$(realpath "${1:?Rustbox Linux executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
sed 's/^<A>{$/&   /' >scope.l <<'LEX'
%option main noyywrap nodefault
%x A B U I
%%
<A>{
}
<INITIAL>!    BEGIN(I);
<I>(?i:[^a-z]) putchar('n');
<I>(?i:[a-z])  putchar('l');
<INITIAL>@    BEGIN(U);
<U>[\000\nA]   ECHO;
<INITIAL>^arch:[a-zA-Z][a-zA-Z0-9:\-_]*$   ECHO;
    a         BEGIN(A);
    %{
    enum { reset = 0 };
    %}
    b         BEGIN(B);
<A,B>!        BEGIN(reset);
<A>{
    <B>{ /* combine A and B */
        x     ECHO;
    } /* end of the nested block */
    <B>y      ECHO;
    <A>q      ECHO;
    z         ECHO;
} /* end of A */
<*>.          putchar('-');
<*>\n         ECHO;
%%
LEX
"$binary" flex -o scanner.c scope.l 2>warnings
grep -q '^scope.l:[0-9]*: warning, <A> specified twice$' warnings
printf '\nSTALE_SCANNER_TRAILER\n' >>scanner.c
"$binary" flex -w -o scanner.c scope.l 2>warnings
test ! -s warnings
cc scanner.c -o scanner
printf 'arch:i386:x86-64\naxyz!bxyz!xyz}\n@A\000\nz' | ./scanner >out
printf 'arch:i386:x86-64\nxyzxy-----\nA\000\n-' >expected
cmp expected out
printf '!aZ1_' | ./scanner >out
printf 'llnn' >expected
cmp expected out
cat >range.l <<'LEX'
%%
[A-c]    ECHO;
[z-a]    ECHO;
%%
LEX
if "$binary" flex -it range.l >/dev/null 2>warnings; then
    exit 1
fi
cat >expected <<'WARN'
range.l:2: warning, the character range [A-c] is ambiguous in a case-insensitive scanner
range.l:3: negative range in character class
WARN
cmp expected warnings
mkdir lex.backup
if "$binary" flex -bw -o scanner.c scope.l 2>warnings; then
    exit 1
fi
grep -q 'could not create backing-up info file lex.backup' warnings
