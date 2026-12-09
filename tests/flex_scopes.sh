#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Compile and run a scanner with overlapping exclusive start conditions.
set -eu
binary=$(realpath "${1:?Rustbox Linux executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
sed 's/^<A>{$/&   /' >scope.l <<'LEX'
%option main noyywrap nodefault
%x A B
%%
<A>{
}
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
"$binary" flex -w -o scanner.c scope.l 2>warnings
test ! -s warnings
cc scanner.c -o scanner
printf 'axyz!bxyz!xyz}\n' | ./scanner >out
printf 'xyzxy-----\n' >expected
cmp expected out
