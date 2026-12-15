"""Independent checks for disagreements in the archive. Never edit or rescore its assertions."""
from pathlib import Path
import os, re, shutil, subprocess, sys, tempfile

if not __debug__:
    sys.exit('assertions required')
stage = Path(sys.argv[1]).resolve()
cases = []


def run(app, *args, data=b'', ref=False, posix=False, status=0):
    tool = 'gawk' if ref and app == 'awk' else app
    exe = Path(shutil.which(tool, path='/usr/bin:/bin')) if ref else stage / tool
    if ref:
        assert not exe.samefile(stage / app)
    env = dict(LC_ALL='C', PATH='/usr/bin:/bin' if ref else str(stage))
    if posix:
        env['POSIXLY_CORRECT'] = '1'
    p = subprocess.run([exe, *args], input=data, capture_output=True, timeout=5, env=env)
    assert p.returncode == status, (exe, args, p.returncode, p.stderr)
    if status:
        assert p.stderr and not p.stdout
    return p.stdout, p.stderr


def both(app, *args, **kw):
    ref, got = [run(app, *args, ref=r, **kw) for r in (True, False)]
    assert got[0] == ref[0], (args, got, ref)
    return got[0]


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    Path('script').write_text('s/hello/world/')
    # Exercise both the archived unterminated bytes and a complete text line.
    for name, source, *args in [
        ('basic_substitute', 'hello there', 's/hello/world/'),
        ('global_substitute', 'aaa', 's/a/b/g'),
        ('multiple_expr', 'abc', '-e', 's/a/b/', '-e', 's/c/d/'),
        ('script_file', 'hello', '-f', 'script'),
        ('address_range', 'x\nx\nx\nx', '2,3s/x/y/'),
        ('line_address', 'old\nold\nold', '2s/old/new/'),
        ('last_line', 'x\nx\nx', '$s/x/y/'),
        ('regex_address', 'hello world\ngoodbye world', '/^hello/s/world/there/'),
        ('alternate_delimiter', '/path/to/file', 's|/path/to|/new/path|'),
        ('backreference', 'hello world', r's/\(hello\)/[\1]/'),
        ('ampersand', 'hello', 's/hello/[&]/'),
        ('transform', 'aabbcc', 'y/abc/xyz/'),
        ('branch_loop', 'aaaa', ':a;s/aa/a/;ta'),
        ('next_append', 'a\nb', r'N;s/\n/ /'),
        ('interval', 'aaaa', '-E', 's/a{2,3}/X/'),
        ('ere_alternation', 'cat and dog', '-E', 's/cat|dog/pet/g'),
        ('subst_nth', 'foo boo', 's/o/0/2'),
        ('subst_icase', 'HELLO world', 's/hello/hi/I'),
        ('brace_group', 'foo\nbar', '/foo/{s/foo/XXX/;s/o/Y/}'),
        ('zero_range', 'a\nb\nc', '0,/b/d'),
    ]:
        data = source.encode()
        assert both('sed', *args, data=data+b'\n') == both('sed', *args, data=data)+b'\n'
        cases.append('posix_sed_'+name)
    path = Path('input')
    for end in (b'', b'\n'):
        path.write_bytes(b'hello world'+end)
        assert both('sed', 's/hello/goodbye/', path) == b'goodbye world'+end
        for suffix in ('', '.bak'):
            for ref in (True, False):
                path.write_bytes(b'hello'+end)
                run('sed', '-i'+suffix, 's/hello/world/', path, ref=ref)
                assert path.read_bytes() == b'world'+end
                if suffix:
                    backup = path.with_suffix(suffix)
                    assert backup.read_bytes() == b'hello'+end
                    backup.unlink()
    cases += ['posix_sed_'+s for s in ('from_file', 'inplace', 'inplace_backup')]
    assert both('sed', '-n', r"/^\(callnum=\)[ \t]*\(.*\)/s//\1'\2'/p",
                data=b'callnum= 92\ncallnum=SYS_ify (foo)\n') == b"callnum='92'\ncallnum='SYS_ify (foo)'\n"
    assert both('sed', '-n', '1!G;h;$p', data=b'a\nb\nc') == b'c\nb\na\n'
    assert re.fullmatch(rb'rustbox sed \(sedes \d+\.\d+\.\d+\)\n', run('sed', '--version')[0])
    cases += ['posix_sed_empty_regex_reuses_address_regex', 'posix_sed_hold_reverse',
              'sed_version_reports_compatibility_level']

    assert both('awk', r'{gsub(/a/,"\&"); print}', data=b'banana') == b'banana\n'
    assert both('awk', r'{gsub(/a/,"\\&"); print}', data=b'banana') == b'b&n&n&\n'
    path.write_bytes(b'alpha one\nbeta two\n')
    args = ['-v', 'file=input', 'BEGIN {while (getline < file) print $1; print getline < file; close(file); print getline < file, $2}']
    assert run('awk', '--input', path, *args)[0] == run('awk', *args, ref=True)[0] == b'alpha\nbeta\n0\n1 one\n'
    assert run('awk', *args[:-1], 'BEGIN { print (getline < file) }')[0] == b'-1\n'
    cases += ['posix_awk_gsub_literal_ampersand', 'posix_awk_getline_from_file']
    assert len(set(cases)) == 28
    for case in cases:
        print('CONTRACT', case)

    assert both('awk', 'BEGIN {print system("true"), system("false")}', posix=True) == b'0 256\n'
    assert both('awk', 'BEGIN {c="echo hello world";print (c|getline x),x;print (c|getline x);print close(c);print (c|getline x),x}',
                posix=True) == b'1 hello world\n0\n0\n1 hello world\n'
    for cmd in ['date', 'echo one; echo two', 'echo hi > out']:
        for expr in ['system(c)', 'c | getline v']:
            run('awk', '-v', 'c='+cmd, 'BEGIN {'+expr+'}', posix=True, status=2)
    assert not Path('out').exists()
    for ref in (True, False):
        out, err = run('bc', '-l', data=b'j(1);3\n4\nj(1,2,3)\n5\nquit\n', ref=ref)
        assert out == b'4\n5\n' and err.count(b'Parameter number mismatch') == 2
    print('CONTRACTS OK')
