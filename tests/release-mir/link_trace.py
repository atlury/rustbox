"""Project link and unlink on the ordinary operand path, including failed requests."""
import re
from compose import require
from launch_path import group, project, verify


def extract(code):
    traces = {}
    for name,g in code.items():
        tests = {3:"parseError",11:0,23:"n = 0"}
        labels = {}
        for pc,block in enumerate(g):
            for op in block:
                if ' = emit_stderr(' in op:
                    labels[pc] = 'diagnose'
                if m := re.fullmatch(r'_0 = const ([01])_i32;',op):
                    labels[pc] = 'failed' if int(m[1]) else 'ok'
                if '::linkat_follow(' in op or '::rm_unlink(' in op:
                    labels[pc] = 'follow' if 'const true)' in op else 'request'
        if name=='link':
            tests.update({30:'n = 1',48:'setupError',54:'denied',61:'ioError'})
            limit = 38
            require('copy _54, copy _57,' in g[60][-1],True)
        else:
            tests.update({39:'denied',44:'ioError'})
            limit = 30
            require('const -100_i32, copy _46,' in g[43][-1],True)
        bound, = re.findall(r'Gt\(move _\d+, const (\d+)_usize\)',g[limit][0])
        tests[limit] = f'n > {bound}'
        traces[name] = project(g,tests,labels)
    return traces


def validate(arch,files,out):
    paths = [p for p in files if p.name.startswith('rustbox_primitives-')
             and 'fn unlink::run(' in p.read_text()]
    c,hits = group(paths,arch,'Listings',1,__name__,lambda n:n=='link')
    u,other = group(paths,arch,'Utilities',1,__name__,lambda n:n=='unlink')
    c.update(u)
    hits.update(other)
    verify(arch,out,'LinkTrace',c,hits,extract,'link',(
        ('link',(38,0),'2_usize','3_usize','make 3 false false false false = reject'),
        ('link',54,'bb55','bb59','make 2 false false true false = reject'),
        ('link',60,'const false','const true','make 2 false false false false = [.request,.ok]'),
        ('link',61,'bb62','bb77','make 2 false false false true = .request :: reject'),
        ('unlink',(30,0),'1_usize','2_usize','remove 2 false false false = reject'),
        ('unlink',39,'bb40','bb43','remove 1 false true false = reject'),
        ('unlink',43,'const false','const true','remove 1 false false false = [.request,.ok]'),
        ('unlink',44,'bb45','bb57','remove 1 false false true = .request :: reject'),
    ))
