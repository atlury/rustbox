"""Project the original operand and the file type through both removal decisions."""
import re
from launch_path import group, project, verify


def extract(code):
    stat, unlink = code['rmStat'],code['unlink']

    def number(block,pattern):
        value, = re.findall(pattern,' '.join(block))
        return value

    # The complete FileBindings graphs fix _3 to the original byte slice,
    # _23 to the stat reply and _4 (unlink) to the directory request bit.
    def suffix(g,check,last):
        n = number(g[check],r'Ge\(copy _\d+, const (\d+)_usize\)')
        b = number(g[last],r'Eq\(copy _\d+, const (\d+)_u8\)')
        return {check:f'len ≥ {n}',last:f'byte = {b}'}

    directory = int(number(stat[22],r'\[(\d+): bb'))
    mask = number(stat[22],r'BitAnd\(move _28, const (\d+)_u32\)')
    wrong = number(stat[23],r'Err\(const (\d+)_i32\)')
    denied = number(unlink[10],r'Err\((\d+)_i32\)')
    def flags(pc):
        return '.call '+number(unlink[pc],r'_17 = const (\d+)_i32')
    lookup = project(stat,{**suffix(stat,19,21),22:(f'mode &&& {mask} = {directory}',directory,0)},
                     {},19,{23:wrong,25:'0'})
    request = project(unlink,{4:'dir',**suffix(unlink,7,9)}, {},4,
                      {10:'.reject '+denied,22:flags(22),25:flags(25)})
    return dict(lookup=lookup,request=request)


def validate(arch,files,out):
    c,hits = group(files,arch,'FileBindings',2,__name__,{'rmStat','unlink'}.__contains__)
    verify(arch,out,'RemovalPath',c,hits,extract,'rmStat',(
        ('rmStat',21,'otherwise: bb22','otherwise: bb25','lookup 1 47 32768 = 20'),
        ('rmStat',(22,1),'61440_u32','0_u32','lookup 2 47 16877 = 0'),
        ('rmStat',22,'16384:','32768:','lookup 1 47 32768 = 20'),
        ('unlink',9,'otherwise: bb10','otherwise: bb23','request 1 47 false = .reject 21'),
        ('unlink',(10,0),'21_i32','20_i32','request 1 47 false = .reject 21'),
        ('unlink',(22,0),'512_i32','0_i32','request 1 47 true = .call 512'),
        ('unlink',(25,0),'0_i32','512_i32','request 1 97 false = .call 0'),
    ))
