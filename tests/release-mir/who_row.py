"""Column widths, report branches and final space removal from Who::row."""
import re
from compose import require
from launch_path import group,project,verify
from values import instructions


def settings(c):
    w = c['who']
    def option(pc):
        n, = re.findall(r'const \((\d+)_u8,\)',w[pc][-1])
        return f'flags.contains {n}'
    def choices(name):
        keys, = re.findall(r'const b"([a-z ]+)"',c[name][0][0])
        return str(list(keys.encode()))
    require(w[31][0],'_29 = Not(move _30);')
    require(w[57][0],'_35 = Who { state: move _36, idle: move _40, short: move _45, exit: move _49 };')
    require([w[pc][0] for pc in (35,39,49,50,54)],
            ['_36 = const true;','_40 = const true;','_45 = const false;','_45 = const true;','_49 = const true;'])
    return dict(selectors=choices('selector'),idles=choices('needsIdle'),all=option(27),
                state=project(w,{31:'all flags',33:option(32)},{},31,{35:'true',36:option(36)}),
                idle=project(w,{38:'all flags'},{},38,{39:'true',42:'flags.any idleKey'}),
                short=project(w,{44:'all flags',46:option(45),48:'defaults flags'},{},44,
                              {49:'false',50:'true',51:option(51)}),
                exit=project(w,{53:'all flags'},{},53,{54:'true',55:option(55)}))


def extract(c):
    r = c['row']
    def byte(line):
        n, = re.findall(r'const (\d+)_u8',line)
        return n
    labels = {}
    for pc in (1,6,8,12,24):
        (arg,width), = re.findall(r' = col\(move _\d+, move _(\d+), const (\d+)_usize\)',r[pc][-1])
        labels[pc] = (f'column {arg} {width}',)
    for pc in (5,7,11,15,21,25,30):
        labels[pc] = ('byte '+byte(r[pc][-1]),)
    labels[3] = ('byte '+byte(r[3][1]),'state')
    width, = re.findall(r'saturating_sub\(const (\d+)_usize, move _41\)',r[17][-1])
    require(r[17][0],'_41 = PtrMetadata(copy _7);')
    require('move _7)' in r[19][-1] and 'move _9)' in r[31][-1],True)
    labels[19] = (f'pid {width} '+byte(r[18][-1]),)
    labels[31] = 'exit'
    require('is_empty(copy _10)' in r[22][-1] and 'to_vec(move _10)' in r[26][-1],True)
    close, = re.findall(r'const b"(.)"',r[27][0])
    labels[28] = ('host',f'byte {ord(close)}')
    require('::pop(' in r[38][-1] and r[39]==['goto -> bb34;'],True)
    require('::last(' in r[35][-1] and 'Who::row::promoted[0]' in r[36][-1],True)
    pad = byte(c['space'][0][0])
    return dict(**settings(c),layout=project(r,{2:'mark',9:'idle',10:'short',14:'short',23:'empty',29:'exit'},
                               labels,0,{34:'[.trim]'}),
                pop=project(r,{37:f'last = some {pad}'},{},34,{39:'true',43:'false'}),
                pad=byte(c['col'][3][-1]))


def validate(arch,inputs,out,who):
    code,hits = group(inputs,arch,'ConsoleTools',1,__name__,{'row'}.__contains__)
    col,more = group(inputs,None,'WhoRow',4,__name__)
    body, = re.findall(r'^const sessions::<impl [^\n]+>::row::promoted\[0\]: [^\n]+ = \{\n(.*?)^}',
                       inputs[0].read_text(),re.M|re.S)
    space = instructions(body)
    require(space[0][1:],['_3 = &_4;','_2 = &(*_3);','_1 = core::option::Option::<&u8>::Some(move _2);',
                          '_0 = &_1;','return;'])
    verify(arch,out,'WhoRow',code|col|dict(space=space,who=who),hits|more,extract,'row',changes)


plain = 'layout false false true false true = [.column 2 8,.byte 32,.column 4 12,.byte 32,.column 5 12,.byte 32,.column 8 8,.trim]'
long = ('layout true true false true true = [.column 2 8,.byte 32,.state,.byte 32,.column 4 12,.byte 32,'
        '.column 5 12,.byte 32,.column 6 6,.byte 32,.pid 10 32,.byte 32,.column 8 8,.byte 32,.exit,.trim]')
remote = 'layout false false true false false = [.column 2 8,.byte 32,.column 4 12,.byte 32,.column 5 12,.byte 32,.byte 40,.host,.byte 41]'
changes = (
    ('selector',(0,0),'lprtu','lprtx','defaults [117] = false'),
    ('needsIdle',(0,0),'dlru','dlrx','showIdle [117] = true'),
    ('who',27,'97_u8','65_u8','all [97] = true'),
    ('who',32,'84_u8','116_u8','showState [84] = true'),
    ('who',36,'119_u8','87_u8','showState [119] = true'),
    ('who',38,'bb39','bb40','showIdle [97] = true'),
    ('who',44,'bb49','bb45','isShort [97,115] = false'),
    ('who',46,'bb47','bb48','isShort [100,115] = false'),
    ('who',48,'bb50','bb51','isShort [] = true'),
    ('who',51,'115_u8','83_u8','isShort [117,115] = true'),
    ('who',55,'100_u8','68_u8','showExit [100] = true'),
    ('col',3,'32_u8','9_u8','column [65] 2 = [65,32]'),
    ('space',(0,0),'32_u8','9_u8','pop (some 32) = true'),
    ('row',37,'bb38','bb40','pop (some 32) = true'),
    ('row',37,'bb40','bb38','pop none = false'),
    ('row',2,'bb3','bb5',long),
    ('row',9,'bb10','bb14',long),
    ('row',10,'bb11','bb14',long),
    ('row',14,'bb21','bb15',plain),
    ('row',23,'bb25','bb24',remote),
    ('row',29,'bb30','bb33',long),
    ('row',(27,0),'b")"','b"]"',remote),
    ('row',25,'40_u8','91_u8',remote),
    ('row',18,'32_u8','48_u8',long),
    *(('row',pc,f'{n}_usize','0_usize',long) for pc,n in ((1,8),(6,12),(8,12),(12,6),(17,10),(24,8))))
