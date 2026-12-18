"""Bind locale selection and UTF-8 cell sizes to the checked core graphs."""
import re
from compose import require
from launch_path import group, project, verify
from values import bodies, instructions


def extract(code):
    u,s,l = code['utf8'],code['scan'],code['locale']
    def number(row):
        return re.search(r'const (\d+)_[iu]',row)[1]
    def mask(pc,byte):
        tag = re.search(r'\[(\d+): bb',u[pc][-1])[1]
        return f'{byte} &&& {number(u[pc][-2])} = {tag}'
    def comparison(row,*,reversed=False):
        op = re.search(r'= (Lt|Le)\(',row)[1]
        # For the decoder the rejected arm is 'available < required'.
        return '≤' if (op=='Le') != reversed else '<'
    enough = comparison(u[16][2],reversed=True)
    branches = []
    for pc,chars in ((9,'b'),(11,'bc'),(13,'bcd')):
        seed,_,length,minimum,_ = u[pc]
        n = number(length)
        value = f'(a &&& {number(seed)})'
        conditions = [f'{n} {enough} n']
        for byte in chars:
            conditions.append('cont '+byte)
            value = f'(step {value} {byte})'
        conditions.append(f'scalar {number(minimum)} {value}')
        branches.append(f'if {mask(pc-1,"a")} then (if {" ∧ ".join(conditions)} then {n} else invalid) else')
    def string(row):
        return re.search(r'const b("[^"]+")',row)[1]
    return dict(
        variables=','.join(string(code['current'][i][0]) for i in range(3)),
        patterns=','.join(string(l[i][0]) for i in (12,15)),
        picked=project(code['nonempty'],{0:'present',3:'empty'},{},0,{1:'false',5:'true'}),
        locale=project(l,{3:'present',6:'c',9:'posix',13:'hyphen',16:'compact'},{},3,
                       {4:'false',11:'false',18:'true',19:'false'}),
        outer=comparison(code['asciiContains'][5][1]),inner=comparison(code['asciiContains'][7][1]),
        decode=project(s,{9:('utf',1,0)},{},9,{11:'true',12:'false'}),
        minimum=comparison(u[24][1],reversed=True),
        ascii=number(s[1][1]),single=number(s[8][0]),other=number(s[12][0]),
        invalid=number(s[14][0]),cont=mask(21,'b'),shift=number(u[23][0]),
        payload=number(u[23][1]),branches='\n  '.join(branches))


def validate(arch,files,out):
    names = {'utf8','scan','locale','nonempty','asciiContains'}
    code,_ = group(files,None,'CoreTools',len(names),__name__,names.__contains__)
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    helpers = [instructions(b) for _,sig,b in bodies(core.read_text())
               if sig.startswith(('fn detect_locale::{closure','fn decode_utf8_char::{closure'))]
    require(sum('non_empty(move _2)' in body[0][-1] for body in helpers),2)
    require(sum('_0 = (copy _2, move _3);' in body[0] for body in helpers),1)
    code['current'], = [instructions(b) for p in files if p.name.startswith('rustbox_primitives-')
                        for _,sig,b in bodies(p.read_text()) if sig.startswith('fn current_locale(')]
    env = code['current']
    for i in range(3):
        require(env[i][0].startswith(f'_{3+2*i} = const b"'),True)
        require(env[i][1].startswith(f'_{2+2*i} = rustbox_sys::primitives::Sys::env_var(') and f'move _{3+2*i})' in env[i][1],True)
        require(env[i+3][0],f'_{9+2*i} = &_{2+2*i};')
        require(f'_{8+2*i} = ' in env[i+3][1] and f'::as_deref(move _{9+2*i})' in env[i+3][1],True)
    require(env[6][0].startswith('_0 = detect_locale(move _8, move _10, move _12)'),True)
    changes = [
        ('current',(0,0),'LC_ALL','LANG','variables = ["LC_ALL","LC_CTYPE","LANG"]'),
        ('nonempty',3,'0: bb5','0: bb4','picked true false = true'),
        ('locale',13,'0: bb15','0: bb14','locale true false false false false = false'),
        ('locale',(15,0),'utf8','utf','patterns = ["utf-8","utf8"]'),
        ('asciiContains',(5,1),'Le','Lt','window 3 7 4 = true'),
        ('asciiContains',(7,1),'Lt','Le','inside 4 4 = false'),
        ('scan',9,'1: bb11','1: bb12','scan true 2 194 128 0 0 = 2'),
        ('utf8',(16,2),'Lt','Le','scan true 3 224 160 128 0 = 3'),
        ('utf8',(24,1),'Lt','Le','scan true 2 194 128 0 0 = 2'),
        ('scan',(8,0),'1_usize','2_usize','scan true 1 65 0 0 0 = 1'),
        ('scan',(12,0),'len: const 1','len: const 2','scan false 2 194 128 0 0 = 1'),
        ('scan',(14,0),'len: const 1','len: const 2','scan true 1 255 0 0 0 = 1'),
        ('utf8',(9,3),'128_u32','0_u32','scan true 2 192 128 0 0 = 1'),
        ('utf8',(11,3),'2048_u32','0_u32','scan true 3 224 128 128 0 = 1'),
        ('utf8',(13,3),'65536_u32','0_u32','scan true 4 240 128 128 128 = 1'),
        ('utf8',(13,0),'7_u8','3_u8','scan true 4 244 143 191 191 = 4'),
        ('utf8',(13,2),'4_usize','3_usize','scan true 3 240 144 128 128 = 1'),
        ('utf8',21,'128:','192:','scan true 2 194 128 0 0 = 2'),
        ('utf8',(23,0),'6_i32','5_i32','scan true 2 194 128 0 0 = 2'),
        ('utf8',(23,1),'63_u8','31_u8','scan true 3 224 160 128 0 = 3')]
    verify(arch,out,'CellPath',code,{},extract,'masks',changes)
