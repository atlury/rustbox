"""One validated sane setting, from the emitted option tables to the terminal update."""
import re
from compose import require
from launch_path import group, project, verify
from values import bodies, instructions


def table(text,name,count):
    source = text.split('\nconst '+name+':')[1].split('\n}',1)[0]
    require('const ports::stty::'+name+'::promoted[0];' in source,True)
    body = text.split('\nconst '+name+'::promoted[0]:')[1].split('\n}',1)[0]
    rows = re.findall(r'(_\d+) = \(const (.+?)\);',body)
    require(len(rows),count)
    require('_1 = ['+', '.join('move '+k for k,_ in rows)+'];' in body and '_0 = &_1;' in body,True)
    return [[row] for _,row in rows]


def extract(c):
    t,s = c['termios'],c['stty']
    require('const "sane"' in t[73][-1] and 'otherwise: bb74' in t[75][-1],True)
    require('stty::CC)' in t[74][-1] and 'stty::MODES)' in t[123][-1],True)
    require('Ok(core::option::Option::<bool>::None)' in t[136][0],True)
    speed = c['termState']
    require('::raw_state(' in speed[0][-1] and '::from_residual(' in speed[5][-1],True)
    require('0: bb7, otherwise: bb8' in speed[4][-1] and 'BitOr(' in speed[7][3],True)
    inputMask, = re.findall(r'const (\d+)_u32',speed[4][-2])
    baud,shift = re.findall(r'const (\d+)_[ui]32',' '.join(speed[7]))
    controls = {}
    for row, in c['cc']:
        _,i,v = row.split(', const ')
        controls[int(i.split('_')[0])] = int(v.split('_')[0])
    for assignment in t[123][:2]:
        i,v = re.search(r'\[(\d+) of \d+\] = const (\d+)_u8;',assignment).groups()
        controls[int(i)] = int(v)
    require(set(controls),set(range(17)))

    # The matched loop clears the mask before a positive setting and
    # clears both mask and value for a negative setting. Zero is a no-op.
    def value(v):
        if v.startswith('ports::stty::'):
            return c['bits'][v.split('::')[-1]]
        return int(v.removesuffix('_u32'))
    flags = ['x']*4
    for row, in c['modes']:
        _,group,bits,mask,_,action,_ = row.split(', const ')
        field = c['fields'][int(group.removesuffix('_u8'))]
        v,m = value(bits),value(mask)
        if action=='1_i8':
            flags[field] = f'(({flags[field]} &&& ~~~{m}) ||| {v})'
        elif action=='-1_i8':
            flags[field] = f'({flags[field]} &&& ~~~({m} ||| {v}))'
        else:
            require(action,'0_i8')

    # Unroll the one-element setting loop. The input is neither a saved
    # state, a two-argument setting, a display request nor a drain switch.
    require('Terminal::open(' in s[149][-1] and 'Terminal::state(' in s[153][-1],True)
    require('_293 = const true;' in s[197] and '_183 = const true;' in s[287],True)
    require('apply_termios_noarg(' in s[283][-1] and 'const 1_usize' in s[292][0],True)
    require('Terminal::set(move _307, move _293, move _308)' in s[307][-1],True)
    require('_0 = const 0_i32;' in s[324],True)
    finish = project(s,{199:0,295:0,298:0,306:1,308:'failed',317:1},
                     {307:'update',309:'error',324:'ok'},198)
    setting = project(s,{199:1,202:0,207:0,261:0,276:0,284:0,285:0},
                      {283:'sane',287:'mark',292:'next'},199,{198:finish})
    route = project(s,{150:'denied',155:'lost',159:0,166:0,182:0,188:0,190:0},
                    {149:'openTTY',152:'error',153:'read',156:'error'},149,{198:setting})
    return dict(route=route,mask=inputMask,baud=baud,shift=shift,cc=str([controls[i] for i in range(17)]),
                **dict(zip(('input','output','control','localFlags'),flags)))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn stty::run(' in p.read_text()]
    c,hits = group([port],arch,'Utilities',2,__name__,{'stty','termios'}.__contains__)
    speed,extra = group(files,arch,'Platform',1,__name__,lambda k:k=='termState')
    c.update(speed)
    hits.update(extra)
    text = port.read_text()
    section = text.split('\nconst CBAUD_MASK:')[1].split('\nconst MODES:')[0]
    c['bits'] = {k:int(v) for k,v in re.findall(r'const (\w+): u32 = const (\d+)_u32;',section)}
    c['cc'],c['modes'] = table(text,'CC',15),table(text,'MODES',72)
    selector, = [instructions(b) for _,sig,b in bodies(text) if sig.startswith('fn flag_mut(')]
    require(selector[0][-1],'switchInt(copy _2) -> [0: bb4, 1: bb3, 2: bb2, otherwise: bb1];')
    c['fields'] = [int(re.fullmatch(r'_0 = &mut \(\(\*_1\)\.(\d): u32\);',selector[i][0])[1])
                   for i in (4,3,2,1)]
    verify(arch,out,'SanePath',c,hits,extract,'stty',changes)


changes = (
    ('termState',(7,2),'16_i32','15_i32','speed 15 = 983055'),
    ('termState',(4,2),'269418496','0','speed 65551 = 65551'),
    ('stty',150,'bb152','bb153','run true false false = [.openTTY,.error]'),
    ('stty',155,'bb156','bb157','run false true false = [.openTTY,.read,.error]'),
    ('stty',306,'bb307','bb312','run false false false = [.openTTY,.read,.sane,.mark,.next,.update,.ok]'),
    ('stty',308,'bb309','bb311','run false false true = [.openTTY,.read,.sane,.mark,.next,.update,.error]'),
    ('cc',0,'3_u8','4_u8','cc.head? = some 3'),
    ('termios',(123,1),'1_u8','0_u8','cc[6]? = some 1'),
    ('modes',10,'1_i8','0_i8','control 0 = 128'),
    ('modes',23,'-1_i8','0_i8','input 4096 = 8450'),
    ('modes',30,'-1_i8','0_i8','output 2 = 5'),
    ('modes',56,'1_i8','0_i8','localFlags 0 = 35387'))
