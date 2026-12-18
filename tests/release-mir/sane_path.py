"""Validated terminal settings and window queries through the release update paths."""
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


def edits(t,pc):
    # Follow each literal comparison to its true arm. Account for every
    # assignment in the arm, including the field read by a masked update.
    token,branch = re.search(r'const "([^"]+)"\) -> \[return: bb(\d+)',t[pc][-1]).groups()
    target = int(re.search(r'otherwise: bb(\d+)',t[int(branch)][-1])[1])
    block = t[target]
    require(block[-1],'goto -> bb130;')
    result = []
    # A compound mask uses a straight line of move-only temporaries.
    field = r'\(\(\*_1\)\.(\d): u32\)'
    pending = None
    for stmt in block[:-1]:
        load = re.fullmatch(r'(_\d+) = copy '+field+';',stmt)
        if load:
            require(pending,None)
            pending,source = load.groups()
            continue
        if pending is None:
            key = re.fullmatch(r'\(\(\*_1\)\.5: \[u8; 32\]\)\[(\d+) of \d+\] = const (\d+)_u8;',stmt)
            if key:
                result.append(f'.cc {key[1]} {key[2]}')
                continue
            source = re.search(r'copy '+field,stmt)[1]
            operand = 'copy ((*_1).'+source+': u32)'
        else:
            operand = 'move '+pending
        target,op,value = re.fullmatch(r'(.+) = Bit(And|Or)\('+re.escape(operand)+r', const (\d+)_u32\);',stmt).groups()
        pending = target if re.fullmatch(r'_\d+',target) else None
        if pending is None:
            require(target,'((*_1).'+source+': u32)')
        result.append(f'.bit{op} {source} {value}')
    require(pending,None)
    return '("'+token+'", ['+', '.join(result)+'])'


def rates(c):
    rate = c['rate']
    require(rate[0][0],'_2 = const ports::stty::BAUD;')
    operands = [re.sub(r'const \d+_', 'const N_', stmt) for stmt in rate[0][1:4]]
    require(operands,['_5 = BitAnd(copy _1, const N_u32);','_7 = Shr(copy _1, const N_i32);',
                      '_6 = BitAnd(move _7, const N_u32);'])
    require(rate[0][4:7],['_4 = BitOr(move _5, move _6);','_3 = move _4 as usize (IntToInt);',
                          '_8 = Lt(copy _3, const 32_usize);'])
    require(rate[1],['_0 = copy _2[_3];','return;'])
    low,shift,high = re.findall(r'const (\d+)_[ui]32',' '.join(rate[0][1:4]))
    f = c['speed']
    require('baud_rate(copy _1)' in f[0][-1] and 'baud_rate(move _7)' in f[1][-1],True)
    require('_8 = Ne(copy _6, copy _5);' in f[3],True)
    offset, = re.findall(r'const (\d+)_i32',f[1][0])
    fields = project(f,{2:'nonzero',3:'different',5:0,6:0},{7:'outRate',9:'inRate outRate'})
    return dict(low=low,offset=offset,rateShift=shift,high=high,fields=fields,table=c['baudRates'][0][0])


def extract(c):
    t,s = c['termios'],c['stty']
    require('const "sane"' in t[73][-1] and 'otherwise: bb74' in t[75][-1],True)
    require('stty::CC)' in t[74][-1] and 'stty::MODES)' in t[117][-1],True)
    require('Ok(core::option::Option::<bool>::None)' in t[130][0],True)
    speed = c['termState']
    require('::raw_state(' in speed[0][-1] and '::from_residual(' in speed[5][-1],True)
    require('0: bb7, otherwise: bb8' in speed[4][-1] and 'BitOr(' in speed[7][3],True)
    inputMask, = re.findall(r'const (\d+)_u32',speed[4][-2])
    baud,shift = re.findall(r'const (\d+)_[ui]32',' '.join(speed[7]))
    controls = {}
    for row, in c['cc']:
        _,i,v = row.split(', const ')
        controls[int(i.split('_')[0])] = int(v.split('_')[0])
    for assignment in t[117][:2]:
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
    require('_269 = const true;' in s[178] and '_154 = const true;' in s[271],True)
    require('apply_termios_noarg(' in s[267][-1] and 'const 1_usize' in s[276][0],True)
    require('Terminal::set(move _283, move _269, move _284)' in s[291][-1],True)
    require('_0 = const 0_i32;' in s[306],True)
    finish = project(s,{180:0,279:0,282:0,290:1,292:'failed',299:1},
                     {291:'update',293:'error',306:'ok'},179)
    setting = project(s,{180:1,183:0,188:0,242:0,260:0,268:0,269:0},
                      {267:'apply',271:'mark',276:'next'},180,{179:finish})
    route = project(s,{150:'denied',155:'lost',159:0,164:0,166:0},
                    {149:'openTTY',152:'error',153:'read',156:'error'},149,{179:setting})
    # Every literal comparison between the drain and sane arms.
    comparisons = [i for i in range(28,73) if '<str as PartialEq>::eq(' in t[i][-1]]
    combinations = '['+', '.join(edits(t,i) for i in comparisons)+']'

    # Window queries use the same pending dimensions as resize. Project
    # failures up to return, and a successful size token to the next setting.
    require(all('Terminal::size(' in s[i][-1] for i in (168,243)),True)
    require('Terminal::resize(' in s[284][-1] and 'write_stdout_checked(' in s[302][-1],True)
    require(all('as Err' in s[i][0] and '_0 = ' in s[i][-1] for i in (170,245,286,293)),True)
    sources = {s[i][0].split()[0]:label for i,label in ((213,'rows'),(215,'cols'))}
    def dimension(i):
        pending = sources[s[i][-2].split()[-1].rstrip(';')]
        fallback = re.search(r'::unwrap_or\(move _\d+, move (_\d+)\)',s[i][-1])[1]
        return pending+' '+{'_298':'height','_299':'width'}[fallback]
    query = project(s,{242:1,244:'failed'},{243:'window',245:'error',246:dimension(246),
                    248:dimension(248),256:'append'},241,{276:'[.next]'})
    display = project(s,{167:1,169:'failed'},{168:'window',170:'error'},167,{175:'[.describe]'})
    commit = project(s,{279:1,285:'resizeErr',290:1,292:'modeErr',299:0,303:'writeErr'},
                     {284:'resize',286:'error',291:'update',293:'error',302:'send',304:'error',306:'ok'},279)
    require('speed_text(move _263, const false)' in s[261][-1],True)
    done = project(s,{180:0,279:0,282:0,290:0,292:0,299:0,303:'writeErr'},
                   {284:'resize',291:'update',302:'send',304:'error',306:'ok'},179)
    token = project(s,{180:1,183:0,188:0,242:'size',244:'windowErr',260:1},
                    {243:'window',245:'error',256:'append',261:'rates',264:'append',276:'next'},180,{179:done})
    observe = project(s,{150:'denied',155:'lost',159:0,164:0,166:0},
                      {149:'openTTY',152:'error',153:'read',156:'error'},149,{179:token})
    return dict(**rates(c),observe=observe,combinations=combinations,query=query,display=display,commit=commit,
                route=route,mask=inputMask,baud=baud,shift=shift,cc=str([controls[i] for i in range(17)]),
                **dict(zip(('input','output','control','localFlags'),flags)))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn stty::run(' in p.read_text()]
    c,hits = group([port],arch,'Utilities',3,__name__,{'stty','termios','speed'}.__contains__)
    speed,extra = group(files,arch,'Platform',1,__name__,lambda k:k=='termState')
    c.update(speed)
    hits.update(extra)
    text = port.read_text()
    for i,name in ((3,'speed'),(4,'size')):
        literal = text.split(f'\nconst stty::run::promoted[{i}]:')[1].split('\n}',1)[0]
        require(f'_1 = const "{name}";' in literal,True)
    c['rate'], = [instructions(b) for _,sig,b in bodies(text) if sig.startswith('fn baud_rate(')]
    data = text.split('\nconst BAUD:')[1].split('\n}',1)[0]
    values, = re.findall(r'_0 = \[(.+?)\];',data)
    c['baudRates'] = [[re.sub(r'const (\d+)_u32',r'\1',values)]]
    section = text.split('\nconst CBAUD_MASK:')[1].split('\nconst MODES:')[0]
    c['bits'] = {k:int(v) for k,v in re.findall(r'const (\w+): u32 = const (\d+)_u32;',section)}
    c['cc'],c['modes'] = table(text,'CC',15),table(text,'MODES',72)
    selector, = [instructions(b) for _,sig,b in bodies(text) if sig.startswith('fn flag_mut(')]
    require(selector[0][-1],'switchInt(copy _2) -> [0: bb4, 1: bb3, 2: bb2, otherwise: bb1];')
    c['fields'] = [int(re.fullmatch(r'_0 = &mut \(\(\*_1\)\.(\d): u32\);',selector[i][0])[1])
                   for i in (4,3,2,1)]
    verify(arch,out,'SanePath',c,hits,extract,'stty',changes)


changes = (
    ('termState',(7,2),'16_i32','15_i32','normalize 15 = 983055'),
    ('termState',(4,2),'269418496','0','normalize 65551 = 65551'),
    ('rate',(0,2),'8_i32','9_i32','index 4097 = 17'),
    ('baudRates',0,'115200,','115201,','rates[18]? = some 115200'),
    ('speed',3,'bb5','bb6','fields true true = [.inRate,.outRate]'),
    ('stty',299,'bb301','bb300','observe false false false false false = [.openTTY,.read,.rates,.append,.next,.send,.ok]'),
    ('stty',290,'bb296','bb291','observe true false false false true = [.openTTY,.read,.window,.append,.next,.send,.error]'),
    ('stty',150,'bb152','bb153','run true false false = [.openTTY,.error]'),
    ('stty',155,'bb156','bb157','run false true false = [.openTTY,.read,.error]'),
    ('stty',290,'bb291','bb296','run false false false = [.openTTY,.read,.apply,.mark,.next,.update,.ok]'),
    ('stty',292,'bb293','bb295','run false false true = [.openTTY,.read,.apply,.mark,.next,.update,.error]'),
    ('termios',(43,3),'[2 of 3]','[1 of 2]','combinations[7]? = some ("dec", dec)'),
    ('termios',(107,3),'4_u8','0_u8','combinations[28]? = some ("cooked", cooked)'),
    ('termios',(108,0),'4294950912','0','combinations[25]? = some ("raw", raw)'),
    ('termios',(37,0),'4294965247','2048','combinations[4]? = some ("decctlq", [.bitAnd 0 0xfffff7ff])'),
    ('termios',(112,1),'4294966735','4294967247','combinations[9]? = some ("evenp", even)'),
    ('termios',(68,4),'4294967255','4294967295','combinations[24]? = some ("-nl", restoreNL)'),
    ('stty',169,'1: bb170','1: bb171','display true = [.window,.error]'),
    ('stty',244,'1: bb245','1: bb246','query true = [.window,.error]'),
    ('stty',(246,-2),'_155','_156','query false = [.window,.rows,.height,.cols,.width,.append,.next]'),
    ('stty',285,'1: bb286','1: bb288','commit true false false = [.resize,.error]'),
    ('stty',303,'1: bb304','1: bb305','commit false false true = [.resize,.update,.send,.error]'),
    ('cc',0,'3_u8','4_u8','cc.head? = some 3'),
    ('termios',(117,1),'1_u8','0_u8','cc[6]? = some 1'),
    ('modes',10,'1_i8','0_i8','control 0 = 128'),
    ('modes',23,'-1_i8','0_i8','input 4096 = 8450'),
    ('modes',30,'-1_i8','0_i8','output 2 = 5'),
    ('modes',56,'1_i8','0_i8','localFlags 0 = 35387'))
