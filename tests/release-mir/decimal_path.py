"""Trace decimal field selection, rollback, and separator translation in parse_f80."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    p = c['parseExtended']
    require(p[176][0],'_178 = copy _3;')
    require(p[181][0],'_179 = const true;')
    require(p[185][1],'_194 = Sub(move _195, copy _178);')
    require(p[188][-1],'goto -> bb177;')
    require(p[211][-1],'goto -> bb207;')
    require(p[196][0],'_200 = copy _3;')
    require(p[217][0],'_3 = copy _200;')
    require(p[220][1],'_219 = core::ops::Range::<usize> { start: copy _178, end: move _220 };')
    require(p[224][0],'_222 = copy ((_217 as Continue).0: &[u8]);')
    require(p[227][0],'_225 = copy ((_181 as Some).0: usize);')
    require(p[229][1],'_223 = move _226;')
    for pc,fragment in [(179,'::is_ascii_digit('),(204,'::is_ascii_digit('),(209,'::is_ascii_digit('),
                        (220,'get::<core::ops::Range<usize>>(move _1, move _219)'),
                        (228,'::to_vec(move _222)'),(230,'get_mut::<usize>(move _229, move _225)'),
                        (233,'_222 = Vec::<u8>::as_slice(move _233)'),(239,'from_utf8(move _222)'),
                        (243,'::parse::<f64>(move _238)')]:
        require(fragment in p[pc][-1],True)
    def step(pc,i):
        value, = re.findall(r'_3 = Add\(copy _3, const (\d+)_usize\);',p[pc][i])
        return value
    # The negative test substitutes a fixed end for the consumed prefix.
    limit = {'_220 = copy _3;':'cursor', '_220 = const 800_usize;':'min cursor 800'}[p[220][0]]
    dot, = re.findall(r'\(\*_232\) = const (\d+)_u8;',p[233][1])
    return dict(
        scan=project(p,{177:'more',180:'digit',183:'first',184:'sep'},
                     {179:'test',181:'digit',185:'point'},177,
                     {190:'[.stop]',188:'[.advance,.again]'}),
        exp=project(p,{202:'more',205:'digit'},{217:'rollback'},202,{207:'[.again]',220:'[.stop]'}),
        power=project(p,{207:'more',210:'digit'},{209:'test'},207,
                      {211:'[.advance,.again]',218:'[.stop]'}),
        select=project(p,{222:('valid',0,1),224:'point',227:('dot',46,0),232:('found',0,1)},
                       {220:'slice',228:'clone',230:'locate',233:'replace'},220,
                       {225:'[.fail]',234:'[.fail]',239:'[.parse]'}),
        steps='['+','.join(step(pc,i) for pc,i in ((188,0),(196,1),(200,0),(211,0)))+']',
        limit=limit,dot=dot)


def validate(arch,files,out):
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    c,hits = group([core],None,'CoreTools',1,__name__,{'parseExtended'}.__contains__)
    verify(arch,out,'DecimalPath',c,hits,extract,'parseExtended',changes)
    return hits


changes = (
    ('parseExtended',177,'bb178','bb189','scan true true false false = [.test,.digit,.advance,.again]'),
    ('parseExtended',180,'bb181','bb182','scan true true false false = [.test,.digit,.advance,.again]'),
    ('parseExtended',183,'bb186','bb184','scan true false false true = [.test,.stop]'),
    ('parseExtended',184,'bb185','bb187','scan true false true true = [.test,.point,.advance,.again]'),
    ('parseExtended',202,'bb216','bb206','exp false false = [.rollback,.stop]'),
    ('parseExtended',205,'bb215','bb206','exp true false = [.rollback,.stop]'),
    ('parseExtended',205,'bb206','bb215','exp true true = [.again]'),
    ('parseExtended',207,'bb208','bb213','power true true = [.test,.advance,.again]'),
    ('parseExtended',210,'bb212','bb211','power true false = [.test,.stop]'),
    ('parseExtended',(220,0),'copy _3','const 800_usize','limit 801 = 801'),
    ('parseExtended',222,'bb225','bb224','select false false false false = [.slice,.fail]'),
    ('parseExtended',224,'bb227','bb238','select true true false true = [.slice,.clone,.locate,.replace,.parse]'),
    ('parseExtended',227,'bb237','bb228','select true true true true = [.slice,.parse]'),
    ('parseExtended',232,'bb234','bb233','select true true false false = [.slice,.clone,.locate,.fail]'),
    ('parseExtended',(233,1),'46_u8','44_u8','dot = 46'),
    ('parseExtended',(188,0),'1_usize','0_usize','steps = [1,1,1,1]'),
    ('parseExtended',(211,0),'1_usize','0_usize','steps = [1,1,1,1]'))
