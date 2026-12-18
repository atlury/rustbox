"""Trace decimal field selection, rollback, and separator translation in parse_f80."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    p = c['parseExtended']
    require(p[174][0],'_178 = copy _3;')
    require(p[179][0],'_179 = const true;')
    require(p[183][1],'_194 = Sub(move _195, copy _178);')
    require(p[186][-1],'goto -> bb175;')
    require(p[209][-1],'goto -> bb205;')
    require(p[194][0],'_200 = copy _3;')
    require(p[215][0],'_3 = copy _200;')
    require(p[218][1],'_219 = core::ops::Range::<usize> { start: copy _178, end: move _220 };')
    require(p[222][0],'_222 = copy ((_217 as Continue).0: &[u8]);')
    require(p[225][0],'_225 = copy ((_181 as Some).0: usize);')
    require(p[227][1],'_223 = move _226;')
    for pc,fragment in [(177,'::is_ascii_digit('),(202,'::is_ascii_digit('),(207,'::is_ascii_digit('),
                        (218,'get::<core::ops::Range<usize>>(move _1, move _219)'),
                        (226,'::to_vec(move _222)'),(228,'get_mut::<usize>(move _229, move _225)'),
                        (231,'_222 = Vec::<u8>::as_slice(move _233)'),(237,'from_utf8(move _222)'),
                        (241,'::parse::<f64>(move _238)')]:
        require(fragment in p[pc][-1],True)
    def step(pc,i):
        value, = re.findall(r'_3 = Add\(copy _3, const (\d+)_usize\);',p[pc][i])
        return value
    # The negative test substitutes a fixed end for the consumed prefix.
    limit = {'_220 = copy _3;':'cursor', '_220 = const 800_usize;':'min cursor 800'}[p[218][0]]
    dot, = re.findall(r'\(\*_232\) = const (\d+)_u8;',p[231][1])
    return dict(
        scan=project(p,{175:'more',178:'digit',181:'first',182:'sep'},
                     {177:'test',179:'digit',183:'point'},175,
                     {188:'[.stop]',186:'[.advance,.again]'}),
        exp=project(p,{200:'more',203:'digit'},{215:'rollback'},200,{205:'[.again]',218:'[.stop]'}),
        power=project(p,{205:'more',208:'digit'},{207:'test'},205,
                      {209:'[.advance,.again]',216:'[.stop]'}),
        select=project(p,{220:('valid',0,1),222:'point',225:('dot',46,0),230:('found',0,1)},
                       {218:'slice',226:'clone',228:'locate',231:'replace'},218,
                       {223:'[.fail]',232:'[.fail]',237:'[.parse]'}),
        steps='['+','.join(step(pc,i) for pc,i in ((186,0),(194,1),(198,0),(209,0)))+']',
        limit=limit,dot=dot)


def validate(arch,files,out):
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    c,hits = group([core],None,'CoreTools',1,__name__,{'parseExtended'}.__contains__)
    verify(arch,out,'DecimalPath',c,hits,extract,'parseExtended',changes)
    return hits


changes = (
    ('parseExtended',175,'bb176','bb187','scan true true false false = [.test,.digit,.advance,.again]'),
    ('parseExtended',178,'bb179','bb180','scan true true false false = [.test,.digit,.advance,.again]'),
    ('parseExtended',181,'bb184','bb182','scan true false false true = [.test,.stop]'),
    ('parseExtended',182,'bb183','bb185','scan true false true true = [.test,.point,.advance,.again]'),
    ('parseExtended',200,'bb214','bb204','exp false false = [.rollback,.stop]'),
    ('parseExtended',203,'bb213','bb204','exp true false = [.rollback,.stop]'),
    ('parseExtended',203,'bb204','bb213','exp true true = [.again]'),
    ('parseExtended',205,'bb206','bb211','power true true = [.test,.advance,.again]'),
    ('parseExtended',208,'bb210','bb209','power true false = [.test,.stop]'),
    ('parseExtended',(218,0),'copy _3','const 800_usize','limit 801 = 801'),
    ('parseExtended',220,'bb223','bb222','select false false false false = [.slice,.fail]'),
    ('parseExtended',222,'bb225','bb236','select true true false true = [.slice,.clone,.locate,.replace,.parse]'),
    ('parseExtended',225,'bb235','bb226','select true true true true = [.slice,.parse]'),
    ('parseExtended',230,'bb232','bb231','select true true false false = [.slice,.clone,.locate,.fail]'),
    ('parseExtended',(231,1),'46_u8','44_u8','dot = 46'),
    ('parseExtended',(186,0),'1_usize','0_usize','steps = [1,1,1,1]'),
    ('parseExtended',(209,0),'1_usize','0_usize','steps = [1,1,1,1]'))
