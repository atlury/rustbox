"""Follow the release parser's significand and position updates separately."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    p = c['parseExtended']
    def num(pc,i,kind):
        value, = re.findall(r'const (\d+)_'+kind,p[pc][i])
        return value

    require(p[80][1:7],['_78 = const 0_u128;','_79 = const 0_usize;','_80 = const 0_i128;',
                         '_81 = const false;','_82 = const false;','_83 = const false;'])
    require(p[92][0],'_98 = copy _81;')
    require(p[93][0],p[103][0].replace('_106','_100'))
    require(p[93][0],'_100 = copy _79;')
    require(p[96][0],p[100][0].replace('_104','_101'))
    require(p[98][1],'_102 = Gt(move _103, const 0_usize);')
    require(p[101][0],'_83 = const true;')
    require(p[105][0],'_78 = BitOr(move _107, move _108);')
    require(p[107][0],'_82 = const true;')
    require(p[109][0],'_109 = copy _81;')
    require(p[116][0],'_110 = Eq(copy _86, copy _2);')
    require(p[117][0],'_81 = const true;')
    require(p[121][0],'_112 = Neg(move _80);')
    require('sig64_to_f64(move _9, move _167, move _82, move _171)' in p[172][-1],True)
    require(p[144][0],'_146 = const 0_i128;')
    require(p[149][0].startswith('_148 = Mul(move _146, const '),True)
    require(p[150][1:3],['_150 = Sub(move _151, const 48_u8);',
                         '_149 = <i128 as From<u8>>::from(move _150) -> [return: bb151, unwind unreachable];'])
    require(p[151][0],'_147 = Add(move _148, move _149);')
    require(p[151][-1].startswith('_146 = <i128 as Ord>::min(move _147, const '),True)
    require(p[152][0],'_3 = Add(copy _3, const 1_usize);')
    require(p[155][-1],'switchInt(move _130) -> [0: bb157, otherwise: bb156];')
    require(p[156][0],'_154 = Neg(move _146);')
    require(p[157][0],'_154 = copy _146;')
    require(p[158][0],'_111 = Add(copy _111, move _154);')
    require(p[170][:2],['_162 = Add(move _111, move _163);','_161 = Sub(move _162, const 1_i128);'])
    require('clamp(move _161, const -100000_i128, const 100000_i128)' in p[171][-1],True)
    def values(*nums):
        return '['+','.join(nums)+']'
    return dict(
        digit=project(p,{92:'point',93:'room',96:('zero',0,1),98:'active',100:('zero',0,1),
                         103:'room',106:('zero',0,1),109:'point'},
                      {94:'fraction',101:'nonzero',104:'shift',105:'keep',107:'sticky',110:'integer',
                       114:'advance'},92,{81:'[.again]'}),
        token=project(p,{81:'more',84:'digit',115:'point',116:'separator'},
                      {83:'check',117:'mark'},81,{85:'[.digit]',119:'[.again]',121:'[.finish]'}),
        sizes=values(num(93,1,'usize'),num(103,1,'usize'),num(104,0,'i32'),num(121,1,'i128')),
        steps=values(num(94,0,'i128'),num(110,0,'i128'),num(105,1,'usize'),
                     num(114,0,'usize'),num(117,1,'usize')),
        exponent=project(p,{148:'valid'},{151:'limit',152:'advance'},
                         148,{145:'[.again]',155:'[.finish]'}),
        radix=num(149,0,'i128'),cap=num(151,-1,'i128'))


def validate(arch,files,out):
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    c,hits = group([core],None,'CoreTools',1,__name__,{'parseExtended'}.__contains__)
    verify(arch,out,'HexFloatPath',c,hits,extract,'parseExtended',changes)
    return hits


changes = (
    # Omitting the position advance on a leading fractional zero
    # is observable even though no significand digit is stored.
    ('parseExtended',92,'bb93','bb96','digit true true true false = [.fraction,.advance,.again]'),
    ('parseExtended',93,'bb94','bb95','digit true true true false = [.fraction,.advance,.again]'),
    ('parseExtended',93,'bb95','bb94','digit true false true true = [.advance,.again]'),
    ('parseExtended',98,'bb113','bb99','digit true true true false = [.fraction,.advance,.again]'),
    ('parseExtended',98,'bb99','bb113','digit true true true true = [.fraction,.shift,.keep,.advance,.again]'),
    ('parseExtended',100,'bb101','bb102','digit false true false false = [.nonzero,.shift,.keep,.advance,.again]'),
    ('parseExtended',103,'bb104','bb106','digit false true false false = [.nonzero,.shift,.keep,.advance,.again]'),
    ('parseExtended',106,'bb107','bb108','digit true false false true = [.nonzero,.sticky,.advance,.again]'),
    ('parseExtended',109,'bb110','bb111','digit false false true true = [.integer,.advance,.again]'),
    ('parseExtended',115,'bb118','bb116','token true false true true = [.check,.finish]'),
    ('parseExtended',116,'bb117','bb118','token true false false true = [.check,.mark,.again]'),
    ('parseExtended',84,'bb85','bb115','token true true false false = [.check,.digit]'),
    ('parseExtended',(93,1),'24_usize','23_usize','sizes = [24,24,4,4]'),
    ('parseExtended',(103,1),'24_usize','25_usize','sizes = [24,24,4,4]'),
    ('parseExtended',(104,0),'4_i32','3_i32','sizes = [24,24,4,4]'),
    ('parseExtended',(121,1),'4_i128','3_i128','sizes = [24,24,4,4]'),
    ('parseExtended',151,'147573952589676412928','1000000',
     'boundedTop false 1000004 250001 1 = 0'),
    ('parseExtended',151,'147573952589676412928','1000000',
     'boundedTop true 1048576 (-262121) 93 = 0'),
    ('parseExtended',(149,0),'10_i128','9_i128','appendDigit 100000 4 = 1000004'),
    *(('parseExtended',(pc,i),'1_'+typ,'0_'+typ,'steps = [1,1,1,1,1]')
      for pc,i,typ in [(94,0,'i128'),(110,0,'i128'),(105,1,'usize'),(114,0,'usize'),(117,1,'usize')]))
