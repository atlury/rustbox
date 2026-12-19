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
    # group() checks all operands in the release graphs. Follow the split
    # into the high word, discarded bits and the sticky flag from the scan.
    require(p[171][2:6],['_167 = move _168 as u64 (IntToInt);','_170 = copy _164 as u64 (IntToInt);',
                         '_169 = Ne(move _170, const 0_u64);','_82 = BitOr(copy _82, move _169);'])
    m = c['significand']
    def literal(pc,i):
        value, = re.findall(r'const (-?\d+)_[iu]\d+',m[pc][i])
        return value
    def tag(pc):
        value, = re.findall(r'\[(\d+): bb',m[pc][-1])
        return value
    return dict(
        enter=project(m,{0:('zero',0,1),3:'high',5:'low',8:'sub',12:'wide',13:64},
                      {1:'empty',4:'overflow',7:'underflow',10:'sub',11:'normal',
                       14:'wide',16:'narrow'},0,{17:'[]',28:'[]'}),
        roundPath=project(m,{17:'guard',18:'sticky',19:'odd',21:('regular',0,1),
                             22:('carry',2**53,0)},{21:'inc',23:'carry'},17,{28:'[]'}),
        finish=project(m,{28:'high',31:('zero',0,1),33:'sub'},
                       {29:'overflow',32:'underflow',35:'sub',36:'normal',38:'signed'},28),
        limits=values(literal(3,1),literal(5,1),literal(8,1),literal(12,2),tag(13),
                      tag(22),literal(28,1),literal(38,0)),
        cut=num(171,1,'i32'),guardOffset=literal(16,3),below=literal(16,7),
        oddMask=literal(19,1),inc=literal(21,0),
        shift=literal(12,1),minExp=literal(10,1),topBit=literal(14,0),topMask=literal(14,2),
        bump=literal(23,1),down=literal(23,0),
        bias=literal(36,0),bits=literal(36,2),mask=literal(36,3),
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
    c,hits = group([core],None,'CoreTools',2,__name__,{'parseExtended','significand'}.__contains__)
    verify(arch,out,'HexFloatPath',c,hits,extract,'parseExtended',changes)
    return hits


changes = (
    ('parseExtended',(171,1),'64_i32','63_i32','highWord (2^127) = 2^63'),
    ('significand',5,'bb7','bb8','enter false false true true true = [.underflow]'),
    ('significand',12,'bb13','bb16','enter false false false true true = [.sub,.wide]'),
    ('significand',(12,1),'11_u32','10_u32','shift (-1075) = 64'),
    ('significand',(14,2),'9223372036854775807','0','rounded (2^63+1) 64 false = 1'),
    ('significand',(16,3),'1_u32','2_u32','rounded (2^63+3072) 11 false = 2^52+2'),
    ('significand',(16,7),'1_u64','0_u64','rounded (2^63+1024) 11 false = 2^52+0'),
    ('significand',17,'bb28','bb18','rounded (2^63+2048) 11 false = 2^52+1'),
    ('significand',18,'bb21','bb19','rounded (2^63+1024) 11 true = 2^52+1'),
    ('significand',19,'bb20','bb27','rounded (2^63+3072) 11 false = 2^52+2'),
    ('significand',(19,1),'1_u64','0_u64','rounded (2^63+3072) 11 false = 2^52+2'),
    ('significand',(21,0),'1_u64','2_u64','rounded (2^63+3072) 11 false = 2^52+2'),
    ('significand',22,'bb23','bb24','roundPath true true false true true = [.inc,.carry]'),
    ('significand',(23,1),'1_i32','0_i32','encode 1023 (2^53) = (2047*2^52,true)'),
    ('significand',(23,0),'1_i32','2_i32','encode 0 (2^53) = (1024*2^52,false)'),
    ('significand',28,'bb29','bb31','finish true false false = [.overflow]'),
    ('significand',31,'bb32','bb33','finish false true true = [.underflow]'),
    ('significand',33,'bb35','bb36','finish false false true = [.sub,.signed]'),
    ('significand',(36,0),'1023_i32','1022_i32','encode (-1022) (2^52) = (2^52,false)'),
    ('significand',(36,3),'4503599627370495','0','encode 0 (2^52+1) = (1023*2^52+1,false)'),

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
