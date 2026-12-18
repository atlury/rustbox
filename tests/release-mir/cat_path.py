"""Project the installed cat loops at byte, read, operand and diagnostic boundaries."""
import re
from compose import require
from launch_path import group, project, verify
from primitive_bytes import constant
from values import bodies, instructions
from textstreams import check_cat_bytes


def extract(c):
    p,b,d = c['cat'],c['catChunk'],c['nextPush']
    # The exact TextStreams graphs bind the local numbers to these operations.
    for pc,fragment in ((22,'const b"-"'),(26,'confine('),(38,'filter_input('),(43,'Reader::read('),
                        (51,'write_fd(const 1_i32'),(58,'::process_chunk('),(60,'write_fd(const 1_i32'),
                        (72,'write_fd(const 2_i32'),(84,'write_fd(const 1_i32'),(91,'exit(const 1_i32')):
        require(fragment in ' '.join(p[pc]),True)
    require(p[32][0],'_59 = const false;')
    require(p[115][1],'_59 = const true;')
    require(p[90][0].startswith('switchInt(move _59)'),True)
    require(b[11][0],'((*_1).6: i32) = Add(copy ((*_1).6: i32), const 1_i32);')
    require(b[13][0],'((*_1).6: i32) = const 2_i32;')
    def operand(pc,pattern):
        value, = re.findall(pattern,' '.join(d[pc]))
        return value
    require(d[2][1],'_5 = Gt(move _6, const 0_usize);')
    require(d[5][2],'_14 = copy _3;')
    require(d[6][-1],'goto -> bb2;')
    require('::index(const b"      ", move _23)' in d[16][-1],True)
    require('::push(move _2, const 9_u8)' in d[20][-1],True)
    nine = operand(4,r'\[(\d+): bb5')
    return dict(
        entry=project(p,{2:'invalid',8:'failed',9:'printed'},{4:'info',5:'error',10:'error',12:'done'},
                      stops={13:'[.next]'}),
        plain=project(c['plain'],{0:'number',1:'ends',2:'visible',3:'tabs'},{},0,
                      {4:'false',5:'(!squeeze)'}),
        pinned=project(c['open'],{3:'failed',5:'file'},{6:'error',8:'stdin',9:'reopen'}),
        identity=project(c['identity'],{2:'failed',4:('regular',32768,0),11:'unknown'},
                         {5:'error',7:'other',12:'compare',13:'error'}),
        dispatch=project(b,{6:'more',8:('lf',10,0)},{},5,{9:'[.done]',10:'[.lf]',30:'[.literal]'}),
        inputs=project(p,{21:'empty',28:'failed'},{22:'stdin',26:'pin',30:'error'},21,{36:'[.next]'}),
        acquire=project(p,{37:'more',40:'failed'},{38:'openFile'},36,
                        {43:'[.read]',115:'[.record]',83:'[.finish]'}),
        check=project(c['filter'],{2:'failed',8:'unknown',9:'same'},{4:'compare',5:'error',10:'error',
                      13:'error',14:'read'}),
        transfer=project(p,{44:'failed',45:('eof',0,1),49:'plain',53:'broken',62:'broken'},
                         {51:'write',55:'error',58:'transform',60:'write',64:'error'},44,
                         {36:'[.next]',43:'[.read]',115:'[.record]'}),
        diagnostic=project(p,{71:'more',75:'broken'},{72:'diagnose',77:'error'},71,
                           {70:'[.next]',36:'[.advance]'}),
        finish=project(p,{83:'pending',86:'broken',90:'failed'},{84:'cr',88:'error'},83,
                       {91:'[.failure]',92:'[.done]'}),
        # At a line boundary the stored count is 0, 1 or 2. Incrementing
        # is positive and tests >= 2 exactly when a blank was already seen.
        newline=project(b,{10:'start',11:1,12:'blank',13:'squeeze',16:'number',17:'nonblank'},
                        {11:'inc',13:'cap',18:'number',23:'zero'},10,{24:'[.endLine]',5:'[]'}),
        end=project(b,{24:'ends',25:'pending'},{26:'caret',27:'clear',28:'dollar',29:'lf'},24,{5:'[]'}),
        prefix=project(b,{30:'pending',33:'start',34:'number'},{31:'cr',32:'clear',35:'number',37:'inside'},
                       30,{39:'[]'}),
        body=project(b,{39:'visible',42:('tab',9,0),43:'tabs',46:('cr',13,0),47:'ends',48:'last',51:('lf',10,0)},
                     {40:'encode',44:'tab',49:'delay',52:'caret',54:'cr',57:'literal'},39,{5:'[]'}),
        digit=project(d,{2:'present',4:(f'digit = {nine}',int(nine),0),9:('present',1,0)},
                      {10:'grow',13:'inc',17:'pad',19:'emit',20:'tab'},2,{6:'[.zero]'}),
        probe=operand(3,r'Sub\(move _11, const (\d+)_usize'),
        retreat=operand(5,r'Sub\(copy _3, const (\d+)_usize'),
        bump=operand(11,r'Sub\(move _3, const (\d+)_usize'),
        zero=operand(6,r'const (\d+)_u8'),
        leading=operand(10,r'const 0_usize, const (\d+)_u8'),
        step=operand(13,r'const (\d+)_u8'),
        width=operand(15,r'const (\d+)_usize'))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn cat_show_byte(' in p.read_text()]
    code,hits = group([app],arch,'TextStreams',3,__name__,{'cat','catChunk','nextPush'}.__contains__)
    text = app.read_text()
    check_cat_bytes(text)
    code['filter'], = [instructions(b) for _,s,b in bodies(text) if s.startswith('fn filter_input(')]
    f = code['filter']
    for pc,token in ((0,'Operand::open('),(4,'Reader::same_regular_stdout('),(12,'"input file is output file"'),
                     (13,'::Err('),(14,'::Ok(')):
        require(token in ' '.join(f[pc]),True)
    code['plain'], = [instructions(b) for _,s,b in bodies(text) if s.endswith('::is_plain(_1: &CatState) -> bool {')]
    plain = code['plain']
    for pc,field in enumerate((0,3,4,5)):
        require(f'((*_1).{field}: bool)' in plain[pc][0],True)
    require([p[0] for p in plain[4:]],['_2 = const true;','_2 = copy ((*_1).2: bool);','_0 = Not(move _2);'])
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    for name,suffix in [('open','::open(_1: &Operand)'),('identity','::same_regular_stdout(')]:
        code[name], = [instructions(b) for _,s,b in bodies(sys.read_text()) if suffix in s]
    require('stream::reopen(move _10)' in code['open'][9][-1],True)
    require('Reader::stdin()' in code['open'][8][-1],True)
    stat = code['identity']
    mode,dev = (19,36) if arch=='aarch64' else (20,35)
    require(stat[4][-2],f'_6 = BitAnd(copy _{mode}, const 61440_u32);')
    for pc,first,pair in [(4,17,16),(12,dev,14)]:
        for field in (0,1):
            require(stat[pc][field].startswith(f'_{first+field} = copy '),True)
            require(stat[pc][field].endswith(f'libc::stat).{field}: u64);'),True)
        require(f'_{pair} = (copy _{first}, copy _{first+1});' in stat[12],True)
    require('PartialEq>::eq(move _13, move _15)' in stat[12][-1],True)
    table = ' '.join(constant(text,'cat::run::promoted[0]','&[(u8, &[u8]); 10]')[0])
    require(bytes(map(int,re.findall(r'const (\d+)_u8',table))),b'AbeEnstTuv')
    require(re.findall(r'const b"([^"]*)"',table),
            ['show-all','number-nonblank','','show-ends','number','squeeze-blank','','show-tabs','','show-nonprinting'])
    require(re.findall(r'const b"([^"]*)"', ' '.join(sum(code['cat'][13:19],[]))),
            ['nb','b','s','EeA','vetA','TtA'])
    verify(arch,out,'CatPath',code,hits,extract,'cat',changes)


changes = (
    ('cat',2,'bb5','bb4','entry true false true = [.error]'),
    ('cat',8,'bb10','bb9','entry false true true = [.info,.error]'),
    ('plain',3,'bb4','bb5','plain false false false true false = false'),
    ('open',5,'bb9','bb8','pinned false true = [.reopen]'),
    ('identity',4,'bb8','bb7','identity false true false = [.compare]'),
    ('identity',11,'bb13','bb12','identity false true true = [.error]'),
    ('catChunk',8,'bb10','bb30','dispatch true true = [.lf]'),
    ('filter',9,'bb12','bb14','check false false true = [.compare,.error]'),
    ('filter',8,'bb10','bb9','check false true false = [.compare,.error]'),
    ('cat',21,'bb22','bb24','inputs true false = [.stdin,.pin,.next]'),
    ('cat',40,'bb42','bb41','acquire true true = [.openFile,.record]'),
    ('cat',44,'bb46','bb45','transfer true true true false = [.record]'),
    ('cat',45,'bb48','bb47','transfer false true true false = [.next]'),
    ('cat',49,'bb57','bb50','transfer false false false false = [.transform,.write,.read]'),
    ('cat',53,'bb55','bb54','transfer false false true true = [.write,.error]'),
    ('cat',62,'bb64','bb63','transfer false false false true = [.transform,.write,.error]'),
    ('cat',75,'bb77','bb76','diagnostic true true = [.diagnose,.error]'),
    ('cat',83,'bb84','bb90','finish true false false = [.cr,.done]'),
    ('cat',86,'bb88','bb87','finish true true false = [.cr,.error]'),
    ('cat',90,'bb91','bb92','finish false false true = [.failure]'),
    ('catChunk',13,'bb61','bb14','newline true true true false false = [.inc,.cap]'),
    ('catChunk',17,'bb20','bb18','newline true false false true true = [.inc,.endLine]'),
    ('catChunk',25,'bb26','bb28','ending true true = [.caret,.clear,.dollar,.lf]'),
    ('catChunk',30,'bb31','bb33','prefixByte true false false = [.cr,.clear]'),
    ('catChunk',34,'bb35','bb37','prefixByte false true true = [.number,.inside]'),
    ('catChunk',39,'bb40','bb42','body true false false false false false false = [.encode]'),
    ('catChunk',43,'bb44','bb46','body false true true false false false false = [.tab]'),
    ('catChunk',48,'bb49','bb50','body false false false true true true false = [.delay]'),
    ('catChunk',51,'bb52','bb54','body false false false true true false true = [.caret]'),
    *(('nextPush',site,'1_usize','0_usize','digitIndices 2 = (1,1,1)') for site in ((3,2),(5,0),(11,1))),
    ('nextPush',4,'57:','56:','digitStep true 57 = [.zero]'),
    ('nextPush',9,'bb10','bb11','digitStep false 0 = [.grow,.pad,.emit,.tab]'),
    ('nextPush',(6,0),'48_u8','49_u8','increment [9] = [0,1]'),
    ('nextPush',10,'49_u8','62_u8','increment (List.replicate 18 9) = List.replicate 18 0 ++ [1]'),
    ('nextPush',(13,0),'1_u8','0_u8','increment [8] = [9]'),
    ('nextPush',15,'6_usize','5_usize','padding 7 = 0'))
