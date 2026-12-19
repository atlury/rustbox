"""Read uuidparse source selection, delivery loops and timestamp arithmetic."""
import re
from compose import require
from launch_path import group,project,verify


def clock(s):
    # Translate the unsigned operations before the cast to signed Unix time.
    def word(pc,result):
        values = {'2':'hi'}
        for op in s[pc]:
            m = re.fullmatch(r'_(\d+) = (BitAnd|BitOr|Shl|Shr)\((?:copy|move) _(\d+), (?:const (\d+)_[ui]\d+|move _(\d+))\);',op)
            if m:
                dest,kind,left,number,right = m.groups()
                symbol = dict(BitAnd='&&&',BitOr='|||',Shl='<<<',Shr='>>>')[kind]
                values[dest] = f'({values[left]} {symbol} {number or values[right]})'
        return values[result]
    def constants(pc):
        return re.findall(r'const (\d+)_i64',' '.join(s[pc]))
    epoch,scale = constants(10)
    ms, = constants(6)
    seconds, = constants(12)
    fraction, = constants(14)
    routes = [project(s,{4:v,7:v},{6:'seven',8:'one',9:'six',13:'utc'},4) for v in range(16)]
    return dict(v1=word(8,'10'),v6=word(9,'10'),v7=word(6,'23'),clock='['+','.join(routes)+']',
                epoch=epoch,scale=scale,millis=ms,seconds=seconds,fraction=fraction)


def fields(c):
    d,f = c['decode'],c['uuidField']
    # Follow each high nibble through the compiled switch to the actual bytes.
    names = {pc:re.search(r'const b("[^"]+")',f[pc][0])[1] for pc in (5,6,8,10,*range(19,28))}
    tests = {}
    for pc in (3,7,9,11,12,13):
        cmp,n = re.search(r'(Le|Lt)\(.*const (\d+)_u8',f[pc][-2]).groups()
        tests[pc] = f'decide ({n} ≤ b)' if cmp=='Le' else f'decide (b < {n})'
    kinds = [project(f,{18:v},{},18,names) for v in range(16)]
    dash = [project(d,{9:i},{},9,{12:'true',16:'false'}) for i in range(16)]
    widths = re.findall(r'const (\d+)_usize',c['uuidTime'][16][0])
    return dict(variant=project(f,tests,{},3,names),kinds=','.join(kinds),dash=','.join(dash),
                widths=','.join(widths),shift=re.search(r'const (\d+)_i32',d[20][1])[1],
                pair=project(d,{19:'high',25:'low'},{17:'first',23:'second',26:'store'},16,
                             {21:'[.invalid]',27:'[.invalid]',6:'[.next]'}),
                hyphen=project(d,{13:('ok',45,0)},{},13,{14:'false',16:'true'}),
                decode=project(f,{2:'valid',15:'reserved'},{4:'invalid',16:'blank',28:'stamp',30:'print'}))


def extract(c):
    p = c['parseUuid']
    def units(which):
        return re.findall(r'const (\d+)_[iu]\d+', ' '.join(op for block in c[which] for op in block))
    day, = units('date')
    period,hour,rest,minute,second = units('time')
    return dict(
        day=day,period=period,hour=hour,rest=rest,minute=minute,second=second,
        **fields(c), **clock(c['stamp']),
        record=project(p,{57:'failed',58:'more'},{55:'read'},55,
                       {59:'[.error]',61:'[.split]',78:'[.args]'}),
        token=project(p,{67:'more',71:'failed'},{68:'print'},67,
                      {55:'[.read]',66:'[.word]',73:'[.error]'}),
        operand=project(p,{81:'more',85:'failed'},{82:'print'},81,
                        {80:'[.args]',87:'[.error]',89:'[.done]'}),
        column=project(c['uuidTime'],{7:'more',13:'followed',14:'raw'},
                       {10:'lf',11:'field',17:'pad',20:'space',25:'send'},7,{6:'[.next]'}),
        entry=project(p,{2:'bad',8:'failed',9:'printed'},{0:'parse',4:'info'},
                      stops={5:'[.error]',10:'[.error]',12:'[.done]',13:'[.columns]'}),
        prepare=project(p,{19:'invalid',26:'denied'},{13:'columns',24:'confine'},13,
                        {21:'[.error]',28:'[.error]',30:'[.done]'}),
        source=project(p,{32:'stdin',35:'failed',36:'same',44:'quiet',48:'broken',52:'stdin'},
                       {33:'identity',46:'heading'},30,
                       {37:'[.error]',40:'[.error]',50:'[.error]',55:'[.read]',78:'[.args]'}))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn uuid::parse(' in p.read_text()]
    c,_ = group([app],None,'Volumes',5,__name__,{'parseUuid','uuidTime','stamp','uuidField','decode'}.__contains__)
    p = c['parseUuid']
    for pc,fragment in ((0,'options('),(4,'::info('),(24,'confine(move _45)'),(30,'is_empty(move _50)'),
                        (31,'_51 = Reader::stdin()'),(32,'switchInt(copy _49)'),(33,'same_regular_stdout(move _54)'),
                        (39,'"input file is output file"'),(40,'::Err(move _58)'),(43,'promoted[0]'),
                        (46,'copy _17,'),(52,'switchInt(copy _49)'),(53,'_71 = move _51'),
                        (55,'Records::next('),(78,'move (_2.2:')):
        require(fragment in ' '.join(p[pc]),True)
    require(p[33][0],'_54 = &_51;')
    for pc in (5,10,21,28,37,50,59,73,87):
        require('::from_residual(' in p[pc][-1],True)
    for pc,fragment in ((55,'const 10_u8'),(62,'::is_ascii_whitespace'),(63,'::filter'),
                        (66,'::next('),(68,'(copy _89,)'),(80,'::next('),(82,'(copy _102,)')):
        require(fragment in ' '.join(p[pc]),True)
    for pc,fragment in ((9,'const 4_usize'),(10,'const 10_u8'),(11,'copy _2[_13]'),
                        (17,'::saturating_sub'),(20,'const 32_u8'),(25,'_0 = rustbox_sys::write_fd(const 1_i32,')):
        require(fragment in ' '.join(c['uuidTime'][pc]),True)
    for pc,fragment in ((0,'end: 8_usize'),(1,'TryInto<[u8; 8]>'),(3,'from_be_bytes'),
                        (4,'copy _1[6 of 7]'),(10,'::div_euclid('),(13,'unix_to_ymd_hms_utc('),(14,'::rem_euclid(')):
        require(fragment in ' '.join(c['stamp'][pc]),True)
    for pc,fragment in ((0,'36: bb2, otherwise: bb1'),(2,'[const 0_u8; 16]'),(15,'const 1_usize'),
                        (17,'decode_hex_nibble('),(20,'Add(move _31, const 1_usize)'),(23,'decode_hex_nibble('),
                        (26,'BitOr(move _19, copy _34); _4 = Add(copy _4, const 2_usize)')):
        require(fragment in ' '.join(c['decode'][pc]),True)
    for pc,fragment in ((4,'[copy _2, copy _5, copy _5, copy _5]'),(16,'[copy _2, copy _9, copy _21, copy _21]'),
                        (18,'_24 = copy _6[6 of 7]; _23 = Shr(move _24, const 4_i32)'),
                        (28,'stamp(move _6)'),(30,'[copy _2, copy _9, copy _22, copy _27]')):
        require(fragment in ' '.join(c['uuidField'][pc]),True)
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-') and 'fn hms_utc(' in p.read_text()]
    helpers,_ = group([app,core],None,'UuidPath',6,__name__)
    c.update(helpers)
    verify(arch,out,'UuidPath',c,{},extract,'options',[
        ('parseUuid',2,'bb5','bb4','entry true false false = [.parse,.error]'),
        ('parseUuid',9,'bb12','bb13','entry false false true = [.parse,.info,.done]'),
        ('parseUuid',19,'bb21','bb20','prepare true false = [.columns,.error]'),
        ('parseUuid',26,'bb28','bb27','prepare false true = [.columns,.confine,.error]'),
        ('parseUuid',32,'bb33','bb42','source true false true false false = [.identity,.error]'),
        ('parseUuid',32,'bb42','bb33','source false false true true false = [.args]'),
        ('parseUuid',35,'bb37','bb36','source true true false true false = [.identity,.error]'),
        ('parseUuid',36,'bb39','bb41','source true false true true false = [.identity,.error]'),
        ('parseUuid',44,'bb45','bb46','source true false false true false = [.identity,.read]'),
        ('parseUuid',48,'bb50','bb49','source true false false false true = [.identity,.heading,.error]'),
        ('parseUuid',52,'bb53','bb78','source true false false false false = [.identity,.heading,.read]'),
        ('parseUuid',57,'bb59','bb58','record true true = [.read,.error]'),
        ('parseUuid',58,'bb75','bb61','record false false = [.read,.args]'),
        ('parseUuid',67,'bb69','bb68','token false false = [.read]'),
        ('parseUuid',71,'bb73','bb72','token true true = [.print,.error]'),
        ('parseUuid',81,'bb83','bb82','operand false false = [.done]'),
        ('parseUuid',85,'bb87','bb86','operand true true = [.print,.error]'),
        ('uuidTime',7,'bb10','bb9','column false true false = [.lf,.send]'),
        ('uuidTime',13,'bb22','bb14','column true false false = [.field,.next]'),
        ('uuidTime',14,'bb16','bb15','column true true false = [.field,.pad,.space,.next]'),
        ('stamp',4,'bb6','bb5','clock 7 = [.seven,.utc]'),
        ('stamp',7,'bb8','bb9','clock 1 = [.one,.utc]'),
        ('stamp',(8,1),'48_i32','47_i32','v1 1 = 281474976710656'),
        ('stamp',(9,1),'12_i32','11_i32','v6 65536 = 4096'),
        ('stamp',(6,0),'16_i32','15_i32','v7 65536 = 1'),
        ('stamp',(10,1),'000000_i64','000001_i64','ticks 122192928000000000 = 0'),
        ('stamp',(6,2),'1000_i64','100_i64','millis 1 = 1000'),
        ('stamp',14,'1000000_i64','100000_i64','parts (-1) = (-1,999999)'),
        ('decode',9,'4: bb12','4: bb11','dash 4 = true'),
        ('decode',13,'bb14','bb15','hyphen false = false'),
        ('decode',19,'bb21','bb20','pair true false = [.first,.invalid]'),
        ('decode',25,'bb27','bb26','pair false true = [.first,.second,.invalid]'),
        ('decode',(20,1),'4_i32','3_i32','joinDigits 1 0 = 16'),
        ('uuidField',2,'bb4','bb3','decode false false = [.invalid]'),
        ('uuidField',15,'bb16','bb18','decode true true = [.blank]'),
        ('uuidField',(13,0),'128_u8','127_u8','variant 127 = "NCS"'),
        ('uuidField',18,'bb24','bb25','kind 4 = "random"'),
        ('uuidTime',(16,0),'9_usize','8_usize','width 1 = 9'),
        ('date',0,'86400_i64','86401_i64','dayNumber 86400 = 1'),
        ('time',(1,1),'3600_u32','3601_u32','hms 3600 = (1,0,0)'),
        ('time',0,'86400_i64','86399_i64','hms (-1) = (23,59,59)')])
