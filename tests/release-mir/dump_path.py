"""Follow utmpdump selection, shared input identity checks and the record renderer."""
import re
from compose import require
from launch_path import group,project,verify
from values import bodies,instructions


def extract(c):
    p,r = c['dump'],c['dumpArg']
    def path(code,switches,labels,stops,start=0):
        return project(code,switches,labels,start,{i:'[.'+x+']' for i,x in stops.items()})
    fields = re.findall(r'copy \(_2\.(\d+): &\[u8\]\); _\d+ = \(copy _\d+, const (\d+)_usize\)', ' '.join(r[21]))
    require(len(fields),4)
    def byte(term):
        b, = re.findall(r'const (\d+)_u8',term)
        return b
    low,high = re.findall(r'const (\d+)_u8',c['range'][0][-1])
    offset, = re.findall(r'start: (\d+)_usize',r[0][-1])
    mode, = re.findall(r'const (\d+)_u32',c['same'][4][-2])
    regular, = re.findall(r'(\d+): bb',c['same'][4][-1])
    op, = re.findall(r'::(\w+)\(move _13, move _15\)',c['same'][12][-1])
    narrow = 'as i32 (IntToInt)' in r[36][1]
    ranges = [(int(a),int(b)) for a,b in re.findall(r'start: (\d+)_usize, end: (\d+)_usize',
                                                    ' '.join(b[-1] for b in c['records']))]
    return dict(
        ranges=str(ranges),
        entry=path(p,{2:'bad',8:'failed',9:'printed'},{0:'parse',4:'info'},{5:'error',10:'error',12:'done',13:'args'}),
        source=path(p,{14:('zero',0,1),16:'one',22:'denied',28:'failed'},
                    {17:'operand',18:'stdin',20:'pin',26:'openFile'},{15:'error',24:'error',30:'error',29:'read'},14),
        check=path(c['filter'],{2:'failed',8:'fault',9:'same'},{0:'openFile',4:'identity'},
                   {5:'error',10:'error',12:'error',14:'read'}),
        stat=path(c['same'],{2:'failed',4:('regular',32768,0),11:'fault'},
                  {0:'output',9:'input'},{5:'error',7:'distinct',12:'compare',13:'error'}),
        mode=mode,regular=regular,op={'eq':'==','ne':'!='}[op],
        fields=str([(int(k),int(w)) for k,w in fields]),
        offset=offset,ip=path(r,{2:'zero'},{},{3:'ipv4',9:'ipv6'}),
        low=low,high=high,sub=byte(c['display'][3][0]),blank=byte(r[33][-1]),left=byte(r[26][-1]),
        display=path(c['display'],{1:'printable'},{},{2:'keep',3:'replace'}),
        render=path(r,{24:'more'},{26:'left',30:'bytes',33:'pad',34:'right'},{27:'time',35:'again'},23),
        signed=str(narrow).lower(),nul=byte(c['nul'][0][1]))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn users(' in p.read_text()]
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    code,_ = group([app],arch,'ConsoleTools',3,__name__,{'dump','dumpArg','records'}.__contains__)
    text = app.read_text()
    for src,names in [(text,{'filter':'fn filter_input(', 'display':'fn dump::{closure#0}::{closure#0}(',
                            'nul':'fn login::field::{closure#0}(', 'field':'fn login::field('}),
                      (sys.read_text(),{'same':'::same_regular_stdout('})]:
        for _,sig,body in bodies(src):
            for name,key in names.items():
                if key in sig:
                    require(name in code,False)
                    code[name] = instructions(body)
    lo, = re.findall(r'^const dump::\{closure#0\}::\{closure#0\}::promoted\[0\]: [^\n]+ = \{\n(.*?)^\}',text,re.S|re.M)
    code['range'] = instructions(lo)
    p,s,r = code['filter'],code['same'],code['dumpArg']
    require('Operand::open(move _1)' in p[0][-1] and 'same_regular_stdout(move _10)' in p[4][-1],True)
    require('"input file is output file"' in p[12][-1] and '::Ok(move _15)' in p[14][-2],True)
    require('stat(const 1_i32)' in s[0][-1] and 'stat(move _9)' in s[9][-1],True)
    require('::Ok(const false)' in s[7][-2] and '::Ok(move _12)' in s[15][-2],True)
    # Check both stat snapshots, including the ABI-specific position of st_mode.
    for pc,local in ((4,'_2'),(12,'_7')):
        for i in (0,1):
            require(f'(({local} as Continue).0: libc::stat).{i}: u64' in s[pc][i],True)
    index = 2 if arch=='aarch64' else 3
    require(f'((_2 as Continue).0: libc::stat).{index}: u32' in s[4][index],True)
    require('BitAnd(copy _'+str(17+index)+',' in s[4][-2],True)
    require(s[12][-3],'_16 = (copy _17, copy _18);')
    require(s[12][-5], '_14 = (copy _36, copy _37);' if arch=='aarch64' else '_14 = (copy _35, copy _36);')
    require('::split::' in code['field'][0][-1] and '::next(' in code['field'][1][-1],True)
    require('Eq(' in code['nul'][0][1] and '::contains::' in code['display'][0][-1],True)
    require('saturating_sub(move _48, move _61)' in r[32][-1],True)
    require(r[33][0],'_57 = Add(move _58, move _60);')
    require('const b"] "' in r[34][-1],True)
    require('Ipv4Addr::new(move _11, move _12, move _13, move _14)' in r[3][-1],True)
    require('Ipv6Addr as From<[u8; 16]>' in r[9][-1],True)
    require('unix_to_ymd_hms_utc(move _64)' in r[36+(arch=='x86_64')][-1],True)
    if arch=='x86_64':
        require('<i64 as From<i32>>::from(move _65)' in r[36][-1],True)
    # Layout in the record reader and the subsequent reference to the UTC converter.
    x86 = arch=='x86_64'
    rec = code['records']
    require('impl '+('u32' if x86 else 'i64')+'>::from_le_bytes' in rec[19][-1],True)
    require('impl '+('i32' if x86 else 'i64')+'>::from_le_bytes' in rec[23+x86][-1],True)
    if x86:
        require('<i64 as From<u32>>::from(move _20)' in rec[20][-1],True)
        require('<i64 as From<i32>>::from(move _26)' in rec[25][-1],True)
    require('time: copy _19, usec: copy _'+('25' if x86 else '24')+',' in rec[42+2*x86][0],True)
    require(r[36][0],'_64 = copy (_2.1: i64);')
    require('&(_2.2: i64)' in ' '.join(r[37+x86]),True)
    require('::unwrap_or_default(move _2)' in code['field'][2][-1],True)
    require('::as_slice(const b"-")' in code['dump'][18][-1],True)
    require('::call_mut(' in rec[42+2*x86][-1],True)
    signed = str(x86).lower()
    start = 340 if x86 else 344
    extra = [('records',16,f'{start}_usize',f'{start+1}_usize',f'ranges[0]?.map Prod.fst = some {start}'),
             ('records',40+2*x86,'44_usize','45_usize','ranges[7]? = some (44,76)')]
    if x86:
        extra.append(('dumpArg',(36,1),'as i32','as u32','seconds 4294967295 = -1'))
    verify(arch,out,'DumpPath',code,{},lambda c:extract(c)|{'abi':signed},'options',changes+tuple(extra))


changes = (
    ('dump',2,'1: bb5','1: bb4','entry true false false = [.parse,.error]'),
    ('dump',8,'1: bb10','1: bb9','entry false true false = [.parse,.info,.error]'),
    ('dump',9,'bb12','bb13','entry false false true = [.parse,.info,.done]'),
    ('dump',14,'0: bb18','0: bb16','input true false false false = [.stdin,.pin,.openFile,.read]'),
    ('dump',16,'bb15','bb17','input false false false false = [.error]'),
    ('dump',22,'1: bb24','1: bb23','input false true true false = [.operand,.pin,.error]'),
    ('dump',28,'1: bb30','1: bb29','input false true false true = [.operand,.pin,.openFile,.error]'),
    ('filter',2,'1: bb5','1: bb4','guardInput true false false = [.openFile,.error]'),
    ('filter',8,'1: bb10','1: bb9','guardInput false true false = [.openFile,.identity,.error]'),
    ('filter',9,'bb12','bb14','guardInput false false true = [.openFile,.identity,.error]'),
    ('same',2,'1: bb5','1: bb4','stat true false false = [.output,.error]'),
    ('same',4,'bb7','bb8','stat false false false = [.output,.distinct]'),
    ('same',(4,-2),'61440','4096','regular 32768 = true'),
    ('same',11,'1: bb13','1: bb12','stat false true true = [.output,.input,.error]'),
    ('same',12,'::eq','::ne','same (4,5) (4,5) = true'),
    ('nul',(0,1),'0_u8','10_u8','nul = 0'),
    ('dumpArg',0,'4_usize','8_usize','v4start = 4'),
    ('dumpArg',2,'bb9','bb3','address false = [.ipv6]'),
    ('dumpArg',(21,3),'8_usize','9_usize','columns[1]? = some (6,8)'),
    ('dumpArg',24,'1: bb26','1: bb27','render true = [.left,.bytes,.pad,.right,.again]'),
    ('dumpArg',26,'91_u8','92_u8','column 0 [] = [91,93,32]'),
    ('dumpArg',33,'32_u8','0_u8','column 1 [] = [91,32,93,32]'),
    ('range',0,'32_u8','31_u8','display 31 = 63'),
    ('range',0,'126_u8','127_u8','display 127 = 63'),
    ('display',1,'bb3','bb2','display 255 = 63'),
    ('display',(3,0),'63_u8','0_u8','display 9 = 63'))
