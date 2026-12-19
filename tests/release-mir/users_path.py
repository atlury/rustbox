"""Session listing from deployed users MIR and the record visitor closures."""
import ast,json,re
import load_path, who_row
from compose import require
from launch_path import group, project, verify


def framing(code,callback):
    size, = re.findall(r'_3 = \[const 0_u8; (\d+)\];',code[0][0])
    reset, = re.findall(r'_4 = const (\d+)_usize;',code[1][0])
    bound, = re.findall(r'_5 = Lt\(move _6, const (\d+)_usize\)',code[2][1])
    require(code[2][0],'_6 = copy _4;')
    require(code[3][2],'_13 = copy _4;')
    require('RangeFrom::<usize> { start: move _13 }' in code[3][3],True)
    require(f'[u8; {size}] as IndexMut' in code[3][-1],True)
    require('Reader::read(move _9, move _10)' in code[4][-1],True)
    require('::from_residual(' in code[9][-1],True)
    require(code[11][0],'_17 = Gt(move _4, const 0_usize);')
    require('"truncated utmp record"' in code[12][-1],True)
    require('::Err(' in code[13][0] and '::Ok(' in code[14][0],True)
    require(code[15],['_4 = Add(copy _4, copy _16);','goto -> bb2;'])
    require(code[callback+3],['goto -> bb1;'])
    return dict(width=size,reset=reset,
        frame=project(code,{2:f'filled < {bound}',6:'failed',8:('n = 0',0,1),11:'filled > 0'},
                      {4:'read',9:'error',13:'truncated',14:'done'},2,
                      {15:'[.advance]',callback:'[.visit]'}))


def who_selection(row):
    # Stop at the first instruction of each renderer, before formatting.
    require('switchInt(copy (_2.0: i16))' in row[10][-1],True)
    require('::user_session(' in row[17][-1],True)
    tests = {pc:'all' for pc in (11,12,13,14,15,16,19)}
    tests.update({18:'active',21:'defaults'})
    for pc in (23,60,67,75,102,107,112):
        flag, = re.findall(r'const \(?(\d+)_u8',' '.join(row[pc]))
        tests[pc+1] = f'flags.contains {flag}'
    stops = {26:'7',63:'2',70:'3',78:'1',100:'5',140:'0'}
    tags = list(map(int,re.findall(r'(\d+): bb',row[10][-1])))
    require(sorted(tags),[1,2,3,5,6,7,8])
    def branch(kind):
        return project(row,tests|{10:kind},{},10,stops)
    return 'match kind with '+''.join(f'| {k} => {branch(k)} ' for k in tags)+'| _ => '+branch(0)


def row_writes(c):
    for name,pc in (('who',169),('pinky',96)):
        require('_0 = report(' in c[name][pc][-1],True)
    code = c['report']
    require('::next(' in code[98][-1] and code[140]==['goto -> bb98;'],True)
    require('::Ok(' in code[141][0],True)
    for pc,field in ((100,0),(105,1),(112,1),(115,1),(120,1),(126,2)):
        require(f'&(_124.{field}:' in ' '.join(code[pc]),True)
    require('end: copy _131' in code[112][2] and 'start: copy _131' in code[120][1],True)
    require('const b"\\n"' in code[132][0],True)
    writes = (102,117,123,129,132)
    require(tuple(i for i,b in enumerate(code) if '::write_fd(' in b[-1]),writes)
    tests,labels = {99:'more'},{}
    for i,(pc,guard,part) in enumerate(zip(writes,(104,119,125,131,136),row_parts)):
        require('::write_fd(const 1_i32,' in code[pc][-1],True)
        require('::from_residual(' in code[guard+2][-1],True)
        tests[guard] = f'fault.val = {i}'
        labels[pc],labels[guard+2] = part,'error'
    return project(code,tests,labels,98,{140:'[.next]',141:'[.done]'})


def who_paths(code,row,count,pinky):
    # The slice pattern checks arity and both lengths before indexing.
    require('extra operand' in code[15][-1] and '::Err(' in code[26][0],True)
    require(code[23][:3],['_23 = const sessions::UTMP;','_193 = const true;','_194 = const true;'])
    require(code[24][-3:-1],['_193 = const false;','_194 = const false;'])
    require(code[25][:3],['_23 = const sessions::UTMP;','_193 = const true;','_194 = const false;'])
    tests = {}
    for pc,key in zip((14,*range(16,23)),('n','n','n','left','right','a','m','i')):
        tag, = map(int,re.findall(r'(\d+): bb',code[pc][-1]))
        tests[pc] = (f'{key} = {tag}',tag,tag+1)
    require('const (109_u8,)' in code[59][-1] and '::input_terminal(' in code[62][-1],True)
    require('(_2.5: &[u8])' in row[1][1] and '::Some(copy _140)' in row[1][2],True)
    require('as PartialEq>::ne(move _139, move _5)' in row[1][-1],True)
    require('Option::<i64>::None' in code[129][0],True)
    require('_148 = &mut _122;' in code[136] and 'boot: copy _148' in ' '.join(code[136]),True)
    require(row[5][0],'_8 = copy (_2.1: i64);')
    require('Option::<i64>::Some(copy _8)' in row[16][0] and '((*_1).9:' in row[16][1],True)
    require(row[16][2],'(*_147) = move _62;')
    require(code[150][0],'_165 = &_122;')
    require('::is_none(move _165)' in code[150][-1] and '::insert(' in code[163][-1],True)
    require('const (98_u8,)' in code[153][-1] and 'discriminant(_113)' in code[157][0],True)
    require('const (113_u8,)' in code[68][-1] and 'login_records(move _23, copy _193)' in code[71][-1],True)
    require('(_2.5: &[u8])' in count[1][1] and 'as PartialEq>::eq(move _14, move _5)' in count[1][-1],True)
    require('::user_session(' in count[4][-1] and '(_2.6: &[u8])' in count[9][1],True)
    require('::trim_ascii_end(' in count[9][-1] and '::extend::' in count[10][-1],True)
    start, = re.findall(r'_61 = const (\d+)_usize;',code[70][0])
    separator, = re.findall(r'::push\(move _17, const (\d+)_u8\)',count[7][-1])
    step, = re.findall(r'Add\(copy \(\*_21\), const (\d+)_usize\)',count[11][-2])
    require(code[78][2:6],['_74 = &_51;','_75 = &_56;','_76 = &mut _61;','_77 = &mut _62;'])
    require('mine: copy _74, line: copy _75, count: copy _76, names: copy _77' in code[78][-2],True)
    require(code[85][0],'_83 = &_62;')
    require(code[89][0],'_91 = &_61;')
    require('new_display::<usize>(move _91)' in code[89][-1],True)
    require('_0 = rustbox_sys::write_fd(const 1_i32, move _86)' in code[96][-1],True)
    require(all('::from_residual(' in code[i][-1] for i in (75,82,90,115)),True)
    require(all('write_fd(const 1_i32,' in code[i][-1] for i in (86,96)),True)
    require('::confine(' in code[98][-1],True)
    require('(_35.1: bool)' in code[104][0] and '(_35.2: bool)' in code[105][0],True)
    require('const (97_u8,)' in code[27][-1] and 'const (117_u8,)' in code[107][-1],True)
    require('const (113_u8,)' in pinky[27][-1] and pinky[28][0]=='_31 = Not(move _32);',True)
    require('::from_residual(' in pinky[56][-1],True)
    for body,pc in ((code,110),(pinky,51)):
        require([i for i,b in enumerate(body) if '::wall_time(' in b[-1]],[pc])
    return dict(
                whoOptions=options(code),selection=who_selection(row),
                countStart=start,countStep=step,countSpace=separator,
                saveBoot=project(row,{10:('boot',2,0)},{},10,{16:'some stamp',140:'none'}),
                infer=project(code,{151:'absent',152:'all',154:'requested',156:'mine',157:'available'},
                              {163:'save'},150,{168:'[]'}),
                whoClock=project(code,{104:'idle',105:'short',106:'all',108:'users',113:'failed'},
                                 {110:'clock'},104,{115:'[.error]',119:'[.next]'}),
                pinkyClock=project(pinky,{50:'(!quick)',54:'failed'},{51:'clock'},50,
                                   {56:'[.error]',59:'[.next]'}),
                quick=project(code,{69:'quick',73:'denied',74:'present',80:'failed',88:'broken'},
                              {71:'openDb',78:'visit',86:'name',96:'count'},69,
                              {98:'[.next]',75:'[.error]',82:'[.error]',90:'[.error]',97:'[]'}),
                request=project(code,tests,{},14,
                    {23:'[.mine]',24:'[.file]',25:'[.live]',26:'[.error]'}),
                terminal=project(code,{57:'pair',61:None},{62:'terminal'},57,{66:'[]'},
                                 writes={58:'true',59:'flag'}),
                listing=project(row,{0:'mine',2:'different'},{},0,{5:'[.next]'}),
                count=project(count,{0:'mine',2:'same',5:'active',6:('first',0,1)},
                              {7:'space',9:'trim',10:'name',11:'save'}))


def options(code):
    require('options(move _1, move _5, const false, move _6)' in code[0][-1] and '::info(' in code[4][-1],True)
    require('::Ok(' in code[12][0],True)
    require(all('::from_residual(' in code[i][-1] for i in (5,10)),True)
    return project(code,{2:'bad',8:'failed',9:'printed'},{0:'parse',4:'info'},0,
                   {5:'[.error]',10:'[.error]',12:'[.done]',13:'[.next]'})


def clocks(c):
    wall,boot,cv = c['clock'],c['boottime'],c['cvResult']
    resolution, = re.findall(r'primitives::clock\(const (true|false)\)',c['wallTime'][0][-1])
    def clock_id(call):
        value, = re.findall(r'clock_gettime\(const (\d+)_i32, move _6\)',call)
        return value
    # cv maps a negative return to Err. Feed its actual arm into Try::branch.
    require(cv[0][0],'_2 = Lt(copy _1, const 0_i32);')
    require('transfer::cv(move _5)' in boot[3][-1],True)
    failed = project(cv,{0:'negative'},{},stops={2:'true',3:'false'})
    return dict(resolution=resolution,wallId=clock_id(wall[6][-1]),bootId=clock_id(boot[2][-1]),
        readWall=project(wall,{1:'useResolution',8:'failed'},
                         {3:'resolution',6:'clock',9:'error',11:'initialized',12:'done'}),
        checkBoot=failed,
        readBoot=project(boot,{5:'bootFailed negative'},{2:'clock',7:'initialized',8:'error',10:'done'}))


def report_text(up,who):
    # Only the three integer/string display modes in this release are
    # admitted. Literal runs have a length byte, arguments consume one slot.
    def fmt(pc,first,*names,code=up):
        # Display temporaries are built consecutively. Recover the order
        # in which Arguments::new actually receives them.
        order = [int(n)-first for n in re.findall(r'move _(\d+)',code[pc][0])]
        require(sorted(order),list(range(len(names))))
        args = [names[i] for i in order]
        value, = re.findall(r'const (b".*?"),',code[pc][-1])
        raw = ast.literal_eval(value)
        fields = []
        while raw != b'\0':
            tag,raw = raw[0],raw[1:]
            if 0 < tag < 128:
                fields.append(json.dumps(raw[:tag].decode()))
                raw = raw[tag:]
                continue
            arg,*args = args
            if tag==0xc0:
                fields.append(arg if arg=='unit' else 'toString '+arg)
            else:
                require((tag,raw[:3],raw[4:6]),(0xc3,b' \0\0',b'\2\0'))
                pad = {ord('h'):' ',ord('i'):'0'}[raw[3]]
                fields.append(f'two "{pad}" {arg}')
                raw = raw[6:]
        require(len(args),0)
        return ' ++ '.join(fields)
    def literal(pc):
        text, = re.findall(r'const (".*?")',' '.join(up[pc]))
        return text
    def noun(pc,n):
        key, = re.findall(r'(\d+): bb',up[pc][-1])
        return project(up,{pc:(f'{n} = {key}',int(key),0)},{},pc,
                       {i:literal(i) for i in (pc+1,pc+2)})
    threshold, = re.findall(r'Gt\(copy _94, const (\d+)_i64\)',up[73][2])
    newline, = re.findall(r"const ('.*?')",up[107][-1])
    return dict(quickText=fmt(92,93,'n',code=who),
                lineEnd=json.dumps(ast.literal_eval(newline)),stampText=fmt(68,86,'h','m','s'),dayText=fmt(79,104,'d','unit'),
                dayNoun=noun(74,'d'),dayThreshold=threshold,hoursText=fmt(85,118,'h','m'),
                unknownText=literal(89),countText=fmt(96,132,'n','unit'),userNoun=noun(91,'n'),
                loadIntro=literal(99),loadComma=literal(108),loadText=fmt(114,160,'whole','frac'))


def time_fields(c):
    # Each graph fixes the operands and their order. Project the divisors
    # independently so a change to only one quotient or remainder is visible.
    def divisors(*items):
        return re.findall(r'const (\d+)_[iu](?:32|64)', ' '.join(items))
    hms,up = c['hms'],c['uptime']
    wall = divisors(hms[0][-1],*hms[1])
    elapsed = divisors(up[73][1],*up[83][1:6])
    loads = divisors(up[110][-1],up[111][-1])
    require((len(wall),len(elapsed),len(loads)),(5,5,2))
    return dict(zip(('clockDay clockHour clockRest clockMinute clockSecond '
                     'elapsedDay elapsedRest elapsedHour elapsedTail elapsedMinute '
                     'loadWhole loadFraction').split(),wall+elapsed+loads))


def uptime_paths(c):
    code,row,load = c['uptime'],c['uptimeArg'],c['loadavg']
    require('uptime: extra operand' in code[15][-1] and '::Err(' in code[19][0],True)
    require('::wall_time()' in code[23][-1] and 'local_clock(' in code[29][-1],True)
    require(all('::from_residual(' in code[i][-1] for i in (24,30,123)),True)
    require('::ok(move _55)' in code[47][-1] and '::map::' in code[48][-1],True)
    require('::filter::' in code[71][-1] and '::is_none_or::' in code[122][-1],True)
    require(code[71][0],'_91 = copy _53;')
    require(code[122][0],'_172 = copy _53;')
    require('???? days ??:??' in code[89][-1],True)
    require('write_fd(const 1_i32, move _167)' in code[119][-1],True)
    require("uptime: couldn't get boot time" in code[126][-1],True)
    require('::Err(' in code[127][0] and '::Ok(' in code[128][0],True)
    field, = re.findall(r'copy \(_2\.([01]): i64\)',c['bootSeconds'][0][0])
    show, = re.findall(r'Ge\(move _3, const (\d+)_i64\)',c['showElapsed'][0][1])
    bad, = re.findall(r'Lt\(copy _2, const (\d+)_i64\)',c['badElapsed'][0][0])
    require('optional_regular(const "/proc/loadavg")' in code[32][-1],True)
    require('_36 = local_clock(move _37, move _175)' in code[29][-1],True)
    require('hms_utc(move _36)' in code[64][-1],True)
    require('parse_proc_loadavg(move _48)' in code[38][-1],True)
    require('uptime: invalid /proc/loadavg' in code[39][-1],True)
    require(all('::from_residual(' in code[i][-1] for i in (36,43,54,61)),True)
    require(all('::None;' in load[i][0] for i in (48,60)),True)
    require(load[3][1],'_9 = PtrMetadata(copy _1);')
    require(load[55][0],'_57 = copy _3;')
    comparison, = re.findall(r'_56 = (Lt|Le)\(move _57, copy _9\);',load[55][1])
    require(load[56][:2],['_60 = copy _3;','_61 = Lt(copy _60, copy _9);'])
    require(load[57][0],'_59 = &(*_1)[_60];')
    require('::is_ascii_whitespace(' in load[57][-1],True)
    require(load[50][0],'_34 = Mul(copy _34, const 10_u32);')
    require('::checked_mul(move _33, const 100_u32)' in load[62][-1],True)
    require('::checked_add(move _67, move _34)' in load[65][-1],True)
    require(all('::from_residual(' in load[i][-1] for i in (66,71)),True)
    require(code[17][-2],'_174 = const false;')
    require(code[18][:2],['_22 = const login::UTMP;','_174 = const true;'])
    require(code[20][0],'_17 = copy _174;')
    require('switchInt(copy _17)' in code[42][-1],True)
    require('::clock_boottime_timespec(' in code[45][-1],True)
    require('::None;' in code[46][0],True)
    require(code[57][2:6],['_69 = &_17;','_70 = &mut _53;','_71 = &_30;','_72 = &mut _57;'])
    require(row[0][:2],['_11 = no_retag copy ((*_1).0: &bool);','_3 = copy (*_11);'])
    require(row[1][0],'_4 = copy (_2.0: i16);')
    require(row[2][0],'_6 = copy (_2.1: i64);')
    positive, = re.findall(r'_5 = (Gt|Ge)\(copy _6, const 0_i64\);',row[2][1])
    require(row[3][:2],['_12 = no_retag copy ((*_1).2: &i64);','_8 = copy (*_12);'])
    op, = re.findall(r'_7 = core::num::<impl i64>::checked_(sub|add)\(move _8, move _6\)',row[3][-1])
    require('((*_1).1: &mut core::option::Option<i64>)' in row[4][0],True)
    require(row[4][1],'(*_13) = move _7;')
    require('::user_session(' in row[6][-1],True)
    increment, = re.findall(r'\(\*_14\) = Add\(copy \(\*_15\), const (\d+)_usize\);',row[8][-2])
    return dict(
        upOptions=options(code),seconds=('_sec','_nsec')[int(field)],show=show,bad=bad,
        wall=project(code,{22:'denied',28:'failed'},{23:'clock',29:'localTime'},20,
                     {24:'[.error]',30:'[.error]',32:'[.read]'}),
        duration=project(code,{72:'known',73:'days',74:'one'},{75:'day',76:'days',83:'time',89:'unknown'},
                         71,{91:'[.count]'}),
        average=project(code,{105:'more',106:'later'},{108:'separator',110:'divide',111:'remainder'},104,
                        {107:'[.newline]',117:'[.next]'}),
        finish=project(code,{121:'failed',125:'missing'},{119:'write',126:'unknown'},107,
                       {123:'[.error]',127:'[.error]',128:'[.done]'}),
        loads=project(code,{34:'failed',41:'bad'},{32:'read',38:'parse'},32,
                      {36:'[.error]',43:'[.error]',42:'[.next]'}),
        sources=project(code,{22:0,28:0,34:'failed',41:'bad',42:'live',52:'denied',53:'present',59:'broken'},
                        {29:'localTime',32:'read',38:'parse',45:'clock',50:'openDb',57:'visit'},20,
                        {36:'[.error]',43:'[.error]',54:'[.error]',61:'[.error]',64:'[.next]'}),
        within='<' if comparison=='Lt' else '≤',
        delimiter=project(load,{55:'more'},{},55,{56:'[.read]',61:'[]'}),
        fraction=project(load,{47:('empty',0,1),49:'one',55:'more',58:'space'},{50:'scale'},47,
                         {48:'[.error]',60:'[.error]',62:'[.next]'}),
        hundredths=project(load,{64:'mulFailed',69:'addFailed'},{62:'multiply',65:'add'},62,
                           {66:'[.error]',71:'[.error]',70:'[.next]'}),
        operand=project(code,{14:('zero',0,1),16:'one'},{17:'file',18:'live'},14,{15:'[.error]',20:'[]'}),
        initial=project(code,{42:'live'},{45:'clock',46:'absent'},42,{50:'[.openDb]'}),
        increment=increment,positive='>' if positive=='Gt' else '≥',age='now - stamp' if op=='sub' else 'now + stamp',
        boot=project(row,{0:'live',1:('boot',2,0),2:'positive',7:'active'},{3:'subtract',4:'save',8:'count'}))


def extract(c):
    take = c['selectSession']
    require(take[0][0],'_3 = copy (_2.6: &[u8]);')
    require('::user_session(move _5)' in take[0][-1],True)
    for pc,op in ((2,'::iter(copy _3)'),(3,'::rposition::'),(4,'const 0_usize'),
                  (5,'::index(move _3, move _13)'),(6,'::to_vec(move _12)'),(7,'::push(move _14, move _11)')):
        require(op in take[pc][-1],True)
    gate = c['filterSession']
    require('::session_exists(move _7)' in gate[5][-1],True)
    require('::call_mut(' in gate[13][-1],True)
    collect = project(take,{1:'active'},{3:'trim',7:'save'})
    def visitor(callback):
        return project(gate,{0:'live',2:'active',3:'nonpositive',7:'failed',9:'existsNow'},
                       {5:'probe',10:'error'},0,{13:callback})
    probe = c['session']
    require('kill(move _1, const 0_i32)' in probe[2][-1],True)
    require(re.findall(r'(\d+): bb',probe[6][-1]),['3','1'])
    def result(tag):
        return project(probe,{6:tag},{4:'found',8:'found',9:'absent',13:'error'},6)
    reply = f'(if err == 3 then {result(3)} else if err == 1 then {result(1)} else {result(5)})'
    pad, = re.findall(r'Ne\(copy _3, const (\d+)_u8\)',c['nonSpace'][0][1])
    step, = re.findall(r'Add\(copy _2, const (\d+)_usize\)',c['endIndex'][0][0])

    # Follow the visitor's error back through the record reader. The
    # two record layouts have different offsets before the callback.
    callback, = [i for i,b in enumerate(c['records']) if '::call_mut(' in b[-1]]
    require('_0 = records::<' in c['visit'][4][-1],True)
    def propagate(name,pc):
        code = c[name]
        require('::from_residual(' in code[pc+2][-1],True)
        return project(code,{pc:'failed'},{pc+2:'error'},pc,{pc+1:'[.next]'})
    for name,pc,flag in [('who',78,'move _193'),('who',143,'move _193'),('uptime',57,'copy _17')]:
        require('visit::<' in c[name][pc][-1] and ', '+flag+', move' in c[name][pc][-1],True)
    require('visit::<' in c['pinky'][88][-1] and 'const false' in c['pinky'][88][-1],True)
    require('_0 = records::<' in c['dump'][29][-1],True)
    require('::from_residual(' in c['dump'][30][-1],True)
    write, = [i for i,b in enumerate(c['dumpArg']) if '_0 = rustbox_sys::write_fd(' in b[-1]]
    fd, = re.findall(r'const (\d+)_i32',c['dumpArg'][write][-1])

    require('session_input(move _23, copy _193)' in c['who'][136][-1],True)
    require('session_input(const sessions::UTMP, const true)' in c['pinky'][81][-1],True)
    require('login_records(move _22, copy _17)' in c['uptime'][50][-1],True)
    db,login = c['sessionInput'],c['loginRecords']
    require('database_input(move _1, copy _2,' in db[0][-1],True)
    require('Operand::regular_size(move _10)' in db[8][-1],True)
    require('Option::<u64>::is_none(' in db[11][-1],True)
    require('session_input(move _1, copy _2)' in login[0][-1],True)
    require('for_sessions(' in login[11][-1] and 'for_streams(' in login[18][-1],True)
    pin,stat,reopen = c['pinFile'],c['size'],c['reopen']
    pinflags, = re.findall(r'open64\(move _10, const (\d+)_i32\)',pin[9][-1])
    require('stat(move _2)' in stat[9][-1],True)
    mask,kind = (re.search(r'const (\d+)_u32',op)[1] for op in stat[12][-3:-1])
    require(reopen[0][0],'_3 = copy ((*_1).0: i32);')
    require('_2 = proc_fd_cstr(move _3)' in reopen[0][-1],True)
    require('::as_ptr(move _6)' in reopen[1][-1],True)
    flags, = re.findall(r'const -100_i32, move _5, const (\d+)_i32',reopen[2][-1])
    p = c['users']
    require(p[14][0],'_19 = PtrMetadata(copy _17);')
    require(p[17][-2],'_66 = const false;')
    require(p[18][:2],['_21 = const login::UTMP;','_66 = const true;'])
    require('login_records(move _21, copy _66)' in p[20][-1],True)
    require('(move _33, move _66, move _34)' in p[27][-1],True)
    for pc,op in ((27,'visit::<'),(35,'::sort_unstable('),(41,'::next('),
                  (45,'write_fd(const 1_i32, move _54)'),(54,'write_fd(const 1_i32, move _59)')):
        require(op in p[pc][-1],True)
    for pc in (24,31,49,58):
        require('_0 = ' in p[pc][-1] and '::from_residual(' in p[pc][-1],True)
    require(p[48][0],'_61 = Add(copy _50, const 1_usize);')
    require(p[51][0],'_60 = Eq(move _61, move _62);')
    require('const b"\\n"' in p[52][0] and 'const b" "' in p[53][0],True)
    require(p[57][-1],'goto -> bb41;')
    return dict(pad=pad,step=step,rowWrites=row_writes(c),**framing(c['records'],callback),
        **who_paths(c['who'],c['whoArg'],c['whoCount'],c['pinky']),
        **clocks(c),**time_fields(c),**report_text(c['uptime'],c['who']),**uptime_paths(c),
        pinflags=pinflags,flags=flags,mask=mask,kind=kind,
        metadata=project(stat,{11:'failed'},{9:'stat',13:'error',16:'next'},9),
        connect=project(reopen,{3:'failed'},{0:'descriptor',5:'error',6:'next'}),
        admit=project(db,{2:'failed',4:'live',7:'present',10:'statFailed',14:'special'},
                      {0:'pin',5:'error',8:'stat',12:'error',16:'error',18:'next'}),
        confine=project(login,{2:'failed',9:'live',13:'denied',20:'denied'},
                        {5:'error',11:'sessions',15:'error',18:'streams',22:'error',24:'next'}),
        entry=options(p),
        visit=project(c['visit'],{2:'failed'},{4:'visit',5:'error'},2),
        records=propagate('records',callback+2),
        who=propagate('who',145),uptime=propagate('uptime',59),pinky=propagate('pinky',90),
        dump=project(c['dump'],{28:'failed'},{29:'visit',30:'error'},28),
        dumpFd=fd,
        probe=project(probe,{0:0,3:('success',0,1)},{4:'found'},0,{6:reply}),
        choose=visitor(collect),quickVisit=visitor('render mine same active first'),
        upVisit=visitor('visitBoot live false false active'),
        source=project(p,{14:('zero',0,1),16:('one',1,2)},{17:'file',18:'live'},14,
                       {15:'[.error]',20:'[.openDb]'}),
        scan=project(p,{22:('opened',0,1),26:'present',29:('complete',0,1)},
                     {27:'visit',35:'sort'},22,{24:'[.error]',31:'[.error]',41:'[.iterate]'}),
        send=project(p,{42:'more',47:('sent',0,1),51:'last',56:('ended',0,1)},
                     {45:'name',52:'newline',53:'space',54:'separator'},41,
                     {44:'[.done]',49:'[.error]',58:'[.error]',57:'[.iterate]'}))


def validate(arch,files,out):
    inputs = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn users(' in p.read_text()]
    names = {'users','records','who','whoArg','whoCount','uptime','uptimeArg','pinky','dump','dumpArg','report'}
    code,hits = group(inputs,arch,'ConsoleTools',len(names),__name__,names.__contains__)
    who_row.validate(arch,inputs,out,code['who'])
    more,closures = group(inputs+[p for p in files if p.name.startswith(('rustbox_sys-','rustbox_primitive_core-'))],None,'UsersPath',13,__name__)
    platform = {'session','pinFile','size','reopen','clock'}
    system,probes = group(files,arch,'Platform',len(platform),__name__,platform.__contains__)
    number = 56 if arch=='aarch64' else 257
    require(f'syscall(const {number}_i64,' in system['reopen'][2][-1],True)
    hits.update(probes)
    core = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    load,_ = group(core,None,'CoreTools',1,__name__,{'loadavg'}.__contains__)
    load_path.validate(arch,load,out)
    boot,bindings = group(files,arch,'FileBindings',1,__name__,{'boottime'}.__contains__)
    hits.update(bindings)
    code.update(boot)
    code.update(load)
    code.update(system)
    hits.update(closures)
    pc = 44 if arch=='aarch64' else 46
    flip = ('records',pc,f'bb{pc+2}',f'bb{pc+1}','recordResult true = [.error]')
    size = 400 if arch=='aarch64' else 384
    require(code['records'][0][0],f'_3 = [const 0_u8; {size}];')
    verify(arch,out,'UsersPath',code|more,hits,extract,'loadInput',(*changes,flip,
        ('records',(2,1),f'{size}_usize',f'{size-1}_usize','frame (width-1) 1 false = [.read,.advance]'),
        ('dumpArg',52,'1_i32','2_i32','dumpFd = 1')))
    # The other functions already have owners in the full release inventory.
    return {k:v for k,v in hits.items() if v[1]=='sessionInput'}


row_parts = ('line','host','display','suffix','newline')
changes = (
    ('report',99,'1: bb100','1: bb101','rowWrite true 5 = [.line,.host,.display,.suffix,.newline,.next]'),
    ('report',99,'0: bb101','0: bb100','rowWrite false 0 = [.done]'),
    *(('report',pc,f'1: bb{pc+2}',f'1: bb{pc+1}',
       f'rowWrite true {i} = [.'+',.'.join(row_parts[:i+1])+',.error]')
      for i,pc in enumerate((104,119,125,131,136))),
    ('uptime',(68,0),'move _86, move _87','move _87, move _86','stampText 1 2 3 = " 01:02:03  up "'),
    ('uptime',(85,0),'move _118, move _119','move _119, move _118','ageText 0 2 7 = " 2:07,  "'),
    ('uptime',(114,0),'move _160, move _161','move _161, move _160','averageText 1 2 = "1.02"'),
    ('uptime',107,r"'\n'",r"'\r'",r'uptimeText "" (some "") 1 "a" "b" "c" = "1 user,  load average: a, b, c\n"'),
    ('uptime',68,r'\x05  up ',r'\x05  Up ','stampText 0 1 2 = " 00:01:02  up "'),
    ('uptime',(73,2),'0_i64','1_i64','ageText 1 0 0 = "1 day,  0:00,  "'),
    ('uptime',(76,0),'"days"','"day"','ageText 2 0 1 = "2 days,  0:01,  "'),
    ('uptime',85,r'h\x02',r'i\x02','ageText 0 2 7 = " 2:07,  "'),
    ('uptime',91,'1: bb92','2: bb92','countText 1 = "1 user"'),
    ('uptime',114,r'i\x02',r'h\x02','averageText 1 2 = "1.02"'),
    ('uptime',108,'", "','"; "',r'uptimeText "" none 0 "a" "b" "c" = "???? days ??:??,  0 users,  load average: a, b, c\n"'),
    ('hms',0,'86400_i64','86399_i64','wallParts (-1) = (23,59,59)'),
    ('hms',(1,1),'3600_u32','3601_u32','wallParts 3600 = (1,0,0)'),
    ('hms',(1,3),'3600_u32','3601_u32','wallParts 3600 = (1,0,0)'),
    ('hms',(1,4),'60_u32','61_u32','wallParts 60 = (0,1,0)'),
    ('hms',(1,6),'60_u32','61_u32','wallParts 60 = (0,1,0)'),
    ('uptime',(73,1),'86400_i64','86401_i64','elapsedParts 86400 = (1,0,0)'),
    ('uptime',(83,1),'86400_i64','86401_i64','elapsedParts 86400 = (1,0,0)'),
    ('uptime',(83,2),'3600_i64','3601_i64','elapsedParts 3600 = (0,1,0)'),
    ('uptime',(83,4),'3600_i64','3601_i64','elapsedParts 3600 = (0,1,0)'),
    ('uptime',(83,5),'60_i64','61_i64','elapsedParts 60 = (0,0,1)'),
    ('uptime',110,'100_u32','101_u32','loadParts 100 = (1,0)'),
    ('uptime',111,'100_u32','101_u32','loadParts 100 = (1,0)'),
    ('wallTime',0,'const false','const true','useResolution = false'),
    ('clock',1,'0: bb5','0: bb2','readWall false = [.clock,.initialized,.done]'),
    ('clock',6,'0_i32','1_i32','wallId = 0'),
    ('clock',8,'otherwise: bb9','otherwise: bb11','readWall true = [.clock,.error]'),
    ('clock',8,'0: bb11','0: bb9','readWall false = [.clock,.initialized,.done]'),
    ('cvResult',0,'otherwise: bb1','otherwise: bb3','bootFailed true = true'),
    ('boottime',2,'7_i32','0_i32','bootId = 7'),
    ('boottime',5,'1: bb8','1: bb7','readBoot true = [.clock,.error]'),
    ('boottime',5,'0: bb7','0: bb8','readBoot false = [.clock,.initialized,.done]'),
    ('whoArg',10,'2: bb16','2: bb140','saveBoot true (-2^63) = some (-2^63)'),
    ('whoArg',10,'5: bb13','5: bb12','renderer 5 [112] false false false = 5'),
    ('whoArg',10,'otherwise: bb140','otherwise: bb16','renderer 4 [] true false true = 0'),
    ('whoArg',18,'bb28','bb19','renderer 7 [] true false false = 0'),
    ('whoArg',21,'bb22','bb23','renderer 7 [] false true true = 7'),
    ('whoArg',19,'bb20','bb21','renderer 7 [] true false true = 7'),
    *(('whoArg',pc,f'{flag}_u8','0_u8',f'renderer {kind} [{flag}] false false true = {dest}')
      for pc,flag,kind,dest in ((23,117,7,7),(60,98,2,2),(67,116,3,3),(75,114,1,1),
                                ((102,1),100,8,5),((107,1),108,6,5),((112,1),112,5,5))),
    ('who',151,'bb167','bb152','infer false true false false true = []'),
    ('who',151,'bb152','bb167','infer true false true false true = [.save]'),
    ('who',156,'bb168','bb157','infer true true false true true = []'),
    ('who',157,'bb168','bb158','infer true true false false false = []'),
    ('who',17,'bb18','bb15','request 2 2 1 97 109 105 = [.mine]'),
    ('who',18,'bb15','bb19','request 2 3 1 97 109 105 = [.error]'),
    ('who',19,'bb15','bb20','request 2 2 2 97 109 105 = [.error]'),
    ('who',20,'97: bb21','98: bb21','request 2 2 1 97 109 105 = [.mine]'),
    ('who',21,'109: bb22','110: bb22','request 2 2 1 97 109 105 = [.mine]'),
    ('who',22,'105: bb23','106: bb23','request 2 2 1 97 109 105 = [.mine]'),
    ('who',57,'bb58','bb59','tty true false = [.terminal]'),
    ('who',61,'bb62','bb65','tty false true = [.terminal]'),
    ('whoArg',0,'bb1','bb5','whoLine true true = []'),
    ('whoArg',2,'bb3','bb4','whoLine true true = []'),
    ('whoArg',2,'bb4','bb3','whoLine true false = [.next]'),
    ('whoCount',0,'bb1','bb4','render true false true true = []'),
    ('whoCount',2,'bb13','bb3','render true false true true = []'),
    ('whoCount',5,'bb12','bb6','render false true false true = []'),
    ('whoCount',6,'bb7','bb8','render false true true false = [.space,.trim,.name,.save]'),
    ('who',2,'bb5','bb4','whoEntry true false false = [.parse,.error]'),
    ('who',8,'bb10','bb9','whoEntry false true true = [.parse,.info,.error]'),
    ('who',9,'bb12','bb13','whoEntry false false true = [.parse,.info,.done]'),
    ('who',(70,0),'0_usize','1_usize','countStart = 0'),
    ('whoCount',(11,-2),'1_usize','2_usize','countStep = 1'),
    ('whoCount',7,'32_u8','9_u8','countSpace = 32'),
    ('who',92,'# users=','# users ',r'quickText 12 = "\n# users=12\n"'),
    ('who',69,'bb70','bb98','quickPath true true false false false = [.openDb,.error]'),
    ('who',74,'bb78','bb77','quickPath true false true true false = [.openDb,.visit,.error]'),
    ('who',80,'bb82','bb81','quickPath true false true true false = [.openDb,.visit,.error]'),
    ('who',88,'bb90','bb89','quickPath true false false false true = [.openDb,.name,.error]'),
    ('who',104,'bb118','bb105','whoClock false false true true true = [.next]'),
    ('who',105,'bb118','bb106','whoClock true true false true true = [.next]'),
    ('who',106,'bb110','bb107','whoClock true false true false true = [.clock,.error]'),
    ('who',108,'bb117','bb109','whoClock true false false false true = [.next]'),
    ('who',113,'bb115','bb114','whoClock true false false true true = [.clock,.error]'),
    ('pinky',50,'bb58','bb51','pinkyClock true true = [.next]'),
    ('pinky',54,'bb56','bb55','pinkyClock false true = [.clock,.error]'),
    ('pinFile',9,'2621440_i32','524288_i32','pinFlags = 2621440'),
    ('size',11,'bb13','bb12','metadata true = [.stat,.error]'),
    ('size',(12,-2),'32768_u32','4096_u32','regular 4096 = false'),
    ('reopen',2,'524288_i32','524289_i32','readFlags = 524288'),
    ('reopen',3,'bb4','bb6','connect true = [.descriptor,.error]'),
    ('reopen',3,'bb6','bb4','connect false = [.descriptor,.next]'),
    ('sessionInput',2,'bb5','bb4','admit true true false false false = [.pin,.error]'),
    ('sessionInput',4,'bb18','bb7','admit false false true false true = [.pin,.next]'),
    ('sessionInput',4,'bb7','bb18','admit false true true false true = [.pin,.stat,.error]'),
    ('sessionInput',7,'bb18','bb8','admit false true false true true = [.pin,.next]'),
    ('sessionInput',10,'bb12','bb11','admit false true true true false = [.pin,.stat,.error]'),
    ('sessionInput',14,'bb15','bb17','admit false true true false true = [.pin,.stat,.error]'),
    ('sessionInput',14,'bb17','bb15','admit false true true false false = [.pin,.stat,.next]'),
    ('loginRecords',2,'bb5','bb4','confine true true false = [.error]'),
    ('loginRecords',9,'bb17','bb10','confine false false false = [.streams,.next]'),
    ('loginRecords',9,'bb10','bb17','confine false true false = [.sessions,.next]'),
    ('loginRecords',13,'bb15','bb14','confine false true true = [.sessions,.error]'),
    ('loginRecords',20,'bb22','bb21','confine false false true = [.streams,.error]'),
    ('users',2,'1: bb5','1: bb4','entry true false false = [.parse,.error]'),
    ('users',8,'1: bb10','1: bb9','entry false true true = [.parse,.info,.error]'),
    ('users',9,'bb12','bb13','entry false false true = [.parse,.info,.done]'),
    ('users',9,'bb13','bb12','entry false false false = [.parse,.info,.next]'),
    ('records',(1,0),'0_usize','1_usize','reset = 0'),
    ('records',6,'bb9','bb8','frame 1 0 true = [.read,.error]'),
    ('records',8,'bb15','bb11','frame 0 1 false = [.read,.advance]'),
    ('records',11,'bb12','bb14','frame 1 0 false = [.read,.truncated]'),
    ('records',11,'bb14','bb12','frame 0 0 false = [.read,.done]'),
    ('pinky',90,'bb92','bb91','pinkyResult true = [.error]'),
    ('dump',28,'bb30','bb29','dumpStart true = [.error]'),
    ('nonSpace',(0,1),'32_u8','9_u8','keep 32 = false'),
    ('endIndex',(0,0),'1_usize','0_usize','endPos 31 = 32'),
    ('selectSession',1,'bb9','bb2','choose false false true true = []'),
    ('filterSession',0,'bb13','bb1','choose true false false false = [.trim,.save]'),
    ('filterSession',3,'bb13','bb5','choose true true true false = [.trim,.save]'),
    ('filterSession',9,'bb15','bb12','choose true true false false = [.probe]'),
    ('filterSession',9,'bb12','bb15','choose true true false true = [.probe,.trim,.save]'),
    ('filterSession',7,'bb10','bb9','gate true true false true true = [.probe,.error]'),
    ('visit',2,'bb5','bb4','start true = [.error]'),
    ('who',145,'bb147','bb146','whoResult true = [.error]'),
    ('uptime',2,'1: bb5','1: bb4','upOptions true false false = [.parse,.error]'),
    ('uptime',8,'1: bb10','1: bb9','upOptions false true false = [.parse,.info,.error]'),
    ('uptime',9,'bb12','bb13','upOptions false false true = [.parse,.info,.done]'),
    ('uptime',22,'1: bb24','1: bb23','wall true false = [.error]'),
    ('uptime',28,'1: bb30','1: bb29','wall false true = [.clock,.error]'),
    ('bootSeconds',(0,0),'_2.0','_2.1','seconds 1 2 = 1'),
    ('showElapsed',(0,1),'0_i64','1_i64','visible 0 = true'),
    ('badElapsed',(0,0),'0_i64','1_i64','unavailable 0 = false'),
    ('uptime',72,'0: bb89','0: bb73','duration false false false = [.unknown,.count]'),
    ('uptime',73,'bb74','bb83','duration true true true = [.day,.time,.count]'),
    ('uptime',74,'1: bb75','1: bb76','duration true true true = [.day,.time,.count]'),
    ('uptime',105,'0: bb107','0: bb106','average false false = [.newline]'),
    ('uptime',106,'bb108','bb110','average true true = [.separator,.divide,.remainder,.next]'),
    ('uptime',121,'1: bb123','1: bb122','finish true false = [.write,.error]'),
    ('uptime',125,'bb126','bb128','finish false true = [.write,.unknown,.error]'),
    ('uptime',125,'bb128','bb126','finish false false = [.write,.done]'),
    ('uptime',34,'1: bb36','1: bb35','loads true false = [.read,.error]'),
    ('uptime',28,'0: bb29','0: bb32','sources false false true true true false = [.localTime,.read,.parse,.clock,.openDb,.error]'),
    ('uptime',52,'1: bb54','1: bb53','sources false false false true true false = [.localTime,.read,.parse,.openDb,.error]'),
    ('uptime',53,'1: bb57','1: bb56','sources false false false false true true = [.localTime,.read,.parse,.openDb,.visit,.error]'),
    ('uptime',53,'0: bb56','0: bb57','sources false false true false false false = [.localTime,.read,.parse,.clock,.openDb,.next]'),
    ('uptime',41,'1: bb43','1: bb42','loads false true = [.read,.parse,.error]'),
    ('loadavg',47,'bb48','bb49','fraction true false false false = [.error]'),
    ('loadavg',49,'bb50','bb51','fraction false true false false = [.scale,.next]'),
    ('loadavg',(55,1),'Lt(','Le(','delimiter (within 1 1) = []'),
    ('loadavg',55,'0: bb61','0: bb56','delimiter (within 1 1) = []'),
    ('loadavg',55,'bb56','bb61','delimiter (within 0 1) = [.read]'),
    ('loadavg',58,'bb60','bb59','fraction false false true false = [.error]'),
    ('loadavg',64,'bb66','bb65','hundredths true false = [.multiply,.error]'),
    ('loadavg',69,'bb71','bb70','hundredths false true = [.multiply,.add,.error]'),
    ('uptime',14,'0: bb18','0: bb17','operand true false = [.live]'),
    ('uptime',16,'bb15','bb17','operand false false = [.error]'),
    ('uptime',42,'bb45','bb46','initial true = [.clock,.openDb]'),
    ('uptime',42,'bb46','bb45','initial false = [.absent,.openDb]'),
    ('uptimeArg',0,'bb6','bb1','visitBoot true true true false = []'),
    ('uptimeArg',0,'bb1','bb6','visitBoot false true true false = [.subtract,.save]'),
    ('uptimeArg',1,'2: bb2','3: bb2','visitBoot false true true false = [.subtract,.save]'),
    ('uptimeArg',2,'bb6','bb3','visitBoot false true false false = []'),
    ('uptimeArg',(2,1),'Gt(','Ge(','observeBoot 100 false (some 60) (true,0) = some 60'),
    ('uptimeArg',3,'checked_sub','checked_add','observeBoot 100 false none (true,40) = some 60'),
    ('uptimeArg',3,'bb4','bb6','observeBoot 100 false (some 20) (true,40) = some 60'),
    ('uptimeArg',7,'bb9','bb8','visitBoot true false false false = []'),
    ('uptime',59,'bb61','bb60','uptimeResult true = [.error]'),
    ('uptimeArg',(8,-2),'1_usize','2_usize','increment = 1'),
    ('filterSession',9,'bb15','bb12','upVisit true true false false false = [.probe]'),
    ('filterSession',7,'bb10','bb9','upVisit true true false true true = [.probe,.error]'),
    ('session',6,'bb7','bb8','probe false 5 = [.error]'),
    ('session',6,'bb8','bb7','probe false 1 = [.found]'),
    ('session',6,'bb9','bb8','probe false 3 = [.absent]'),
    ('session',3,'bb4','bb5','probe true 5 = [.found]'),
    ('users',14,'bb18','bb17','source true false = [.live,.openDb]'),
    ('users',16,'bb17','bb15','source false true = [.file,.openDb]'),
    ('users',16,'bb15','bb17','source false false = [.error]'),
    ('users',22,'bb24','bb23','scan false true true = [.error]'),
    ('users',26,'bb27','bb34','scan true true true = [.visit,.sort,.iterate]'),
    ('users',26,'bb34','bb27','scan true false true = [.sort,.iterate]'),
    ('users',29,'bb31','bb30','scan true true false = [.visit,.error]'),
    ('users',42,'bb44','bb43','send false true true true = [.done]'),
    ('users',47,'bb49','bb48','send true false false true = [.name,.error]'),
    ('users',51,'bb53','bb52','send true true false true = [.name,.space,.separator,.iterate]'),
    ('users',51,'bb52','bb53','send true true true true = [.name,.newline,.separator,.iterate]'),
    ('users',56,'bb58','bb57','send true true true false = [.name,.newline,.separator,.error]'),
    ('users',56,'bb57','bb58','send true true false true = [.name,.space,.separator,.iterate]'))
