"""Read column's placement, row budget and publication order from release MIR."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    p = c['textArg']
    # Recover the length expression from the four operands, before any append.
    def expression(ops,values,dest):
        for op in ops:
            m = re.fullmatch(r'_(\d+) = (Add|Sub|Mul)\((?:copy|move) _(\d+), (?:copy|move) _(\d+)\);',op)
            if m:
                out,kind,left,right = m.groups()
                symbol = dict(Add='+',Sub='-',Mul='*')[kind]
                values[out] = f'({values[left]} {symbol} {values[right]})'
        return values[dest]
    cmp,local,limit = re.fullmatch(r'_267 = (Gt|Ge)\(move _(\d+), const (\d+)_usize\);',p[223][1]).groups()
    total = expression(p[222]+p[223],{'271':'used','273':'pad','274':'sep','276':'len'},local)
    unit,advance,multiple = re.findall(r'const (\d+)_usize',' '.join(p[177]))
    op, = re.findall(r'= (Sub|Add)\(',p[233][0])
    def number(block):
        n, = re.findall(r'const (\d+)_(?:u8|usize)',' '.join(block))
        return n
    def symbol(line,choices):
        key, = [k for k in choices if k in line]
        return choices[key]
    bound = number(p[182])
    grid = project(p,{178:'table'},{},178,{179:number(p[179]),180:f'min n (max {bound} (room / stride))'})
    return dict(
        asTable=project(p,{27:'table'},{},27,{28:'true',30:'header'}),
        config=project(p,{39:'invalid',46:'header'},{36:'setting',40:'fallback',43:'defaultWidth',
                       47:'header',50:'push'},35,{41:'[.error]',53:'[.file]'}),
        positive=symbol(c['positive'][0][1],{'Gt(':'>','Ge(':'≥'}),
        comma=number(c['comma'][0]),
        boundary=project(c['split'],{0:'table'},{},0,{2:'false',3:'(if custom then found else space)'}),
        measure=project(c['width'],{2:'empty'},{4:'scan',5:'width'},2,{6:'[.next]'}),
        enlarge=symbol(p[173][0],{'::max(':'max','::min(':'min'}),
        grow=symbol(c['width'][5][1],{'Add(':'+','Sub(':'-'}),columns=grid,
        rowCharge=number(p[121][:1]),fieldCharge=number(p[139][:1]),
        entry=project(p,{1:0,268:'bad',9:'failed',10:'printed',16:'denied'},
                      {3:'parse',7:'info',14:'env'},stops={5:'[.error]',11:'[.error]',13:'[.done]',
                                                          17:'[.locale]',18:'[.error]'}),
        collect=project(p,{68:'more',72:'failed',151:'empty'},{69:'openFile'},68,
                        {74:'[.error]',77:'[.read]',152:'[.done]',153:'[.measure]'}),
        record=project(p,{79:'failed',80:'more',83:0,112:'keep',117:'blank',121:'large'},
                       {77:'read',121:'budget'},77,
                       {67:'[.file]',81:'[.error]',123:'[.error]',124:'[.split]',146:'[.next]'}),
        field=project(p,{130:'more',131:'table',134:'spaces',136:'empty',139:'large'},
                      {132:'save',139:'budget',143:'copy'},130,
                      {77:'[.read]',129:'[.next]',142:'[.error]'}),
        cell=project(p,{202:'more',203:'table',208:'across',213:'present',217:'table',218:'another',
                        223:'large',238:'failed'},
                     {204:'field',209:'across',210:'down',219:'separator',223:'check',227:'pad',228:'between',
                      230:'data',232:'width',234:'lf',236:'write'},202,
                     {190:'[.row]',201:'[.next]',225:'[.error]',240:'[.error]'}),
        across=expression(p[209],{'233':'i','247':'j','255':'nc'},'253'),
        down=expression(p[210],{'233':'i','247':'j','220':'nr'},'253'),
        limit=limit,op='>' if cmp=='Gt' else '≥',total=total,minus='-' if op=='Sub' else '+',
        unit=unit,advance=advance,multiple=multiple)


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn console_more::text(' in p.read_text()]
    c,_ = group([app],None,'ConsoleTools',1,__name__,{'textArg'}.__contains__)
    helpers,_ = group([app],None,'ColumnPath',13,__name__)
    c.update(helpers)
    p = c['textArg']
    for pc,part in ((3,'options('),(7,'::info('),(14,'::confine('),(26,'promoted[3]'),(29,'const 78_u8'),(30,'::is_some('),
                    (32,'const 115_u8'),(33,'const 111_u8'),(34,'const b"  "'),(35,'const 99_u8'),
                    (36,'console_more::count'),(40,'::or_else'),(45,'const 78_u8'),(43,'const 80_usize'),
                    (69,'filter_input('),(77,'Records::next('),(81,'::from_residual('),
                    (115,'::trim_ascii('),(121,'Gt(move _148, const 33554432_usize)'),
                    (132,'::push('),(139,'Gt(move _169, const 33554432_usize)'),(143,'::push('),(161,'::max('),(173,'::max('),
                    (162,'::resize('),(165,'::zip::'),(172,'width('),(174,'(*_200) = move _202'),
                    (181,'Div(copy _45, move _216)'),(182,'::clamp('),(185,'::div_ceil('),(187,'promoted[2]'),(192,'::clear('),
                    (194,'_236 = const 0_usize'),(196,'_237 = '),(198,'_237 = copy _213'),
                    (205,'::index(move _249, copy _247)'),(206,'::index(move _252, copy _247)'),
                    (209,'_255 = copy _213'),(212,'::get::<usize>'),(216,'_263 = copy _206'),
                    (218,'Gt(copy _247, const 0_usize)'),(219,'_264 = copy _41'),(220,'const b""'),
                    (221,'_271 = alloc::vec::Vec::<u8>::len('),(222,'_273 = copy _236'),
                    (222,'_275 = copy _264; _274 = PtrMetadata(copy _275)'),
                    (222,'_276 = alloc::vec::Vec::<u8>::len(copy _262)'),
                    (224,'"padded column row exceeds 32 MiB"'),(225,'::Err('),
                    (227,'Add(move _281, move _236)'),(228,'::extend_from_slice(move _284, move _264)'),
                    (229,'::deref(copy _262)'),(230,'::extend_from_slice(move _286, move _287)'),
                    (232,'width(move _289, copy _26)'),(234,'const 10_u8'),(236,'write_fd(const 1_i32,'),
                    (240,'::from_residual(')):
        require(part in ' '.join(p[pc]),True)
    changes = [
        (268,'bb5','bb269','entry true false false false = [.parse,.error]'),
        (27,'bb29','bb28','asTable false false = false'),
        (27,'bb28','bb29','asTable true false = true'),
        (39,'bb41','bb40','config true false = [.setting,.error]'),
        (46,'bb47','bb52','config false true = [.setting,.fallback,.defaultWidth,.header,.push,.file]'),
        ((121,0),'32_usize','0_usize','charge 0 1 0 = 33'),
        ((139,0),'32_usize','0_usize','charge 0 1 1 = 65'),
        (173,'::max','::min','enlarge 1 2 = 2'),
        (178,'bb180','bb179','columns false 4 16 8 = 2'),
        ((179,0),'1_usize','2_usize','columns true 2 16 8 = 1'),
        (182,'1_usize','0_usize','columns false 1 1 8 = 1'),
        (72,'bb74','bb73','collect true true false = [.openFile,.error]'),
        (151,'bb153','bb152','collect false false false = [.measure]'),
        (79,'bb81','bb80','record true true false false false = [.read,.error]'),
        (112,'bb113','bb114','record false true true true false = [.read,.budget,.split]'),
        (121,'bb122','bb124','record false true false false true = [.read,.budget,.error]'),
        (134,'bb138','bb135','field true true false true false = [.budget,.copy,.next]'),
        (136,'bb137','bb139','field true true true true false = [.next]'),
        (139,'bb140','bb141','field true false false false true = [.budget,.error]'),
        (208,'bb209','bb210','cell true false true true false true false = [.across,.check,.error]'),
        (213,'bb215','bb214','cell true false false false false false false = [.down,.lf,.write,.row]'),
        (218,'bb219','bb220','cell true true false true true true false = [.field,.separator,.check,.error]'),
        (223,'bb224','bb226','cell true true false false false true false = [.field,.check,.error]'),
        (238,'bb240','bb239','cell false false false false false false true = [.lf,.write,.error]'),
        ((223,1),'Gt','Ge','reject 33550336 0 4095 1 = false'),
        ((223,0),'_276','_273','reject 33550336 0 4096 1 = true'),
        ((222,1),'Add','Sub','reject 33554431 1 0 1 = true'),
        ((222,4),'Add','Sub','reject 33554431 0 2 0 = true'),
        ((233,0),'Sub','Add','pending 8 1 = 7'),
        ((177,1),'8_usize','4_usize','step 5 = 8'),
        ((209,1),'Mul','Add','index true 0 1 2 3 = 1'),
        ((210,0),'Mul','Add','index false 1 0 2 3 = 1')]
    cases = [('textArg',*row) for row in changes] + [
        ('positive',(0,1),'Gt','Ge','positive 0 = false'),
        ('comma',(0,1),'44_u8','32_u8','heading 44 = true'),
        ('split',0,'bb1','bb2','boundary true true false true = true'),
        ('width',2,'bb4','bb3','measure false = [.scan,.width,.next]'),
        ('width',(5,1),'Add','Sub','grow 1 1 = 2')]
    verify(arch,out,'ColumnPath',c,{},extract,'arguments',cases)
