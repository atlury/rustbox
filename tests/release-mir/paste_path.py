"""Read paste's delimiter, serial and parallel merge decisions from release MIR."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    p,d = c['paste'],c['delimiters']
    def path(start,tests,labels,stops,code=p):
        return project(code,tests,labels,start,{pc:'[.'+event+']' for pc,event in stops.items()})
    def number(block):
        value, = re.findall(r'(\d+)_u8',' '.join(block))
        return value
    def arithmetic(block):
        kind, = re.findall(r'= (Add|Sub)\(',' '.join(block))
        return '+' if kind=='Add' else '-'
    escape = 'some b'
    for byte,pc in re.findall(r'(\d+): bb(\d+)',d[12][-1]):
        body = d[int(pc)]
        result = 'none' if '::None' in body[0] else 'some '+number(body)
        escape = f'if b == {byte} then {result} else {escape}'
    return dict(
        entry=path(0,{2:'bad',8:'failed',9:'printed',19:'invalid'},{0:'parse',4:'info',17:'list'},
                   {5:'error',10:'error',12:'done',20:'input',21:'error'}),
        inputs=path(27,{28:'empty',35:'failed',41:'serial'},{29:'stdin',33:'pin'},
                    {37:'error',42:'serial',107:'parallel'}),
        delimiter=project(p,{24:'zero'},{},24,{25:number(p[25]),26:number(p[26])}),
        token=path(5,{5:'more',6:('slash',92,0),10:'missing',12:0,28:'empty'},
                   {7:'slash',12:'decode',25:'push',29:'blank'},{4:'next',13:'error',32:'done'},d),
        escape=escape,inc=arithmetic(p[84]),dec=arithmetic(p[150]),
        file=path(48,{48:'more',51:'failed',104:'bad'},{49:'openFile'},
                  {52:'report',53:'input',105:'error',106:'done'}),
        diagnostic=path(59,{59:'more',63:'failed'},{60:'report',67:'mark'},
                        {58:'next',47:'next',65:'error'}),
        run=path(68,{70:'failed',71:'more',74:'first',76:'someSep',79:'bad',96:'bad'},
                 {68:'read',77:'sep',86:'cycle',94:'finish'},
                 {72:'error',81:'error',87:'data',98:'error',47:'next'}),
        write=path(87,{90:'bad'},{88:'write'},{68:'next',92:'error'}),
        openColumn=path(115,{115:'more',118:'dash',119:'shared',126:'failed',132:'dash'},
                        {120:'reuse',124:'openFile',130:'input',133:'save',135:'column'},
                        {114:'next',128:'error',139:'parallel'}),
        field=path(148,{148:'later',153:'someSep',160:'failed',161:'more'},
                   {154:'sep',158:'read',165:'data',166:'mark'},{146:'next',162:'error'}),
        finish=path(149,{149:'live',174:'failed'},{169:'finish',172:'publish'},
                    {140:'next',170:'done',176:'error'}))


def validate(arch,files,out):
    app, = [f for f in files if f.name.startswith('rustbox_primitives-') and 'fn paste::run(' in f.read_text()]
    c,_ = group([app],None,'TextStreams',2,__name__,{'paste','delimiters'}.__contains__)
    p,d = c['paste'],c['delimiters']
    for pc,part in ((0,'options('),(14,'::last('),(15,'const b"\\t"'),(17,'delimiters('),
                    (23,'promoted[3]'),(29,'const b"-"'),(33,'confine('),(40,'promoted[2]'),
                    (42,'_48 = const false'),(49,'filter_input('),(54,'_82 = const 0_usize; _83 = const true'),
                    (60,'write_fd(const 2_i32'),(67,'_48 = const true'),(68,'Records::next('),
                    (75,'_94 = copy _82'),(86,'Rem(move _104, move _105)'),(87,'_83 = const false'),
                    (105,'exit(const 1_i32'),(109,'::None'),(116,'promoted[1]'),(120,'::push('),
                    (123,'::len('),(124,'filter_input('),(131,'promoted[0]'),(133,'::Some(copy _142)'),
                    (135,'::push('),(140,'::clear('),(141,'_161 = const false'),(148,'Gt(copy _171, const 0_usize)'),
                    (152,'Rem(move _177, move _178)'),(157,'::index_mut('),(158,'Records::next('),
                    (165,'::extend_from_slice('),(166,'_161 = const true'),(169,'_200 = copy _28')):
        require((pc,part in ' '.join(p[pc])),(pc,True))
    for pc in (77,88,94,172):
        require('write_fd(const 1_i32' in ' '.join(p[pc]),True)
    require('::None' in ' '.join(d[29]),True)
    changes = [
        (2,'bb5','bb4','entry true false false false = [.parse,.error]'),
        (9,'bb12','bb13','entry false false true false = [.parse,.info,.done]'),
        (19,'bb21','bb20','entry false false false true = [.parse,.info,.list,.error]'),
        (24,'bb25','bb26','delimiter true = 0'),
        (28,'bb29','bb31','inputs true false false = [.stdin,.pin,.parallel]'),
        (35,'bb37','bb36','inputs false true false = [.pin,.error]'),
        (41,'bb42','bb107','inputs false false true = [.pin,.serial]'),
        (51,'bb52','bb53','file true true false = [.openFile,.report]'),
        (104,'bb105','bb106','file false false true = [.error]'),
        (59,'bb61','bb60','diagnostic false false = [.mark,.next]'),
        (63,'bb65','bb64','diagnostic true true = [.report,.error]'),
        (70,'bb72','bb71','run true true false false false = [.read,.error]'),
        (74,'bb87','bb75','run false true true true false = [.read,.data]'),
        (76,'bb83','bb77','run false true false false false = [.read,.cycle,.data]'),
        (79,'bb81','bb80','run false true false true true = [.read,.sep,.error]'),
        (90,'bb92','bb91','write true = [.write,.error]'),
        (96,'bb98','bb97','run false false false false true = [.read,.finish,.error]'),
        (118,'bb119','bb122','openColumn true true true false = [.reuse,.next]'),
        (126,'bb128','bb127','openColumn true false false true = [.openFile,.error]'),
        (132,'bb133','bb134','openColumn true true false false = [.openFile,.input,.save,.column,.next]'),
        (148,'bb157','bb150','field false true false false = [.read,.next]'),
        (153,'bb154','bb156','field true true false false = [.sep,.read,.next]'),
        (160,'bb162','bb161','field false false true true = [.read,.error]'),
        (161,'bb164','bb167','field false false false true = [.read,.data,.mark,.next]'),
        (149,'bb170','bb169','finish false false = [.done]'),
        (174,'bb176','bb175','finish true true = [.finish,.publish,.error]'),
        ((84,0),'Add','Sub','advance 0 2 = 1'),((150,1),'Sub','Add','slot 1 3 = 0')]
    tokens = [(6,'92:','91:','token true true false false = [.slash,.decode,.push,.next]'),
              (10,'bb13','bb12','token true true true false = [.slash,.error]'),
              (28,'bb29','bb31','token false false false true = [.blank,.done]'),
              (12,'48:','49:','escape 48 = none'),((17,0),'9_u8','8_u8','escape 116 = some 9')]
    verify(arch,out,'PastePath',c,{},extract,'options',
           [('paste',*row) for row in changes]+[('delimiters',*row) for row in tokens])
