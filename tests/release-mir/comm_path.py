"""Read comm's input ordering, merge choices and failure exits."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    p = c['comm']
    def path(start,tests,labels,stops):
        return project(p,tests,labels,start,{pc:'[.'+event+']' for pc,event in stops.items()})
    def number(pc):
        value, = re.findall(r'const (\d+)_u(?:size|8)',' '.join(p[pc]))
        return value
    columns = {pc:'some '+number(pc) for pc in range(91,97) if pc!=93}
    columns[93] = '(match cmp with '+ ' '.join(
        '| .'+key+' => '+project(p,{93:tag},{},93,columns)
        for key,tag in [('lt',255),('eq',0),('gt',1)])+')'
    return dict(
        entry=path(0,{2:'bad',8:'failed',9:'printed',15:('pair',2,0),20:'conflict'},
                   {0:'parse',4:'info',19:'check'},{5:'error',10:'error',12:'done',17:'error',21:'error',28:'pin'}),
        different='!' if '::ne(' in c['different'][1][-1] else '',
        nul=project(c['separator'],{1:'empty'},{},1,{2:'true',3:'false'}),
        orderFlag=project(c['orderFlag'],{0:('check',128,0)},{},0,{1:'true',2:'uncheck'}),
        publish=project(p,{100:'showRow'},{},100,{128:'false',101:'true'}),
        total=project(p,{184:'requested'},{},184,{218:'false',185:'true'}),
        visible='!' if 'Not(' in c['visible'][2][0] else '',
        inputs=path(28,{30:'failed',37:'first',42:'shared',46:'second'},
                    {28:'pin',35:'openFile',44:'openFile'},{32:'error',39:'error',48:'error',52:'ready'}),
        initial=path(74,{74:'more',81:'failed'},{79:'read',85:'save'},{73:'next',76:'ready',83:'error'}),
        delimiter=project(p,{55:'zero'},{},55,{56:number(56),57:number(57)}),
        choose=project(p,{86:'left',87:'right',88:'left',89:'right'},{},86,{**columns,182:'none'}),
        refresh=project(p,{133:('both',2,0),135:'different'},{},133,{136:'false',139:'true'}),
        tabs=path(105,{105:'more',106:'enabled',110:'failed'},{108:'sep'},{104:'next',107:'data',112:'error'}),
        send=path(117,{119:'failed',124:'last'},{117:'data',120:'delim'},{121:'error',126:'error',129:'next'}),
        advance=path(140,{146:'failed',151:'live'},{140:'advance',144:'read',150:'save'},
                     {148:'error',152:'check',181:'next'}),
        warn=path(153,{153:'seen',155:'enabled',157:'strict',159:'unmatched',162:'smaller',170:'failed',176:'strict'},
                  {161:'compare',168:'report',175:'mark'},{172:'error',177:'stop',181:'next'}),
        counts=path(188,{188:'more',197:'failed',203:'last',209:'failed',214:'last'},
                    {195:'number',201:'sep',207:'total',210:'delim'},
                    {187:'next',199:'error',205:'error',211:'error',216:'error',219:'next'}),
        status=path(220,{220:'warned'},{},{221:'error',223:'done'}))


def validate(arch,files,out):
    app, = [f for f in files if f.name.startswith('rustbox_primitives-') and 'fn comm::run(' in f.read_text()]
    c,_ = group([app],None,'OrderTools',1,__name__,{'comm'}.__contains__)
    closures,_ = group([app],None,'CommPath',4,__name__)
    c.update(closures)
    p = c['comm']
    for pc,part in ((0,'options('),(4,'::info('),(19,'::any::'),(21,'multiple output delimiters'),
                    (23,'promoted[7]'),(25,'promoted[6]'),(28,'confine('),(35,'filter_input('),
                    (42,'_52 = copy _31'),(44,'filter_input('),(52,'Not(move _31)'),(54,'promoted[5]'),
                    (59,'::last('),(60,'const b"\\t"'),(62,'const b"123"'),(65,'::rev('),
                    (70,'[const 0_u64; 3]'),(77,'_63[_99]'),(79,'Records::next('),
                    (90,'::cmp('),(99,'Add(copy _92[_121], const 1_u64)'),(99,'BitOr('),
                    (101,'::index('),(107,'Eq(move _148, const 1_usize)'),(135,'Ne(move _168, copy _165)'),
                    (140,'::swap::'),(142,'_63[_165]'),(144,'Records::next('),(154,'promoted[2]'),
                    (156,'promoted[1]'),(161,'::lt('),(168,'write_fd(const 2_i32'),
                    (175,'_91[_165] = const true'),(177,'exit(const 1_i32'),(183,'promoted[4]'),
                    (185,'::into_iter(move _92)'),(207,'const b"total"'),(219,'promoted[3]')):
        require((pc,part in ' '.join(p[pc])),(pc,True))
    for pc in (108,117,120,195,201,207,210):
        require('write_fd(const 1_i32' in ' '.join(p[pc]),True)
    changes = [
        (2,'bb5','bb4','entry true false false true false = [.parse,.error]'),
        (9,'bb12','bb13','entry false false true true false = [.parse,.info,.done]'),
        (15,'bb17','bb16','entry false false false false false = [.parse,.info,.error]'),
        (20,'bb21','bb23','entry false false false true true = [.parse,.info,.check,.error]'),
        (20,'bb23','bb21','entry false false false true false = [.parse,.info,.check,.pin]'),
        (30,'bb32','bb31','inputs true false false false = [.pin,.error]'),
        (37,'bb39','bb38','inputs false false true false = [.pin,.openFile,.error]'),
        (42,'bb52','bb43','inputs false true false false = [.pin,.openFile,.ready]'),
        (46,'bb48','bb47','inputs false false false true = [.pin,.openFile,.openFile,.error]'),
        (55,'bb56','bb57','delimiter true = 0'),
        (81,'bb83','bb82','initial true true = [.read,.error]'),
        (87,'bb182','bb88','choose false false .lt = none'),
        (88,'bb92','bb89','choose false true .lt = some 1'),
        (89,'bb91','bb90','choose true false .gt = some 0'),
        (93,'bb96','bb95','choose true true .lt = some 0'),
        (93,'bb94','bb96','choose true true .eq = some 2'),
        (93,'bb95','bb94','choose true true .gt = some 1'),
        (100,'bb128','bb101','publish false = false'),
        (184,'bb185','bb218','total true = true'),
        (106,'bb114','bb108','tabs true false false = [.next]'),
        (110,'bb112','bb111','tabs true true true = [.sep,.error]'),
        (119,'bb121','bb120','send true false = [.data,.error]'),
        (124,'bb126','bb125','send false true = [.data,.delim,.error]'),
        (133,'bb138','bb135','refresh true true = true'),
        (135,'bb136','bb137','refresh false true = false'),
        (146,'bb148','bb147','advance true true = [.advance,.read,.error]'),
        (151,'bb181','bb152','advance false false = [.advance,.read,.save,.next]'),
        (153,'bb181','bb154','warn true true true true true false = [.next]'),
        (155,'bb180','bb156','warn false false false true true false = [.next]'),
        (159,'bb181','bb160','warn false true false false true false = [.next]'),
        (162,'bb163','bb179','warn false true true false true false = [.compare,.report,.mark,.stop]'),
        (170,'bb172','bb171','warn false true false true true true = [.compare,.report,.error]'),
        (176,'bb177','bb178','warn false true true false true false = [.compare,.report,.mark,.stop]'),
        (197,'bb199','bb198','counts true true false = [.number,.error]'),
        (203,'bb205','bb204','counts true false true = [.number,.sep,.error]'),
        (209,'bb211','bb210','counts false true false = [.total,.error]'),
        (214,'bb216','bb215','counts false false true = [.total,.delim,.error]'),
        (220,'bb221','bb223','status true = [.error]')]
    verify(arch,out,'CommPath',c,{},extract,'options',[('comm',*row) for row in changes]+[
        ('different',1,'::ne(','::eq(','mismatch false = true'),
        ('separator',1,'bb2','bb3','nul true = true'),
        ('orderFlag',0,'bb1','bb2','orderFlag true false = true'),
        ('visible',(2,0),'Not(move _3)','copy _3','enabled true = false')])
