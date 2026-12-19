"""Project uniq's key bounds, group decisions and output failures."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    p,g = c['runUniq'],c['groupUniq']
    def trace(code,start,tests,labels,ends):
        return project(code,tests,labels,start,{pc:'[.'+event+']' for pc,event in ends.items()})
    def run(start,tests,labels,ends):
        return trace(g,start,tests,labels,ends)
    def constant(code,pc):
        n, = re.findall(r'const (\d+)_u(?:8|size)',' '.join(code[pc]))
        return n
    # The exact byte matches for "append" and "both" converge at bb89.
    methods = {74:'common',75:('group',128,0),89:'extra',90:('all',68,0),92:'noneValue'}
    ends = {97:'true',95:'false'}
    ends[76] = project(p,methods,{},89,ends)
    first = run(36,{39:'failed'},{37:'first'},{40:'mark',41:'error'})
    return dict(
        entry=trace(p,0,{2:'invalid',8:'failed',9:'printed'},{0:'parse',4:'info'},
                    {5:'error',10:'error',12:'done',13:'files'}),
        args=trace(p,14,{14:('zero',0,1),16:'one',17:('two',2,0)},{},{23:'files',15:'error'}),
        incompatible=project(p,{28:'counts',29:'all',30:'groups',31:'(counts != unique)',
                                 32:'(repeated != all)',128:'counts',129:'repeated'},{},28,{33:'true',35:'false'}),
        invalid=project(p,{43:'empty',46:'digits'},{},42,{49:'true',47:'false'}),
        allowed=project(p,methods,{},74,ends),
        separator=project(p,{99:'zero'},{},99,{i:constant(p,i) for i in (100,101)}),
        input=trace(p,102,{102:'named',107:'pinFailed',113:'openFailed'},{105:'pin',111:'openFile'},
                    {103:'staged',109:'error',115:'error',114:'stream'}),
        blank=' || '.join('x == '+x for x in re.findall(r'(\d+): bb2',c['blank'][0][-1])),
        field=trace(c['uniqKey'],3,{3:'more',12:'found'},{},{2:'more',6:'key',14:'finish'}),
        base=constant(c['number'],0),zero=constant(c['number'],1),
        start=run(3,{5:'failed',10:'live'},{3:'read'},{8:'error',11:'first',150:'done'}),
        groupFirst=project(g,{11:'groups'},{},11,{43:'[.skip]',12:first}),
        prefix=run(26,{26:'before',27:'printed',29:'separate',32:'failed'},{30:'separator'},{34:'error',36:'first'}),
        compareNext=run(44,{46:'failed',47:'live',56:'fold',60:'equal'},
                        {44:'read',52:'key',54:'key',57:'fold',58:'exact'},{48:'error',106:'endRun',61:'count'}),
        second=project(g,{61:'all',63:('pair',2,0)},{},61,{64:'true',85:'false'}),
        lead=run(65,{65:'prepend',66:'printed',68:'separate',71:'failed'},{69:'separator'},{73:'error',75:'more'}),
        original=run(75,{75:'unique',79:'failed'},{77:'first'},{81:'error',83:'mark'}),
        previous=run(85,{85:'all',86:'unique',90:'failed'},{88:'first'},{91:'swap',92:'error',95:'skip'}),
        current=run(95,{95:'groups',96:'all',97:'unique',101:'failed'},{99:'next'},{103:'error',105:'more'}),
        suffix=run(106,{106:'groups',108:'after',109:'live',111:'both',114:'failed'},{112:'separator'},
                   {116:'error',118:'finish'}),
        keep=project(g,{118:'all',119:'groups',120:'unique',121:'single',123:'repeated',124:'(!single)'},
                     {},118,{126:'true',148:'false'}),
        finalRow=run(126,{126:'counts',134:'failed',142:'last'},{132:'number',140:'first'},
                     {136:'error',144:'error',148:'swap'}),
        send=trace(c['emitUniq'],0,{2:'failed'},{0:'body'},{4:'delim',5:'error'}))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn uniq::run(' in p.read_text()]
    names = {'runUniq','groupUniq','emitUniq','uniqKey'}
    c,_ = group([app],None,'OrderTools',4,__name__,names.__contains__)
    extra,_ = group([app],None,'UniqPath',4,__name__)
    c.update(extra)
    for name,items in {
        'runUniq':[(0,'parse_options('),(4,'::info('),(31,'Ne(copy _40, copy _38)'),(32,'Ne(copy _36, copy _32)'),
                   (45,'is_ascii_digit'),(97,'_43 = copy _51'),(103,'filter_output::'),(105,'confine('),
                   (111,'filter_input('),(114,'const 1_i32')],
        'groupUniq':[(3,'Records::next('),(11,'const 1_u64'),(40,'_14 = const true'),(44,'Records::next('),
                     (52,'Key::slice('),(54,'Key::slice('),(57,'::eq_ignore_ascii_case('),(58,'::eq('),
                     (61,'Add(copy _17, const 1_u64)'),(83,'_14 = const true'),(91,'::swap::'),
                     (124,'Gt(move _121, const 1_u64)'),(148,'::swap::')],
        'uniqKey':[(6,'::min('),(17,'::min(')],'number':[(0,'::saturating_mul('),(2,'::saturating_add(')],
        'emitUniq':[(0,'write_fd('),(4,'write_fd(')]}.items():
        for pc,part in items:
            require((name,pc,part in ' '.join(c[name][pc])),(name,pc,True))
    options = [
        (2,'bb5','bb4','entry true false false = [.parse,.error]'),
        (9,'bb12','bb13','entry false false true = [.parse,.info,.done]'),
        (17,'bb15','bb18','args false false false = [.error]'),
        (29,'bb33','bb30','incompatible true true false false false = true'),
        (31,'bb33','bb128','incompatible false false true true false = true'),
        (43,'bb49','bb44','invalid true true = true'),
        (46,'bb48','bb47','invalid false false = true'),
        (74,'bb97','bb75','allowed true false false false false = true'),
        (89,'bb97','bb90','allowed false true true false false = true'),
        (92,'bb94','bb93','allowed false false false true false = false'),
        (99,'bb100','bb101','separator true = 0'),
        (102,'bb103','bb105','input true false false = [.staged]'),
        (107,'bb109','bb108','input false true false = [.pin,.error]'),
        (113,'bb115','bb114','input false false true = [.pin,.openFile,.error]')]
    rows = [
        (5,'bb8','bb7','start true true = [.read,.error]'),
        (10,'bb150','bb11','start false false = [.read,.done]'),
        (11,'bb43','bb12','groupFirst false false = [.skip]'),
        (26,'bb30','bb27','opening true false false false = [.separator,.first]'),
        (29,'bb30','bb36','opening false true true false = [.separator,.first]'),
        (32,'bb34','bb33','opening true false false true = [.separator,.error]'),
        (39,'bb41','bb40','groupFirst true true = [.first,.error]'),
        (46,'bb48','bb47','compareNext true false false false = [.read,.error]'),
        (47,'bb50','bb51','compareNext false false true true = [.read,.endRun]'),
        (56,'bb57','bb58','compareNext false true true true = [.read,.key,.key,.fold,.count]'),
        (60,'bb62','bb61','compareNext false true false false = [.read,.key,.key,.exact,.endRun]'),
        (61,'bb85','bb63','second false true = false'),
        (63,'bb84','bb64','second true false = false'),
        (65,'bb69','bb66','lead true false false false = [.separator,.more]'),
        (68,'bb69','bb75','lead false true true false = [.separator,.more]'),
        (71,'bb73','bb72','lead true false false true = [.separator,.error]'),
        (75,'bb83','bb76','original true false = [.mark]'),
        (79,'bb81','bb80','original false true = [.first,.error]'),
        (85,'bb95','bb86','previous false true false = [.skip]'),
        (86,'bb87','bb95','previous true true false = [.first,.swap]'),
        (90,'bb92','bb91','previous true true true = [.first,.error]'),
        (95,'bb98','bb96','current true false false false = [.next,.more]'),
        (97,'bb105','bb98','current false true true false = [.more]'),
        (101,'bb103','bb102','current false true false true = [.next,.error]'),
        (108,'bb112','bb109','suffix true true true false false = [.separator,.finish]'),
        (109,'bb118','bb110','suffix true false true true false = [.finish]'),
        (114,'bb116','bb115','suffix true false false true true = [.separator,.error]'),
        (118,'bb148','bb119','keep true false false true false = false'),
        (119,'bb148','bb120','keep false true false true false = false'),
        (121,'bb147','bb122','keep false false true false false = false'),
        (124,'bb146','bb125','keep false false false true true = false'),
        (126,'bb139','bb127','finalRow false false false = [.first,.swap]'),
        (134,'bb136','bb135','finalRow true true false = [.number,.error]'),
        (142,'bb144','bb143','finalRow false false true = [.first,.error]')]
    changes = [('runUniq',*r) for r in options]+[('groupUniq',*r) for r in rows]+[
        ('uniqKey',12,'bb14','bb13','field true false = [.finish]'),
        ('blank',0,'10: bb2','11: bb2','blank 10 = true'),
        ('number',0,'const 10_usize','const 9_usize','digit 1 48 = 10'),
        ('emitUniq',2,'bb5','bb4','send true = [.body,.error]')]
    verify(arch,out,'UniqPath',c,{},extract,'options',changes)
