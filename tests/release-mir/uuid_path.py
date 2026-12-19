"""Recover uuidparse input selection and the first possible output."""
from compose import require
from launch_path import group,project,verify


def extract(c):
    p = c['parseUuid']
    return dict(
        entry=project(p,{2:'bad',8:'failed',9:'printed'},{0:'parse',4:'info'},
                      stops={5:'[.error]',10:'[.error]',12:'[.done]',13:'[.columns]'}),
        prepare=project(p,{19:'invalid',26:'denied'},{13:'columns',24:'confine'},13,
                        {21:'[.error]',28:'[.error]',30:'[.done]'}),
        source=project(p,{32:'stdin',35:'failed',36:'same',44:'quiet',48:'broken',52:'stdin'},
                       {33:'identity',46:'heading'},30,
                       {37:'[.error]',40:'[.error]',50:'[.error]',55:'[.read]',78:'[.args]'}))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn uuid::parse(' in p.read_text()]
    c,_ = group([app],None,'Volumes',1,__name__,{'parseUuid'}.__contains__)
    p = c['parseUuid']
    for pc,fragment in ((0,'options('),(4,'::info('),(24,'confine(move _45)'),(30,'is_empty(move _50)'),
                        (31,'_51 = Reader::stdin()'),(32,'switchInt(copy _49)'),(33,'same_regular_stdout(move _54)'),
                        (39,'"input file is output file"'),(40,'::Err(move _58)'),(43,'promoted[0]'),
                        (46,'copy _17,'),(52,'switchInt(copy _49)'),(53,'_71 = move _51'),
                        (55,'Records::next('),(78,'move (_2.2:')):
        require(fragment in ' '.join(p[pc]),True)
    require(p[33][0],'_54 = &_51;')
    for pc in (5,10,21,28,37,50):
        require('::from_residual(' in p[pc][-1],True)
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
        ('parseUuid',52,'bb53','bb78','source true false false false false = [.identity,.heading,.read]')])
