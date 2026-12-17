"""Check publication order, error routing and operand choice in staged outputs."""
import re
from graph_group import check_layouts
from launch_path import group, project, verify


def extract(code):
    pair, names = code['stagePair'], code['stageNames']
    def index(pc):
        n, = re.findall(r'const (\d+)_usize',names[pc][-1])
        return 'dst' if n=='0' else 'tmp' if n=='1' else 'other'
    command, minimum = re.findall(r'const (\d+)_i32',pair[44][-1])
    # Follow the pinned directory field into fcntl and its successful
    # return into the sibling. The graph comparison binds the other uses.
    pinned = ('((_7.2: Fd).0: i32)' in pair[44][0] and 'fcntl(move _54,' in pair[44][-1])
    sibling = ('((_51 as Continue).0: i32)' in pair[49][0] and
               'Fd(copy _57)' in pair[49][1] and 'dir: copy _50,' in pair[53][0])
    return dict(
        pinned=str(pinned).lower(), sibling=str(sibling).lower(),
        gate='['+', '.join(project(pair,{0:'sealedJob',1:j},{},0,{3:'true',4:'false'})
                          for j in range(9))+']',
        pin=project(pair,{6:'pinErr',14:'empty',16:'up',19:'dot',22:'same'},
                    {3:'pin'},3,{9:'[.pinError]',24:'[.invalid]',25:'[.valid]'}),
        command=command, minimum=minimum,
        publish=project(pair,{26:'child',32:'wrong',39:'outside',43:'withinBase',48:'dupErr'},
                        {27:'dst',44:'dup',53:'dst',54:'tmp'},25,
                        {33:'[.outside]',41:'[.outside]',45:'[.outside]',50:'[.dupError]',57:'[.ok]'}),
        client=project(names,{38:'literal',39:('single',1,0),47:'failed',65:'sealError'},
                       {42:index(42),44:index(44),46:'pair',48:'error',49:index(49),
                        55:'errno' if 'Some(copy _80)' in names[55][0] else 'other',
                        56:'diagnose',58:'empty',60:'all',62:'seal',66:'split'},38,
                       {41:'[.reject]',57:'[.reject]',67:'[.reject]',69:'[.ready]'}))


def validate(arch,files,out):
    check_layouts(arch,out,("rustbox_sys",),{
        "primitives::files::Job": "Copy Install Link Move Extract Compress Inspect Insert Unload",
        "primitives::files::Slot": "named path base dir rel",
    })
    code,hits = group(files,arch,'FileBindings',1,__name__,lambda n:n=='stagePair')
    clients = [p for p in files if p.name.startswith('rustbox_primitives-')
               and 'fn prepare_staged(' in p.read_text()]
    extra,found = group(clients,arch,'FileOps',1,__name__,lambda n:n=='stageNames')
    code.update(extra)
    hits.update(found)
    ready = 'client true true false false = [.dst,.tmp,.pair,.empty,.seal,.split,.ready]'
    failure = 'client true true true false = [.dst,.tmp,.pair,.error,.dst,.errno,.diagnose,.reject]'
    good = 'publish false false false true false = [.dup,.dst,.tmp,.ok]'
    verify(arch,out,'StagePair',code,hits,extract,'stagePair',(
        ('stagePair',0,'bb4','bb1','gate true = List.replicate 9 false'),
        ('stagePair',1,'3: bb3','3: bb2','(gate false)[3]? = some true'),
        ('stagePair',6,'1: bb9','1: bb8','pin true false false false false = [.pin,.pinError]'),
        ('stagePair',22,'bb23','bb25','pin false false false false true = [.pin,.invalid]'),
        ('stagePair',26,'bb27','bb29','publish true true true false true = [.dst,.ok]'),
        ('stagePair',32,'bb33','bb34','publish false true false true false = [.outside]'),
        ('stagePair',39,'bb41','bb40','publish false false true true false = [.outside]'),
        ('stagePair',43,'bb45','bb44','publish false false false false false = [.outside]'),
        ('stagePair',(44,0),'_7.2','_7.1','usesPinned'),
        ('stagePair',(49,1),'_57','_54','usesResult'),
        ('stagePair',(53,0),'_50','_54','usesResult'),
        ('stagePair',44,'1030_i32','0_i32','duplicate = (1030,3)'),
        ('stagePair',48,'bb50','bb49','publish false false false true true = [.dup,.dupError]'),
        ('stagePair',53,'bb54','bb55',good),
        ('stageNames',39,'bb40','bb42','client true false false false = [.reject]'),
        ('stageNames',42,'0_usize','1_usize',ready),
        ('stageNames',44,'1_usize','0_usize',ready),
        ('stageNames',47,'bb48','bb58',failure),
        ('stageNames',49,'0_usize','1_usize',failure),
        ('stageNames',(55,0),'_80','_79',failure),
        ('stageNames',59,'bb62','bb60',ready),
        ('stageNames',65,'bb67','bb66','client false true false true = [.all,.seal,.reject]'),
    ))
