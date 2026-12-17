"""Project mount checks and move access decisions from the release graphs."""
import re
from graph_group import check_layouts
from launch_path import group, project, verify


def extract(code,arch):
    mount, files, pin = (code[key] for key in ('parentMount','forFiles','prepare'))
    def truth(x):
        return str(x).lower()
    def number(block,kind):
        n, = re.findall(r'const (\d+)_'+kind, ' '.join(block))
        return n
    syscall = 291 if arch=='aarch64' else 332
    query = (f'syscall(const {syscall}_i64, move _4, move _5, const 4096_i32, const 4096_u32, move _6)'
             in mount[3][-1] and '_4 = copy ((*_1).0: i32)' in mount[1][0] and
             '(_9.20: u64)' in mount[11][0] and 'Ok(move _14)' in mount[11][1])
    parents = ('iter(copy _2)' in files[42][-1] and '(move _55, copy _3)' in files[43][-1]
               and 'parent_mount_id(move _106)' in files[48][-1])
    comparison = ('Ne(copy _67, copy _65)' in files[54][1] and 'Some(copy _65)' in files[57][0])
    return dict(
        query=truth(query), mask=number(mount[8],'u32'),
        lookup=project(mount,{4:'failed',8:'present'},{},0,{6:'false',10:'false',11:'true'}),
        follow=truth('Not(move _107)' in pin[78][4] and 'move _106)' in pin[78][-1]),
        tag=number(pin[78],'isize'),
        parents=truth(parents), compare=truth(comparison),
        tree=truth('_12 = BitOr(copy _12, copy _19);' in files[14]),
        gate=project(files,{39:'moveJob',40:('tree',0,1)},{},39,{41:'false',42:'true',60:'false'}),
        step=project(files,{47:'more',50:'failed',51:'saved',54:'different'},{},46,
                     {59:'.narrow',52:'.error',55:'.copy' if 'const false' in files[55][0] else '.narrow',
                      57:'.remember',56:'.again'}),
        src=project(files,{11:3},{},11,{pc:number(files[pc],'u64') for pc in (25,26,27)}),
        dst=project(files,{64:3,67:'narrow'},{},64,
                    {pc:number(files[pc],'u64') for pc in (66,68,69,70,73)}))


def validate(arch,files,out):
    check_layouts(arch,out,('rustbox_sys',),{
        'primitives::files::Job':'Copy Install Link Move Extract Compress Inspect Insert Unload'})
    code,hits = group(files,arch,'Platform',2,__name__,{'parentMount','forFiles'}.__contains__)
    extra,found = group(files,arch,'FileBindings',1,__name__,lambda n:n=='prepare')
    code.update(extra)
    hits.update(found)
    verify(arch,out,'MoveMount',code,hits,lambda c:extract(c,arch),'parentMount',(
        ('parentMount',3,'4096_i32','0_i32','query'),
        ('parentMount',4,'bb5','bb7','lookup true true = false'),
        ('parentMount',(8,1),'4096_u32','0_u32','mask = 4096'),
        ('parentMount',8,'bb9','bb11','lookup false false = false'),
        ('parentMount',(11,0),'_9.20','_9.19','query'),
        ('prepare',(78,3),'3_isize','2_isize','follow 3 = false'),
        ('prepare',(78,4),'Not(move _107)','move _107','follow 3 = false'),
        ('forFiles',(14,-5),'BitOr','BitAnd','tracksTree'),
        ('forFiles',11,'3: bb27','3: bb26','source = 8240'),
        ('forFiles',39,'bb40','bb41','gate true false'),
        ('forFiles',40,'bb60','bb42','gate true true = false'),
        ('forFiles',43,'copy _3','copy _2','bothParents'),
        ('forFiles',47,'bb59','bb48','step false true false false = .narrow'),
        ('forFiles',50,'bb52','bb51','step true true false false = .error'),
        ('forFiles',51,'bb57','bb54','step true false false false = .remember'),
        ('forFiles',(54,1),'Ne(','Eq(','comparesIDs'),
        ('forFiles',54,'bb55','bb56','step true false true true = .copy'),
        ('forFiles',(55,0),'false','true','step true false true true = .copy'),
        ('forFiles',64,'3: bb67','3: bb66','rights true = 16248'),
        ('forFiles',67,'bb73','bb74','rights true = 16248'),
        ('forFiles',67,'bb74','bb73','rights false = 32766'),
    ))
