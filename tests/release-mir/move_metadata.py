"""Project refusal, return and staging decisions for a failed metadata request."""
from compose import require
from copy_names import arg
from launch_path import group, project, verify
from values import bodies, instructions


def extract(code):
    wrapper,attrs,copy,move = (code[k] for k in ('policy','metadata','fallback','move'))
    # The wrapper passes its timestamp and required-preservation arguments
    # to parameters 12 and 17. The error branch uses the public operand.
    flags = [arg(wrapper[0],i) for i in (11,16,10)]
    require(set(flags) <= {'true','false'},True)
    require(attrs[7][-1].startswith('switchInt(copy _12)'),True)
    require(attrs[16][-1].startswith('switchInt(copy _17)'),True)
    require(attrs[20][-1].startswith('switchInt(copy _11)'),True)
    test = attrs[21][0].split()[0]
    require(test in ('_160','_161'),True)
    require(attrs[21],[test+' = Ne(copy _22, copy _5);',
                       'switchInt(move '+test+') -> [0: bb151, otherwise: bb22];'])
    require(attrs[32][-1].startswith('switchInt(copy _17)'),True)
    labels = {9:'times',27:'owner' if arg(attrs[27],1)=='_3' else 'other'}
    for pc in (5,15,125):
        labels[pc] = 'report' if arg(attrs[pc],3)=='_4' else 'other'
    for pc in (6,17,126):
        labels[pc] = 'reject' if attrs[pc][0]=='_0 = const false;' else 'other'
    links = dict(labels)
    links.update({119:'pin' if arg(attrs[119],1)=='_3' else 'other',
                  10:'times' if arg(attrs[10],0)=='_45' else 'other',
                  28:'owner' if arg(attrs[28],0)=='_62' else 'other',
                  116:'close' if attrs[116][-1].startswith('drop(_26)') else 'other'})
    # Both references come from the same successful pin. The caller continues
    # into xattrs on success, outside the projection.
    for pc in (10,28):
        require('&((_26 as Some).0:' in attrs[pc][0],True)
    require(move[363][0],'_457 = copy _445;')
    require(move[375][-1].startswith('switchInt(move _445)'),True)
    require(move[376][0],'_471 = copy _426;')
    clean = {377:'cleanup' if arg(move[377],1)=='_442' else 'other',
             383:'failed' if move[383][0]=='_150 = const false;' else 'other'}
    def returned(pc):
        return project(copy,{}, {pc:'forward' if copy[pc][-1].startswith('_0 = finish_mv_attrs(')
                                  else 'other'},pc)
    return dict(times=flags[0],required=flags[1],owners=flags[2],
                ownership=project(attrs,{20:'enabled',21:1,26:0,31:'error',32:'strict'},
                                  labels,20,{44:'[.next]',33:'[.other]'}),
                request=project(attrs,{7:'enabled',8:0,13:'error',16:'strict'},labels,7,{20:'[.next]'}),
                updates=project(attrs,{0:40960,1:1,120:'pinErr',8:1,13:'timeErr',16:1,
                                       20:1,21:0,151:1,26:1,31:'ownerErr',32:1},
                                links,0,{44:'[.next]',33:'[.other]'}),
                link=returned(105),regular=returned(114),
                decision=project(move,{363:'ready',375:'ready',376:'made',379:0},clean,363,
                                 {364:'[.publishCheck]',384:'[.removeCheck]',425:'[]'}))


def validate(arch,files,out):
    paths = [p for p in files if p.name.startswith('rustbox_primitives-')
             and 'fn copy_reg_stream(' in p.read_text()]
    code,hits = group(paths,arch,'FileOps',1,__name__,lambda k:k=='metadata')
    more,found = group(paths,arch,'Utilities',2,__name__,{'move','fallback'}.__contains__)
    code.update(more)
    hits.update(found)
    text = paths[0].read_text()
    (pos,sig,b), = [(p,s,b) for p,s,b in bodies(text) if s.startswith('fn finish_mv_attrs(')]
    wrapper = instructions(b)
    require(wrapper,[[
        '_0 = copy_attr_and_mode(move _1, move _2, move _3, move _4, move _5, move _6, '
        'move _7, move _8, move _10, const false, const true, const true, move _9, const false, '
        'const true, const true, const true, const true, move _11, move _12, move _13) '
        '-> [return: bb1, unwind unreachable];'],['return;']])
    code['policy'] = wrapper
    hits[paths[0].name,text.count('\n',0,pos)+1,sig] = __name__,'policy'
    failure = 'request enabledTimes requiredTimes true = [.times,.report,.reject]'
    owner = 'chown enabledOwner requiredTimes true = [.owner,.report,.reject]'
    success = 'updates false false false = [.pin,.times,.owner,.next]'
    pin = 'updates true false false = [.pin,.report,.reject]'
    time = 'updates false true false = [.pin,.times,.report,.reject,.close]'
    denied = 'updates false false true = [.pin,.times,.owner,.report,.reject,.close]'
    cleanup = 'decision false true = [.cleanup,.failed]'
    verify(arch,out,'MoveMetadata',code,hits,extract,'policy',(
        ('policy',0,'const true, const true, move _11','const false, const true, move _11',failure),
        ('policy',0,'const true, move _9','const false, move _9',failure),
        ('metadata',13,'1: bb14','1: bb19',failure),
        ('metadata',15,'copy _4,','copy _3,',failure),
        ('metadata',16,'bb17','bb18',failure),
        ('metadata',(17,0),'false','true',failure),
        ('policy',0,'const true, const true, move _9','const false, const true, move _9',owner),
        ('metadata',27,'copy _3,','copy _4,',owner),
        ('metadata',31,'1: bb32','1: bb42',owner),
        ('metadata',125,'move _4,','move _3,',owner),
        ('metadata',32,'bb124','bb33',owner),
        ('metadata',(126,0),'false','true',owner),
        ('metadata',119,'copy _3','copy _4',success),
        ('metadata',120,'1: bb4','1: bb121',pin),
        ('metadata',5,'move _4,','move _3,',pin),
        ('metadata',(6,0),'false','true',pin),
        ('metadata',10,'move _45','move _46',success),
        ('metadata',13,'1: bb14','1: bb19',time),
        ('metadata',28,'move _62','move _65',success),
        ('metadata',31,'1: bb32','1: bb42',denied),
        ('metadata',116,'drop(_26)','drop(_27)',denied),
        ('fallback',105,'_0 =','_7 =','linkResult = [.forward]'),
        ('fallback',114,'_0 =','_7 =','fileResult = [.forward]'),
        ('move',363,'bb375','bb364',cleanup),
        ('move',375,'bb376','bb384',cleanup),
        ('move',376,'bb377','bb379',cleanup),
        ('move',377,'move _442','move _184',cleanup),
        ('move',(383,0),'false','true',cleanup)))
