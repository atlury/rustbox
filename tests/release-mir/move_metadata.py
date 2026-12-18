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
    require(attrs[0][-1].startswith('switchInt(copy _12)'),True)
    require(attrs[5][-1].startswith('switchInt(copy _17)'),True)
    labels = {1:'times',4:'report' if arg(attrs[4],3)=='_4' else 'other',
              6:'reject' if attrs[6][0]=='_0 = const false;' else 'other'}
    # New non-link destination, Err(EIO). Check both effective-uid routes.
    require(attrs[9][-1].startswith('switchInt(copy _11)'),True)
    test = attrs[10][0].split()[0]
    require(test in ('_143','_144'),True)
    require(attrs[10],[test+' = Ne(copy _22, copy _5);',
                       'switchInt(move '+test+') -> [0: bb126, otherwise: bb11];'])
    require(attrs[26][-1].startswith('switchInt(copy _17)'),True)
    ownership = {15:'owner' if arg(attrs[15],1)=='_3' else 'other',
                 25:'report' if arg(attrs[25],3)=='_4' else 'other',
                 27:'reject' if attrs[27][0]=='_0 = const false;' else 'other'}
    require(move[354][0],'_447 = copy _435;')
    require(move[366][-1].startswith('switchInt(move _435)'),True)
    require(move[367][0],'_461 = copy _416;')
    clean = {368:'cleanup' if arg(move[368],1)=='_432' else 'other',
             374:'failed' if move[374][0]=='_140 = const false;' else 'other'}
    def returned(pc):
        return project(copy,{}, {pc:'forward' if copy[pc][-1].startswith('_0 = finish_mv_attrs(')
                                  else 'other'},pc)
    return dict(times=flags[0],required=flags[1],owners=flags[2],
                ownership=project(attrs,{9:'enabled',10:1,16:'error',19:('_root',0,1),21:5,26:'strict'},
                                  ownership,9,{32:'[.next]',33:'[.next]'}),
                request=project(attrs,{0:'enabled',2:'error',5:'strict'},labels,0,{9:'[.next]'}),
                link=returned(105),regular=returned(114),
                decision=project(move,{354:'ready',366:'ready',367:'made',370:0},clean,354,
                                 {355:'[.publishCheck]',375:'[.removeCheck]',416:'[]'}))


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
    owner = 'chown enabledOwner requiredTimes true false = [.owner,.report,.reject]'
    cleanup = 'decision false true = [.cleanup,.failed]'
    verify(arch,out,'MoveMetadata',code,hits,extract,'policy',(
        ('policy',0,'const true, const true, move _11','const false, const true, move _11',failure),
        ('policy',0,'const true, move _9','const false, move _9',failure),
        ('metadata',2,'1: bb3','1: bb8',failure),
        ('metadata',4,'copy _4,','copy _3,',failure),
        ('metadata',5,'bb6','bb7',failure),
        ('metadata',(6,0),'false','true',failure),
        ('policy',0,'const true, const true, move _9','const false, const true, move _9',owner),
        ('metadata',15,'copy _3,','copy _4,',owner),
        ('metadata',16,'1: bb17','1: bb31',owner),
        ('metadata',19,'bb20','bb31',owner.replace('true false','true true')),
        ('metadata',25,'copy _4,','copy _3,',owner),
        ('metadata',26,'bb27','bb30',owner),
        ('metadata',(27,0),'false','true',owner),
        ('fallback',105,'_0 =','_7 =','linkResult = [.forward]'),
        ('fallback',114,'_0 =','_7 =','fileResult = [.forward]'),
        ('move',354,'bb366','bb355',cleanup),
        ('move',366,'bb367','bb375',cleanup),
        ('move',367,'bb368','bb370',cleanup),
        ('move',368,'move _432','move _174',cleanup),
        ('move',(374,0),'false','true',cleanup)))
