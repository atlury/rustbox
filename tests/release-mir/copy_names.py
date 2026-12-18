"""Project destination operands and descriptor cleanup in release copy paths."""
from compose import require
from launch_path import group, project, verify


def arg(block, index):
    call = block[-1].split(' -> [return:')[0]
    return call.split(' = ',1)[1].split('(',1)[1][:-1].split(', ')[index].split()[-1]


def extract(c):
    stream = c['copyStream']
    def role(pc, index, names):
        return names.get(arg(stream[pc],index),'other')
    paths = {'_1':'source','_2':'output','_3':'requested'}
    labels = {}
    for pc in (48,346,354):
        labels[pc] = ('existing ' if 'open_wr_only_existing(' in stream[pc][-1] else 'create ')+role(pc,1,paths)
    for pc in (52,95,97,302,304,310,313,318):
        labels[pc] = role(pc,1,{'_16':'closeSource','_80':'closeOutput'})
    for pc in (54,99,306,315,321):
        labels[pc] = 'report '+role(pc,3,paths)
    labels[99] += ' '+role(99,5,paths)
    for pc in (55,100,307,316,322):
        labels[pc] = 'reject' if '::Err(' in stream[pc][0] else 'other'

    def operands(name, pcs, start, expected):
        return str([[arg(c[name][pc],i) for i in range(start,start+len(expected))]==expected
                    for pc in pcs]).lower()
    # Bind temporaries to the producers in each checked graph. The cp
    # output may also equal its requested name on an unstaged path.
    require('_518 = copy _12;' in c['copyOne'][471],True)
    require(c['install'][370][0],'_459 = &_344;')
    require('_344 = target_path_for(' in c['install'][297][-1],True)
    require(c['move'][355][:2],['_446 = copy _442;','_447 = copy _184;'])
    require(c['fallback'][70][0].split(' = ')[1],c['fallback'][71][0].split(' = ')[1])
    return dict(
        opening=project(stream,{46:'fresh',47:'data',347:'failed',356:'failed'},
                        labels,46,{51:'[.ready]'}),
        cloning=project(stream,{88:'failed',91:'forced',93:('ioError',5,0)},
                        labels,87,{90:'[.cloned]',101:'[.fallback]'}),
        finishing=project(stream,{300:'writeErr',311:'outErr',319:'inErr'},
                          labels,300,{323:'[.ready]'}),
        cp=operands('copyOne',[474],1,['_518','_2']),
        attrs=operands('copyOne',[360,455,476],4,['_2']),
        install=operands('install',[371],2,['_457','_458']),
        bytes=operands('stageBytes',[1],1,['_3','_4']),
        move=operands('move',[362],1,['_446','_447']),
        recurse=operands('fallback',[72],1,['_105','_107']),
        fallback=operands('fallback',[108],1,['_2','_3']),
        make=operands('fallback',[15,32,98,120],3,['_3']),
        finish=operands('fallback',[86,105,114,127],2,['_2','_3']),
        metadata=operands('metadata',[5,15,77,90,125,128],3,['_4']),
        change=operands('metadata',[27,40,71,87,101,108],1,['_3']),
        forward=operands('metadata',[45,131,139],1,['_3','_4']),
        set=operands('xattrs',[39],1,['_2']),
        attrError=operands('xattrs',[51],3,['_3']))


def validate(arch,files,out):
    paths = [p for p in files if p.name.startswith('rustbox_primitives-')
             and 'fn copy_reg_stream(' in p.read_text()]
    names = {'copyOne','install','stageBytes','copyStream','metadata','xattrs'}
    c,hits = group(paths,arch,'FileOps',len(names),__name__,names.__contains__)
    extra,found = group(paths,arch,'Utilities',2,__name__,{'move','fallback'}.__contains__)
    c.update(extra)
    hits.update(found)
    opening = 'opening true true true = [.create,.output,.closeSource,.report,.requested,.reject]'
    cloning = 'cloning true true false = [.closeOutput,.closeSource,.report,.requested,.source,.reject]'
    writing = 'finishing true false false = [.closeOutput,.closeSource,.report,.requested,.reject]'
    verify(arch,out,'CopyNames',c,hits,extract,'copyStream',(
        ('copyStream',346,'copy _2,','copy _3,',opening),
        ('copyStream',347,'bb50','bb348',opening),
        ('copyStream',52,'bb53','bb55',opening),
        ('copyStream',54,'move _3,','move _2,',opening),
        ('copyStream',91,'bb92','bb101',cloning),
        ('copyStream',95,'move _80','move _16',cloning),
        ('copyStream',99,'move _3,','move _2,',cloning),
        ('copyStream',99,'move _1,','move _2,',cloning),
        ('copyStream',300,'bb301','bb308',writing),
        ('copyStream',302,'bb303','bb305',writing),
        ('copyStream',306,'move _3,','move _2,',writing),
        ('copyStream',315,'move _3,','move _2,',
            'finishing false true false = [.closeOutput,.closeSource,.report,.requested,.reject]'),
        ('copyStream',321,'move _1,','move _3,',
            'finishing false false true = [.closeOutput,.closeSource,.report,.source,.reject]'),
        ('copyOne',474,'copy _2,','copy _12,','cpPaths = List.replicate 4 true'),
        ('install',371,'move _458','move _457','installPaths = [true]'),
        ('stageBytes',1,'move _4,','copy _3,','bytePaths = [true]'),
        ('move',362,'move _447','copy _446','movePaths = [true]'),
        ('fallback',108,'copy _3,','copy _2,','fallbackPaths = List.replicate 10 true'),
        ('fallback',98,'move _3,','move _2,','fallbackPaths = List.replicate 10 true'),
        ('metadata',128,'copy _4,','copy _3,','metadataPaths = List.replicate 15 true'),
        ('metadata',87,'move _3,','move _4,','metadataPaths = List.replicate 15 true'),
        ('xattrs',51,'copy _3,','copy _2,','xattrPaths = [true,true]'),
    ))
