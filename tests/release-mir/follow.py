"""Project one iteration of tail's descriptor loop, stopping before its back edge."""
from compose import require
from launch_path import group, project, verify


def extract(code):
    g = code['back']
    require(g[44][0], '_47 = copy _17;')
    require(g[72], ['_42 = move _17;', '_17 = copy _140;', 'goto -> bb44;'])
    require(g[62][-2], '_64 = Lt(copy _140, move _65);')
    events = {45:'send',52:'sleep',56:'size',65:'warn',69:'reset',51:'done'}
    for pc in (49,57,63,70):
        require('from_residual(' in g[pc][-1],True)
        events[pc] = 'fail'
    branches = {47:'writeError',48:'follow',55:'sleepError',61:'statError',
                62:'new < old',68:'warnError'}
    return {'back':project(g,branches,events,44,{72:'[.advance]',142:'[]'})}


def validate(arch,files,out):
    paths = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn ends::run(' in p.read_text()]
    c,hits = group(paths,arch,'TextStreams',1,__name__,lambda n:n=='back')
    verify(arch,out,'Follow',c,hits,extract,'back',(
        ('back',47,'bb49','bb48','step 4 5 true true false false false = [.send,.fail]'),
        ('back',48,'bb52','bb51','step 4 5 true false false false false = [.send,.sleep,.size,.advance]'),
        ('back',55,'bb57','bb56','step 4 5 true false true false false = [.send,.sleep,.fail]'),
        ('back',61,'bb63','bb62','step 4 5 true false false true false = [.send,.sleep,.size,.fail]'),
        ('back',62,'bb65','bb66','step 5 4 true false false false false = [.send,.sleep,.size,.warn,.reset,.advance]'),
        ('back',68,'bb70','bb69','step 5 4 true false false false true = [.send,.sleep,.size,.warn,.fail]'),
    ))
