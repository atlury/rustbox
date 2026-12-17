"""Bind failed parent lookups to the matching operand and access direction."""
import re
from compose import require
from launch_path import group, project, verify
from slot_reader import generate
from values import bodies, instructions


def extract(code):
    prep,slot = code['prepare'],code['slotMiss']
    def side(pc):
        role, = re.findall(r'const (true|false)',prep[pc][0])
        return '[.save '+role+']'
    return dict(
        source=project(prep,{9:'failed',13:'links'},{11:'grant'},7,{16:side(16),18:'[]'}),
        target=project(prep,{57:'failed',61:'links'},{59:'grant'},55,{65:side(65),67:'[]'}),
        decision=project(slot,{50:'present',51:'sameRole',54:'sameName'},{},50,
                         {52:'.fallback',55:'.saved',58:'.next'}),
        denied=re.search(r'Err\(const (\d+)_i32\)',slot[52][0])[1])


def validate(arch,files,out):
    import check
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    text = sys.read_text()
    # Check the entire slot body including the earlier successful returns.
    generate(text,check.blocks)
    code,hits = group([sys],arch,'FileBindings',1,__name__,lambda n:n=='prepare')
    (pos,sig,body), = [(pos,s,b) for pos,s,b in bodies(text)
                       if s.startswith('fn files::') and '>::slot(_1: &Files<' in s]
    code['slotMiss'] = instructions(body)
    hits[sys.name,text.count('\n',0,pos)+1,sig] = __name__,'slotMiss'
    for i in (0,1):
        value, = re.findall(r'^const files::<impl [^\n]+>::prepare::promoted\['+str(i)+
                            r'\]: &Job = \{\n(.*?)^}',text,re.M|re.S)
        require(instructions(value),[['_1 = Job::Link;','_0 = &_1;','return;']])
    verify(arch,out,'LinkParents',code,hits,extract,'prepare',(
        ('prepare',13,'bb14','bb15','source true true = [.save false]'),
        ('prepare',61,'bb62','bb63','target true true = [.save true]'),
        ('prepare',(16,0),'const false','const true','source true true = [.save false]'),
        ('prepare',(65,0),'const true','const false','target true true = [.save true]'),
        ('slotMiss',50,'bb51','bb52','lookup true 5 [(5,true,2)] = 2'),
        ('slotMiss',51,'bb57','bb53','lookup false 5 [(5,true,2)] = 13'),
        ('slotMiss',54,'bb56','bb55','lookup true 5 [(4,true,2),(5,true,20)] = 20'),
        ('slotMiss',(52,0),'13_i32','2_i32','lookup true 5 [] = 13'),
    ))
