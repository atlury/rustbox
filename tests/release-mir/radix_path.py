"""Control flow for fixed-width encoding, URL normalization and stream writes."""
import re
from compose import require
from launch_path import check_layouts, group, project, verify


def extract(c):
    e,d,t = c['encodeStream'],c['decodeStream'],c['transform']
    def constant(block,kind):
        value, = re.findall(r'const (\d+)_'+kind,block[0])
        return value
    widths = {pc:constant(e[pc],'usize') for pc in range(1,5)}
    require(e[11][1],'_20 = Add(move _7, copy _19);')
    require(e[16][:2],['_23 = Rem(copy _20, move _24);','_21 = Sub(copy _20, move _23);'])
    require(e[35][0],'_7 = Sub(copy _20, move _21);')
    require(d[21][:2],['_16 = copy _33;','_19 = const true;'])
    require(d[27][0],'(*_34) = move _35;')
    require(re.findall(r'(\d+): bb',d[19][-1]),['45','95','43','47'])
    def byte(tag):
        return project(d,{18:'more',19:tag,22:'skipBad',23:'skipBad'},
            {21:'invalid',24:'slash',25:'plus',26:'skip',20:'same'},18,{17:'[.next]',30:'[.feed]'})
    def feed(tag,is32):
        return project(d,{32:is32,36:tag,40:'accepted',41:'foreignByte',42:'eof'},
            {34:'base32',39:'base64',49:'groups',46:'finish',44:'reject',45:'good'},30,{52:'[.publish]'})
    return dict(widths='['+','.join(project(e,{0:i},{},stops=widths) for i in range(8))+']',
        route=project(t,{2:'pathErr',9:'openErr',13:'whole',64:'decode'},
            {0:'confine',5:'fail',7:'acquire',11:'fail',14:'init',65:'decode',66:'encode'},
            stops={16:'[.read]'}),
        collect=project(t,{18:'readErr',19:('eof',0,1),26:'bad'},
            {20:'fail',22:'finish',24:'update',28:'fail'},18,{16:'[.read]',30:'[.result]'}),
        result=project(t,{31:'bad',32:'decode',35:'wrap'},
            {33:'fail',37:'write',41:'chunks'},31,{44:'[.next]'}),
        output=project(t,{45:'more',47:'col',52:'io',59:'io'},
            {48:'wrap',50:'write',54:'fail',56:'newline',61:'fail',63:'done'},45,{44:'[.next]'}),
        size=constant(t[41],'usize'),
        encode=project(e,{9:'readErr',11:('eof',0,1),21:'invalid',27:'eof',28:'wrap',29:'col',43:'io',48:'io'},
            {7:'read',12:'fail',14:'tail',16:'groups',19:'encode',23:'fail',25:'wrap',30:'newline',
             41:'write',46:'write',33:'fail',44:'done',49:'carry'},7,{6:'[.again]'}),
        read=project(d,{6:'readErr',11:'url'},{9:'fail',12:'translate'},6,
            {17:'[.scan]',30:'[.feed]',4:'[.again]'}),
        mapped='['+','.join(constant(d[pc],'u8') for pc in (25,24,26))+']',
        dash=byte(45),low=byte(95),plus=byte(43),slash=byte(47),other=byte(0),
        plain=feed(0,0),url=feed(1,0),base32=feed(2,1),groups=feed(7,0),
        publish=project(d,{55:'io',56:'valid',61:'eof'},{53:'write',57:'fail',59:'invalid',62:'done'},
                        52,{4:'[.again]'}))


def validate(arch,files,out):
    check_layouts(arch,out,('rustbox_primitives',),{
        'ports::base_codec::Format':'Base64: Base64Url Base32: Base32Hex Base16: Lsb Msb Z85: Base58:'})
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    c,hits = group([port],arch,'Utilities',3,__name__,{'encodeStream','decodeStream','transform'}.__contains__)
    verify(arch,out,'RadixPath',c,hits,extract,'encodeStream',(
        ('transform',2,'bb5','bb4','route true false false false = [.confine,.fail]'),
        ('transform',9,'bb11','bb10','route false true true false = [.confine,.acquire,.fail]'),
        ('transform',13,'bb14','bb64','route false false true true = [.confine,.acquire,.init,.read]'),
        ('transform',64,'bb65','bb66','route false false false true = [.confine,.acquire,.decode]'),
        ('transform',18,'bb20','bb19','collect true true false = [.fail]'),
        ('transform',19,'bb23','bb22','collect false false false = [.update,.read]'),
        ('transform',26,'bb28','bb27','collect false false true = [.update,.fail]'),
        ('transform',31,'bb33','bb32','result true false false = [.fail]'),
        ('transform',32,'bb36','bb35','result false true true = [.write]'),
        ('transform',35,'bb39','bb36','result false false true = [.chunks,.next]'),
        ('transform',41,'8192','8191','size = 8192'),
        ('transform',52,'bb54','bb53','output true false true = [.wrap,.write,.fail]'),
        ('transform',59,'bb61','bb60','output false true true = [.newline,.fail]'),
        ('encodeStream',(2,0),'4_usize','1_usize','widths[7]? = some 4'),
        ('encodeStream',11,'bb15','bb6','chunk false false false false false false = [.read,.groups,.encode,.wrap,.write,.carry,.again]'),
        ('encodeStream',9,'bb12','bb11','chunk true true false false false false = [.read,.fail]'),
        ('encodeStream',21,'bb23','bb22','chunk false true true false false false = [.read,.tail,.encode,.fail]'),
        ('encodeStream',48,'bb33','bb49','chunk false false false false false true = [.read,.groups,.encode,.wrap,.write,.fail]'),
        ('encodeStream',43,'bb33','bb44','chunk false true false true true true = [.read,.tail,.encode,.wrap,.newline,.write,.fail]'),
        ('decodeStream',11,'bb12','bb4','receive false true = [.translate,.scan]'),
        ('decodeStream',6,'bb9','bb8','receive true true = [.fail]'),
        ('decodeStream',19,'bb25','bb24','dash true false = [.plus,.next]'),
        ('decodeStream',22,'bb21','bb26','slash true false = [.invalid,.feed]'),
        ('decodeStream',23,'bb26','bb21','plus true true = [.skip,.next]'),
        ('decodeStream',(26,0),'33_u8','43_u8','mapped = [43,47,33]'),
        ('decodeStream',41,'bb44','bb42','urlFeed true true false = [.base64,.reject,.publish]'),
        ('decodeStream',42,'bb46','bb45','urlFeed true false true = [.base64,.finish,.publish]'),
        ('decodeStream',55,'bb57','bb56','publish true true false = [.write,.fail]'),
        ('decodeStream',56,'bb59','bb61','publish false false false = [.write,.invalid]'),
        ('decodeStream',61,'bb62','bb63','publish false true true = [.write,.done]')))
    return hits
