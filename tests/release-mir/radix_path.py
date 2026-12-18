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
    r = c['codec']
    require(r[22][:2],['_14 = const false;','_15 = const false;'])
    require(r[33][1],'_14 = const true;')
    require(r[35][1],'_15 = const true;')
    require('const Permute' in r[7][-1],True)
    require('const ports::base_codec::FORMATS' in r[28][1],True)
    require('transform(move _83, move _85, move _14, move _15, move _51)' in r[80][-1],True)
    for pc in (50,69,74,83,88):
        require(r[pc][0],f'_0 = const {int(pc!=83)}_i32;')
    def short(pc):
        value, = re.findall(r'(\d+): bb',r[pc][-1])
        return ('tag = '+value,int(value),0)
    def code(pc):
        return constant(r[pc],'i32')
    h,m,g = c['feed32'],c['emit32'],c['update']
    def literal(pc,i=0):
        return constant([h[pc][i]],'u8')
    require(h[9][-1].split(' ->')[0],'_13 = is_base32_symbol(copy _12, copy _2)')
    require('const base_encoding::B32_STD' in h[15][0] and 'const base_encoding::B32_STD' in h[17][0],True)
    require('= move _12;' in h[25][0],True)
    require('decode_quintet_std' in m[7][-1] and 'PartialEq>::eq' in m[20][-1],True)
    require('const ports::base_codec::Z85' in g[14][0] and '::position::' in g[17][-1],True)
    require('checked_mul(move _29, copy _42)' in g[26][-1],True)
    require('switchInt(copy _4)' in g[24][-1],True)
    require('Eq(move _40, const 0_u8)' in g[45][1],True)
    require('Eq(move _34, copy _43)' in g[29][4],True)
    def count(add,width,reset,kind):
        inc = constant([add],kind)
        initial = constant([reset],kind)
        return f'if used + {inc} = {width} then {initial} else used + {inc}'
    def limit(pc):
        a,b = re.findall(r'Le\(([^,]+), ([^)]+)\)',h[pc][0])[0]
        return ' ≤ '.join('n' if v=='copy _12' else literal(pc) for v in (a,b))
    return dict(
        option=project(r,{32:short(32),34:short(34),36:short(36),38:code(38)+' ≤ tag',
                           29:'tag ≤ '+code(29),51:'valid'},
                       {33:'decode',35:'ignore',39:'parse',52:'wrap',53:'diagnose',50:'fail',54:'select'},
                       32,{62:'[.next]'}),
        limits='['+','.join([constant([r[22][2]],'usize'),constant([r[28][2]],'i32'),
                             constant([r[28][4]],'usize')])+']',
        dispatch=project(r,{63:'extra',70:'chosen',81:'err'},
                         {64:'extra',69:'fail',75:'missing',74:'fail',79:'input',80:'invoke',
                          82:'diagnose',83:'good',88:'fail'},27),
        next32=count(h[25][1],re.findall(r'(\d+): bb',h[25][-1])[0],h[26][0],'usize'),
        next85=count(g[29][2],constant([g[2][1]],'u8'),g[40][1],'u8'),
        mapHex=project(h,{11:1,12:limit(12),16:limit(16),18:('n = 61',61,0),19:limit(19),20:limit(20)},
                       {13:'same',14:'invalid',15:'numeric',17:'upper',21:'padding'},11,{24:'[.save]'}),
        filter32=project(h,{5:('lf',10,0),7:'ignore',8:('pad',61,0),10:'symbol'},
                         {32:'skip'},5,{2:'[.next]',11:'[.translate]'}),
        translation='['+','.join([literal(15,1),literal(17,1),literal(17,2),literal(21),literal(14)])+']',
        block32=project(h,{25:('complete',8,0),27:'ok'},{26:'emit',29:'reject'},25,{2:'[.next]'}),
        last32=project(h,{6:'eof',33:('empty',0,1),36:'pad'},
                       {37:'reject',39:'pad',40:'emit',43:'done'},6),
        check32=project(m,{14:('allDigits',8,0),17:'empty'},
                        {13:'publish',15:'good',18:'reject',19:'encode',20:'compare'},13),
        z85=project(g,{9:('lf',10,0),12:7,23:'digit',24:'ignore',28:'fits',29:'complete',31:7},
                    {11:'skip',14:'alphabet',17:'position',25:'reject',26:'multiply',27:'add',29:'save',
                     30:'reject',34:'bigEndian',35:'publish',40:'reset',43:'skip'},9,{6:'[.next]'}),
        zlimits='['+constant(g[2],'u32')+','+constant([g[2][1]],'u8')+']',
        tail85=project(g,{10:'eof'},{45:'checkTail',46:'good'},10),
        widths='['+','.join(project(e,{0:i},{},stops=widths) for i in range(8))+']',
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


def tables(arch,text):
    # Check the actual option names, constructors, tags, and both array
    # orders. A reordered table changes which format the selector invokes.
    def body(header):
        _,section = text.split('\nconst '+header+' = {')
        return section.split('\n}',1)[0]
    formats = body('FORMATS: [base_codec::Format; 9]')
    options = body("base_codec::SPECS: [OptSpec<'_>; 12]")
    variants = 'Base64 Base64Url Base32 Base32Hex Base16 Lsb Msb Z85 Base58'.split()
    names = 'base64 base64url base32 base32hex base16 base2lsbf base2msbf z85 base58'.split()
    specs = [('decode','flag','100_u8'),('ignore-garbage','flag','105_u8'),('wrap','req','119_u8')]
    specs.extend((name,'long_flag',f'{256+i}_i32') for i,name in enumerate(names))
    def order(section,indices):
        require(re.findall(r'_0 = \[(.*?)\];',section),[', '.join(f'move _{i}' for i in indices)])
    def check(formats,options):
        order(formats,range(1,10))
        order(options,range(1,35,3))
        for i,variant in enumerate(variants,1):
            require(formats.count(f'_{i} = base_codec::Format::{variant};'),1)
        for i,(name,ctor,tag) in enumerate(specs):
            k = 3*i+1
            require(options.count(f'_{k+2} = const "{name}";'),1)
            require(options.count(f'_{k+1} = &(*_{k+2});'),1)
            require(options.count(f"_{k} = OptSpec::<'_>::{ctor}(move _{k+1}, const {tag}) -> [return: bb{i+1},"),1)

    check(formats,options)
    changes = [(formats.replace('::'+v+';', '::Other;'),options) for v in variants]
    for name,_,tag in specs:
        changes.append((formats,options.replace('"'+name+'"','"other"')))
        changes.append((formats,options.replace('const '+tag+')','const 0_i32)')))
    changes.extend(((formats.replace('move _1, move _2,','move _2, move _1,'),options),
                    (formats,options.replace('move _1, move _4,','move _4, move _1,'))))
    for a,b in changes:
        require((a,b)!=(formats,options),True)
        try:
            check(a,b)
        except ValueError:
            continue
        raise ValueError('accepted changed codec tables')
    print(arch,len(changes),'changed codec tables rejected')


def validate(arch,files,out):
    check_layouts(arch,out,('rustbox_primitives',),{
        'ports::base_codec::Format':'Base64: Base64Url Base32: Base32Hex Base16: Lsb Msb Z85: Base58:'})
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    tables(arch,port.read_text())
    c,hits = group([port],arch,'Utilities',5,__name__,{'codec','encodeStream','decodeStream','transform','update'}.__contains__)
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    check_layouts(arch,out,('rustbox_primitive_core',),{
        'base_encoding::Base32Decoder':'named block len'})
    code,more = group([core],None,'NumberTools',2,__name__,{'feed32','emit32'}.__contains__)
    c.update(code)
    hits.update(more)
    verify(arch,out,'RadixPath',c,hits,extract,'encodeStream',(
        ('codec',32,'bb33','bb34','option 100 true = [.decode,.next]'),
        ('codec',34,'bb35','bb36','option 105 true = [.ignore,.next]'),
        ('codec',51,'bb53','bb52','option 119 false = [.parse,.diagnose,.fail]'),
        ('codec',(29,0),'264_i32','263_i32','option 264 true = [.select,.next]'),
        ('codec',(38,0),'256_i32','257_i32','option 256 true = [.select,.next]'),
        ('codec',(28,2),'256_i32','255_i32','limits = [76,256,9]'),
        ('codec',63,'bb64','bb70','dispatch true true false = [.extra,.fail]'),
        ('codec',70,'bb75','bb76','dispatch false false false = [.missing,.fail]'),
        ('codec',81,'bb82','bb83','dispatch false true true = [.input,.invoke,.diagnose,.fail]'),
        ('feed32',(26,0),'0_usize','8_usize','next32 7 = 0'),
        ('feed32',(25,1),'1_usize','2_usize','next32 0 = 1'),
        ('update',(40,1),'0_u8','5_u8','next85 4 = 0'),
        ('update',(29,2),'1_u8','2_u8','next85 0 = 1'),
        # Reproduce the old fallback that passed a foreign W..Z unchanged.
        ('feed32',18,'bb14','bb13','mapHex 87 = [.invalid,.save]'),
        ('feed32',(14,0),'33_u8','87_u8','translation = [48,65,10,61,33]'),
        ('feed32',(19,0),'86_u8','87_u8','mapHex 87 = [.invalid,.save]'),
        ('feed32',18,'bb21','bb14','mapHex 61 = [.padding,.save]'),
        ('feed32',10,'bb32','bb11','filter32 false true false false = [.skip,.next]'),
        ('feed32',25,'bb26','bb30','block32 true false = [.emit,.reject]'),
        ('feed32',27,'bb29','bb28','block32 true false = [.emit,.reject]'),
        ('feed32',36,'bb37','bb38','last32 true false true = [.reject]'),
        ('emit32',14,'bb16','bb15','check32 false true = [.publish,.reject]'),
        ('emit32',17,'bb19','bb18','check32 false false = [.publish,.encode,.compare]'),
        # A missing digit, including NUL, takes the same ignore edge.
        ('update',24,'bb43','bb25','z85 false false true true false = [.alphabet,.position,.skip,.next]'),
        ('update',24,'bb25','bb43','z85 false false false false false = [.alphabet,.position,.reject]'),
        ('update',(2,0),'85_u32','84_u32','zlimits = [85,5]'),
        ('update',28,'bb30','bb29','z85 false true true false false = [.alphabet,.position,.multiply,.add,.reject]'),
        ('update',10,'bb45','bb46','tail85 true = [.checkTail]'),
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
