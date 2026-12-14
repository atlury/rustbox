//! Flat zero-relocation `&'static str` name pools backing [`Register::name`],
//! [`Mnemonic::name`], [`Condition::name`], and [`SystemReg::name`].

use crate::enums::Condition;
use crate::mnemonic::Mnemonic;
use crate::register::Register;

#[inline]
const fn slice_pool(pool: &'static str, start: u16, end: u16) -> &'static str {
    pool.split_at(end as usize).0.split_at(start as usize).1
}

/// Name of a [`Register`], as a `&'static str`.
#[inline]
pub const fn register_name(reg: Register) -> &'static str {
    let i = reg as usize;
    slice_pool(REG_TEXT, REG_OFFS[i], REG_OFFS[i + 1])
}

/// Name of a [`Mnemonic`], as a `&'static str`.
#[inline]
pub const fn mnemonic_name(m: Mnemonic) -> &'static str {
    let i = m as usize;
    slice_pool(MNEM_TEXT, MNEM_OFFS[i], MNEM_OFFS[i + 1])
}

/// Name of a [`Condition`], as a `&'static str`.
#[inline]
pub const fn condition_name(c: Condition) -> &'static str {
    let off = (c as usize) * 2;
    COND_TEXT.split_at(off + 2).0.split_at(off).1
}

/// Optional override hook for [`crate::sysreg::SystemReg::name`] (currently empty).
#[inline]
pub const fn sysreg_name(_packed: u16) -> Option<&'static str> {
    None
}

static COND_TEXT: &str = "eqnehslomiplvsvchilsgeltgtlealnv";
static REG_TEXT: &str = "w0w1w2w3w4w5w6w7w8w9w10w11w12w13w14w15w16w17w18w19w20w21w22w23w24w25w26w27w28w29w30wzrwspx0x1x2x3x4x5x6x7x8x9x10x11x12x13x14x15x16x17x18x19x20x21x22x23x24x25x26x27x28x29x30xzrspb0b1b2b3b4b5b6b7b8b9b10b11b12b13b14b15b16b17b18b19b20b21b22b23b24b25b26b27b28b29b30b31h0h1h2h3h4h5h6h7h8h9h10h11h12h13h14h15h16h17h18h19h20h21h22h23h24h25h26h27h28h29h30h31s0s1s2s3s4s5s6s7s8s9s10s11s12s13s14s15s16s17s18s19s20s21s22s23s24s25s26s27s28s29s30s31d0d1d2d3d4d5d6d7d8d9d10d11d12d13d14d15d16d17d18d19d20d21d22d23d24d25d26d27d28d29d30d31q0q1q2q3q4q5q6q7q8q9q10q11q12q13q14q15q16q17q18q19q20q21q22q23q24q25q26q27q28q29q30q31v0v1v2v3v4v5v6v7v8v9v10v11v12v13v14v15v16v17v18v19v20v21v22v23v24v25v26v27v28v29v30v31z0z1z2z3z4z5z6z7z8z9z10z11z12z13z14z15z16z17z18z19z20z21z22z23z24z25z26z27z28z29z30z31p0p1p2p3p4p5p6p7p8p9p10p11p12p13p14p15pf0pf1pf2pf3pf4pf5pf6pf7pf8pf9pf10pf11pf12pf13pf14pf15pf16pf17pf18pf19pf20pf21pf22pf23pf24pf25pf26pf27pf28pf29pf30pf31zt0nzcvffrzapc";
#[rustfmt::skip]
static REG_OFFS: [u16; 345] = [
    0, 0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 23, 26, 29, 32,
    35, 38, 41, 44, 47, 50, 53, 56, 59, 62, 65, 68, 71, 74, 77, 80,
    83, 86, 89, 91, 93, 95, 97, 99, 101, 103, 105, 107, 109, 112, 115, 118,
    121, 124, 127, 130, 133, 136, 139, 142, 145, 148, 151, 154, 157, 160, 163, 166,
    169, 172, 175, 177, 179, 181, 183, 185, 187, 189, 191, 193, 195, 197, 200, 203,
    206, 209, 212, 215, 218, 221, 224, 227, 230, 233, 236, 239, 242, 245, 248, 251,
    254, 257, 260, 263, 265, 267, 269, 271, 273, 275, 277, 279, 281, 283, 286, 289,
    292, 295, 298, 301, 304, 307, 310, 313, 316, 319, 322, 325, 328, 331, 334, 337,
    340, 343, 346, 349, 351, 353, 355, 357, 359, 361, 363, 365, 367, 369, 372, 375,
    378, 381, 384, 387, 390, 393, 396, 399, 402, 405, 408, 411, 414, 417, 420, 423,
    426, 429, 432, 435, 437, 439, 441, 443, 445, 447, 449, 451, 453, 455, 458, 461,
    464, 467, 470, 473, 476, 479, 482, 485, 488, 491, 494, 497, 500, 503, 506, 509,
    512, 515, 518, 521, 523, 525, 527, 529, 531, 533, 535, 537, 539, 541, 544, 547,
    550, 553, 556, 559, 562, 565, 568, 571, 574, 577, 580, 583, 586, 589, 592, 595,
    598, 601, 604, 607, 609, 611, 613, 615, 617, 619, 621, 623, 625, 627, 630, 633,
    636, 639, 642, 645, 648, 651, 654, 657, 660, 663, 666, 669, 672, 675, 678, 681,
    684, 687, 690, 693, 695, 697, 699, 701, 703, 705, 707, 709, 711, 713, 716, 719,
    722, 725, 728, 731, 734, 737, 740, 743, 746, 749, 752, 755, 758, 761, 764, 767,
    770, 773, 776, 779, 781, 783, 785, 787, 789, 791, 793, 795, 797, 799, 802, 805,
    808, 811, 814, 817, 820, 823, 826, 829, 832, 835, 838, 841, 844, 847, 851, 855,
    859, 863, 867, 871, 875, 879, 883, 887, 891, 895, 899, 903, 907, 911, 915, 919,
    923, 927, 931, 935, 938, 942, 945, 947, 949,
];
static MNEM_TEXT: &str = "addsubldrstrbblmovzrevdadcadcsaddssubssbcsbcsadradrpnegnegsngcngcscmpcmnmovmovnmovkandandsorrorneoreonbicbicststmvnsbfmbfmubfmsbfxsbfizbfibfxilbfcubfxubfizextrlsllsrasrrorlslvlsrvasrvrorvsxtbsxthsxtwuxtbuxthcselcsinccsinvcsnegcsetcsetmcinccinvcnegccmnccmprbitrev16revrev32clzclsudivsdivcrc32bcrc32hcrc32wcrc32xcrc32cbcrc32chcrc32cwcrc32cxmaddmsubmulmnegsmaddlsmsublsmullsmneglsmulhumaddlumsublumullumneglumulhbrblrreteretdrpscbzcbnztbztbnzbraabraazbrabbrabzblraablraazblrabblrabzsvchvcsmcbrkhltdcps1dcps2dcps3nopyieldwfewfisevsevlesbpsbcsdbbtihintclrexdsbdmbisbssbbpssbbsbmsrmrssyssyslicdcattlbicfinvaxflagxaflagpaciapacibpacdapacdbpacizapacizbpacdzapacdzbpacia1716pacib1716paciasppaciazpacibsppacibzpacgaautiaautibautdaautdbautizaautizbautdzaautdzbautia1716autib1716autiaspautiazautibspautibzxpacixpacdxpaclriretaaretaberetaaeretabldrbldrhldrsbldrshldrswstrbstrhldursturldurbldurhldursbldurshldurswsturbsturhldtrsttrldtrbldtrhldtrsbldtrshldtrswsttrbsttrhprfmprfumldpstpldpswldnpstnpldarldarbldarhstlrstlrbstlrhldxrldxrbldxrhldxpstxrstxrbstxrhstxpldaxrldaxrbldaxrhldaxpstlxrstlxrbstlxrhstlxpldaprldaprbldaprhstllrstllrbstllrhldlarldlarbldlarhcascasacaslcasalcasbcasabcaslbcasalbcashcasahcaslhcasalhcaspcaspacasplcaspalld64bst64bst64bvst64bv0ldclrpldclrpaldclrpalldclrplldsetpldsetpaldsetpalldsetplldtaddldtaddaldtaddalldtaddlldtclrldtclraldtclralldtclrlldtsetldtsetaldtsetalldtsetlrcwcasrcwcasarcwcasalrcwcaslrcwcasprcwcasparcwcaspalrcwcasplrcwclrprcwclrparcwclrpalrcwclrplrcwscasrcwscasarcwscasalrcwscaslrcwscasprcwscasparcwscaspalrcwscasplrcwsclrprcwsclrparcwsclrpalrcwsclrplrcwsetprcwsetparcwsetpalrcwsetplrcwssetprcwssetparcwssetpalrcwssetplrcwsswpprcwsswpparcwsswppalrcwsswpplrcwswpprcwswpparcwswppalrcwswpplrcwclrrcwclrarcwclralrcwclrlrcwsetrcwsetarcwsetalrcwsetlrcwswprcwswparcwswpalrcwswplrcwsclrrcwsclrarcwsclralrcwsclrlrcwssetrcwssetarcwssetalrcwssetlrcwsswprcwsswparcwsswpalrcwsswplswppswppaswppalswpplswptswptaswptalswptlswpswpaswplswpalswpbswpabswplbswpalbswphswpahswplhswpalhldaddldclrldeorldsetldsmaxldsminldumaxlduminldaddaldclraldeoraldsetaldaddlldclrlldeorlldsetlldaddalldclralldeoralldsetalstaddstclrsteorstsetstsmaxstsminstumaxstuminldraaldrabldapurldapurbldapurhldapursbldapurshldapurswstlurstlurbstlurhldiappstilpldtpsttpldtnpsttnpstgstzgst2gstz2gstgpldgldgmstgmstzgmcpyfpcpyfpwtcpyfprtcpyfptcpyfpwncpyfpwtwncpyfprtwncpyfptwncpyfprncpyfpwtrncpyfprtrncpyfptrncpyfpncpyfpwtncpyfprtncpyfptncpyfmcpyfmwtcpyfmrtcpyfmtcpyfmwncpyfmwtwncpyfmrtwncpyfmtwncpyfmrncpyfmwtrncpyfmrtrncpyfmtrncpyfmncpyfmwtncpyfmrtncpyfmtncpyfecpyfewtcpyfertcpyfetcpyfewncpyfewtwncpyfertwncpyfetwncpyferncpyfewtrncpyfertrncpyfetrncpyfencpyfewtncpyfertncpyfetnsetpsetptsetpnsetptnsetmsetmtsetmnsetmtnsetesetetsetensetetncpypcpypwtcpyprtcpyptcpypwncpypwtwncpyprtwncpyptwncpyprncpypwtrncpyprtrncpyptrncpypncpypwtncpyprtncpyptncpymcpymwtcpymrtcpymtcpymwncpymwtwncpymrtwncpymtwncpymrncpymwtrncpymrtrncpymtrncpymncpymwtncpymrtncpymtncpyecpyewtcpyertcpyetcpyewncpyewtwncpyertwncpyetwncpyerncpyewtrncpyertrncpyetrncpyencpyewtncpyertncpyetnsetgpsetgptsetgpnsetgptnsetgmsetgmtsetgmnsetgmtnsetgesetgetsetgensetgetnldaddabldaddahldaddalbldaddalhldaddbldaddhldaddlbldaddlhldclrabldclrahldclralbldclralhldclrbldclrhldclrlbldclrlhldeorabldeorahldeoralbldeoralhldeorbldeorhldeorlbldeorlhldsetabldsetahldsetalbldsetalhldsetbldsethldsetlbldsetlhldsmaxaldsmaxabldsmaxahldsmaxalldsmaxalbldsmaxalhldsmaxbldsmaxhldsmaxlldsmaxlbldsmaxlhldsminaldsminabldsminahldsminalldsminalbldsminalhldsminbldsminhldsminlldsminlbldsminlhldumaxaldumaxabldumaxahldumaxalldumaxalbldumaxalhldumaxbldumaxhldumaxlldumaxlbldumaxlhlduminalduminablduminahlduminallduminalblduminalhlduminblduminhlduminllduminlblduminlhstaddbstaddhstaddlstaddlbstaddlhstclrbstclrhstclrlstclrlbstclrlhsteorbsteorhsteorlsteorlbsteorlhstsetbstsethstsetlstsetlbstsetlhstsmaxbstsmaxhstsmaxlstsmaxlbstsmaxlhstsminbstsminhstsminlstsminlbstsminlhstumaxbstumaxhstumaxlstumaxlbstumaxlhstuminbstuminhstuminlstuminlbstuminlhfmovfcvtfcvtzsfcvtzufcvtasfcvtaufcvtmsfcvtmufcvtnsfcvtnufcvtpsfcvtpuscvtfucvtffabsfnegfsqrtfaddfsubfmulfdivfnmulfmaddfmsubfnmaddfnmsubfmaxfminfmaxnmfminnmfcmpfcmpefccmpfccmpefcselfrintafrintifrintmfrintnfrintpfrintxfrintzfjcvtzsfrint32xfrint32zfrint64xfrint64zbfcvtdupinsumovsmovmovimvnitbltbxluti2luti4extzip1zip2uzp1uzp2zipuzptrn1trn2addvcntld1ld2ld3ld4st1st2st3st4ld1rld2rld3rld4raddgsubgsubpsubpsirggmicfpcppdvptcanceltcommittstartttesttsbwfetwfitudfabsaddhnaddhn2addpcmeqcmgecmgtcmhicmhscmlecmltcmtstfabdfacgefacgtfaddpfcaddfcmeqfcmgefcmgtfcmlafcmlefcmltfcvtlfcvtl2fcvtnfcvtn2famaxfaminbfcvtnbfcvtn2f1cvtlf1cvtl2f2cvtlf2cvtl2bf1cvtlbf1cvtl2bf2cvtlbf2cvtl2fcvtxnfcvtxn2fmaxnmpfmaxnmvfmaxpfmaxvfminnmpfminnmvfminpfminvfmlafmlalfmlal2fmlsfmlslfmlsl2fmulxfrecpefrecpsfrecpxfrsqrtefrsqrtsmlamlspmulpmullpmull2raddhnraddhn2rev64rsubhnrsubhn2sabasabalsabal2sabdsabdlsabdl2sadalpsaddlsaddl2saddlpsaddlvsaddwsaddw2shaddshllshll2shsubsmaxsmaxpsmaxvsminsminpsminvsmlalsmlal2smlslsmlsl2smull2sqabssqaddsqdmlalsqdmlal2sqdmlslsqdmlsl2sqdmulhsqdmullsqdmull2sqnegsqrdmlahsqrdmlshsqrdmulhsqrshlsqshlsqsubsqxtnsqxtn2sqxtunsqxtun2srhaddsrshlsshlssublssubl2ssubwssubw2subhnsubhn2suqadduabauabaluabal2uabduabdluabdl2uadalpuaddluaddl2uaddlpuaddlvuaddwuaddw2uhadduhsubumaxumaxpumaxvuminuminpuminvumlalumlal2umlslumlsl2umull2uqadduqrshluqshluqsubuqxtnuqxtn2urecpeurhaddurshlursqrteushlusqaddusublusubl2usubwusubw2xtnxtn2sshrushrsrshrurshrssrausrasrsraursrashlsqshlushrnshrn2rshrnrshrn2sqshrnsqshrn2sqrshrnsqrshrn2uqshrnuqshrn2uqrshrnuqrshrn2sqshrunsqshrun2sqrshrunsqrshrun2sshllsshll2ushllushll2sxtlsxtl2uxtluxtl2slisrisubrsdivrudivrmadmsbcnotnotindexmovprfxasrdasrrlslrlsrrsaddvuaddvandvorveorvdupmcpyselinsrcmpeqcmpgecmpgtcmphicmphscmpnecmplecmplocmplscmpltincbinchincwincddecbdechdecwdecdsqincbsqinchsqincwsqincdsqdecbsqdechsqdecwsqdecduqincbuqinchuqincwuqincduqdecbuqdechuqdecwuqdecdincpdecpsqincpsqdecpuqincpuqdecpcntbcnthcntwcntdcntpaddvladdplrdvlsdotudotusdotsudotmovsnotsorrseorsornsnandnandsnornorsrdffruxtwcaddsqcaddcmlacdotsqrdcmlahsmullbsmulltumullbumulltsmlalbsmlaltumlalbumlaltsmlslbsmlsltumlslbumlsltsqdmullbsqdmulltsqdmlalbsqdmlaltsqdmlslbsqdmlsltsqdmlslbtsqdmlalbtsabdlbsabdltuabdlbuabdltpmullbpmulltshsubruhsubrsmmlaummlausmmlahistcntbfmmlarevbrevhrevwsplicecompactsunpkhisunpklouunpkhiuunpklopunpkhipunpkloclastaclastblastalastbptrueptruespfalseptestpfirstpnextrdffrswrffrsetffrbrkabrkasbrkbbrkbsbrknbrknsbrkpabrkpasbrkpbbrkpbswhileltwhilelewhilelowhilelswhilegewhilegtwhilehiwhilehswhilerwwhilewrctermeqctermnepmovexpanddupqextqaddqvsmaxqvumaxqvsminqvuminqvorqveorqvandqvfaddqvfmaxnmqvfminnmqvfmaxqvfminqvfmadfmsbfnmadfnmsbfnmlafnmlsfscalefaddafaddvflogbfexpaftmadftsmulftsselfcvtltfcvtntfcvtxfcvtxntfmmlabfdotbfmlalbbfmlaltbfcvtntfmlalbfmlaltfmlslbfmlsltfdivrfsubrfcmnefcmuofdupld1bld1hld1wld1dld1sbld1shld1swldff1bldff1hldff1wldff1dldff1sbldff1shldff1swldnf1bldnf1hldnf1wldnf1dldnf1sbldnf1shldnf1swldnt1bldnt1hldnt1wldnt1dldnt1sbldnt1shldnt1swld1rbld1rhld1rwld1rdld1rsbld1rshld1rswld1rqbld1rqhld1rqwld1rqdld1robld1rohld1rowld1rodld2bld2hld2wld2dld3bld3hld3wld3dld4bld4hld4wld4dst1bst1hst1wst1dst2bst2hst2wst2dst3bst3hst3wst3dst4bst4hst4wst4dstnt1bstnt1hstnt1wstnt1dprfbprfhprfwprfdeor3bcaxbslbsl1nbsl2nnbslxarrax1saddlbsaddltuaddlbuaddltssublbssubltusublbusubltsaddwbsaddwtuaddwbuaddwtssubwbssubwtusubwbusubwtaddhnbaddhntsubhnbsubhntraddhnbraddhntrsubhnbrsubhntsaddlbtssublbtssubltbsabalbsabaltuabalbuabaltadclbadcltsbclbsbcltsqsubruqsubrsqshlruqshlrsrshlrurshlrsqrshlruqrshlrsshllbsshlltushllbushlltshrnbshrntrshrnbrshrntsqshrnbsqshrntsqrshrnbsqrshrntuqshrnbuqshrntuqrshrnbuqrshrntsqshrunbsqshruntsqrshrunbsqrshruntsqxtnbsqxtntsqxtunbsqxtuntuqxtnbuqxtntbextbdepbgrpeorbteortbhistsegsm4esm4ekeymatchnmatchaesdaeseaesmcaesimcsclampuclampfclampbfclampsha1csha1psha1msha1hsha1su0sha1su1sha256hsha256h2sha256su0sha256su1sha512hsha512h2sha512su0sha512su1sm3ss1sm3tt1asm3tt1bsm3tt2asm3tt2bsm3partw1sm3partw2rmifsetf8setf16smstartsmstopmovafmopafmopsbfmopabfmopssmopasmopsumopaumopssumopasumopsusmopausmopsaddhaaddvazerold1qst1qbitbifctzmrrsmsrrsysptlbipsmlallsmlsllumlallumlsllusmlallsumlallfmlallbfmlabfmlsbfmulbfmlalbfmlslftmopastmopabftmopautmopasutmopaustmopazipq1zipq2uzpq1uzpq2tblqtbxqaddptsubptmaddptmsubptcbgtcbgecbhicbhscbeqcbnecbltcblocbbgtcbbgecbbhicbbhscbbeqcbbnecbhgtcbhgecbhhicbhhscbheqcbhnefdotfmlallbbfmlallbtfmlalltbfmlallttfvdotbfvdotuvdotsvdotsuvdotusvdotfvdotbfvdottldtxrldatxrsttxrstltxrcastcasatcasltcasaltcasptcaspatcaspltcaspaltaddsvladdsplrdsvlsqrshruqrshrsqrshruldfaddldfaddaldfaddlldfaddalldfmaxldfmaxaldfmaxlldfmaxalldfminldfminaldfminlldfminalldfmaxnmldfmaxnmaldfmaxnmlldfmaxnmalldfminnmldfminnmaldfminnmlldfminnmalstfaddstfaddlstfmaxstfmaxlstfminstfminlstfmaxnmstfmaxnmlstfminnmstfminnmlldbfaddldbfaddaldbfaddlldbfaddalldbfmaxldbfmaxaldbfmaxlldbfmaxalldbfminldbfminaldbfminlldbfminalldbfmaxnmldbfmaxnmaldbfmaxnmlldbfmaxnmalldbfminnmldbfminnmaldbfminnmlldbfminnmalstbfaddstbfaddlstbfmaxstbfmaxlstbfminstbfminlstbfmaxnmstbfmaxnmlstbfminnmstbfminnmlld2qld3qld4qst2qst3qst4qmovazbcretaasppcretabsppcautiasppcautibsppcpaciasppcpacibsppcpacnbiasppcpacnbibsppcautiasppcrautibsppcrretaasppcrretabsppcrbmopabmopsfmop4afmop4sbfmop4abfmop4ssmop4asmop4sumop4aumop4ssumop4asumop4susmop4ausmop4sbfaddbfsubbfmaxbfminbfmaxnmbfminnmpselbfmlslbbfmlsltlastpfirstprprfmaddqpaddsubpluti6madptmlaptldappldapstlppmlalaesemcaesdimcsqcvtnuqcvtnsqcvtunsetgopsetgoptsetgopnsetgoptnsetgomsetgomtsetgomnsetgomtnsetgoesetgoetsetgoensetgoetntchangeftchangebbf2cvtscvtfltbfscalesunpkuunpksqcvtuqcvtsqcvtufcvtzsnfcvtzunf1cvtf2cvtbf1cvtf1cvtltf2cvtltbf1cvtltbf2cvtltfcvtnbucvtfltpextmovtplbigicgicrmlbiapastrcitcospgcspushmgcspopmgcsss1gcsss2gcspushxgcspopxgcspopcxgcsbgcsstrgcssttrtentershuhstshhstcphchkfeatdghclrbhbpacmgsbbrbldxldystxstyldzstzldzistziextrxextryfma64fms64fma32fms32mac16fma16fms16setclrvecintvecfpmatintmatfpgenlutgentergexit";
#[rustfmt::skip]
static MNEM_OFFS: [u16; 1706] = [
    0, 0, 3, 6, 9, 12, 13, 15, 19, 23, 26, 30, 34, 38, 41, 45,
    48, 52, 55, 59, 62, 66, 69, 72, 75, 79, 83, 86, 90, 93, 96, 99,
    102, 105, 109, 112, 115, 119, 122, 126, 130, 135, 138, 143, 146, 150, 155, 159,
    162, 165, 168, 171, 175, 179, 183, 187, 191, 195, 199, 203, 207, 211, 216, 221,
    226, 230, 235, 239, 243, 247, 251, 255, 259, 264, 267, 272, 275, 278, 282, 286,
    292, 298, 304, 310, 317, 324, 331, 338, 342, 346, 349, 353, 359, 365, 370, 376,
    381, 387, 393, 398, 404, 409, 411, 414, 417, 421, 425, 428, 432, 435, 439, 443,
    448, 452, 457, 462, 468, 473, 479, 482, 485, 488, 491, 494, 499, 504, 509, 512,
    517, 520, 523, 526, 530, 533, 536, 540, 543, 547, 552, 555, 558, 561, 565, 570,
    572, 575, 578, 581, 585, 587, 589, 591, 595, 600, 606, 612, 617, 622, 627, 632,
    638, 644, 650, 656, 665, 674, 681, 687, 694, 700, 705, 710, 715, 720, 725, 731,
    737, 743, 749, 758, 767, 774, 780, 787, 793, 798, 803, 810, 815, 820, 826, 832,
    836, 840, 845, 850, 855, 859, 863, 867, 871, 876, 881, 887, 893, 899, 904, 909,
    913, 917, 922, 927, 933, 939, 945, 950, 955, 959, 964, 967, 970, 975, 979, 983,
    987, 992, 997, 1001, 1006, 1011, 1015, 1020, 1025, 1029, 1033, 1038, 1043, 1047, 1052, 1058,
    1064, 1069, 1074, 1080, 1086, 1091, 1096, 1102, 1108, 1113, 1119, 1125, 1130, 1136, 1142, 1145,
    1149, 1153, 1158, 1162, 1167, 1172, 1178, 1182, 1187, 1192, 1198, 1202, 1207, 1212, 1218, 1223,
    1228, 1234, 1241, 1247, 1254, 1262, 1269, 1275, 1282, 1290, 1297, 1303, 1310, 1318, 1325, 1331,
    1338, 1346, 1353, 1359, 1366, 1374, 1381, 1387, 1394, 1402, 1409, 1416, 1424, 1433, 1441, 1448,
    1456, 1465, 1473, 1480, 1488, 1497, 1505, 1513, 1522, 1532, 1541, 1549, 1558, 1568, 1577, 1584,
    1592, 1601, 1609, 1617, 1626, 1636, 1645, 1653, 1662, 1672, 1681, 1688, 1696, 1705, 1713, 1719,
    1726, 1734, 1741, 1747, 1754, 1762, 1769, 1775, 1782, 1790, 1797, 1804, 1812, 1821, 1829, 1836,
    1844, 1853, 1861, 1868, 1876, 1885, 1893, 1897, 1902, 1908, 1913, 1917, 1922, 1928, 1933, 1936,
    1940, 1944, 1949, 1953, 1958, 1963, 1969, 1973, 1978, 1983, 1989, 1994, 1999, 2004, 2009, 2015,
    2021, 2027, 2033, 2039, 2045, 2051, 2057, 2063, 2069, 2075, 2081, 2088, 2095, 2102, 2109, 2114,
    2119, 2124, 2129, 2135, 2141, 2147, 2153, 2158, 2163, 2169, 2176, 2183, 2191, 2199, 2207, 2212,
    2218, 2224, 2230, 2235, 2239, 2243, 2248, 2253, 2256, 2260, 2264, 2269, 2273, 2276, 2280, 2284,
    2289, 2294, 2301, 2308, 2314, 2321, 2330, 2339, 2347, 2354, 2363, 2372, 2380, 2386, 2394, 2402,
    2409, 2414, 2421, 2428, 2434, 2441, 2450, 2459, 2467, 2474, 2483, 2492, 2500, 2506, 2514, 2522,
    2529, 2534, 2541, 2548, 2554, 2561, 2570, 2579, 2587, 2594, 2603, 2612, 2620, 2626, 2634, 2642,
    2649, 2653, 2658, 2663, 2669, 2673, 2678, 2683, 2689, 2693, 2698, 2703, 2709, 2713, 2719, 2725,
    2730, 2736, 2744, 2752, 2759, 2765, 2773, 2781, 2788, 2793, 2800, 2807, 2813, 2817, 2823, 2829,
    2834, 2840, 2848, 2856, 2863, 2869, 2877, 2885, 2892, 2897, 2904, 2911, 2917, 2921, 2927, 2933,
    2938, 2944, 2952, 2960, 2967, 2973, 2981, 2989, 2996, 3001, 3008, 3015, 3021, 3026, 3032, 3038,
    3045, 3050, 3056, 3062, 3069, 3074, 3080, 3086, 3093, 3100, 3107, 3115, 3123, 3129, 3135, 3142,
    3149, 3156, 3163, 3171, 3179, 3185, 3191, 3198, 3205, 3212, 3219, 3227, 3235, 3241, 3247, 3254,
    3261, 3268, 3275, 3283, 3291, 3297, 3303, 3310, 3317, 3324, 3332, 3340, 3348, 3357, 3366, 3373,
    3380, 3387, 3395, 3403, 3410, 3418, 3426, 3434, 3443, 3452, 3459, 3466, 3473, 3481, 3489, 3496,
    3504, 3512, 3520, 3529, 3538, 3545, 3552, 3559, 3567, 3575, 3582, 3590, 3598, 3606, 3615, 3624,
    3631, 3638, 3645, 3653, 3661, 3667, 3673, 3679, 3686, 3693, 3699, 3705, 3711, 3718, 3725, 3731,
    3737, 3743, 3750, 3757, 3763, 3769, 3775, 3782, 3789, 3796, 3803, 3810, 3818, 3826, 3833, 3840,
    3847, 3855, 3863, 3870, 3877, 3884, 3892, 3900, 3907, 3914, 3921, 3929, 3937, 3941, 3945, 3951,
    3957, 3963, 3969, 3975, 3981, 3987, 3993, 3999, 4005, 4010, 4015, 4019, 4023, 4028, 4032, 4036,
    4040, 4044, 4049, 4054, 4059, 4065, 4071, 4075, 4079, 4085, 4091, 4095, 4100, 4105, 4111, 4116,
    4122, 4128, 4134, 4140, 4146, 4152, 4158, 4165, 4173, 4181, 4189, 4197, 4202, 4205, 4208, 4212,
    4216, 4220, 4224, 4227, 4230, 4235, 4240, 4243, 4247, 4251, 4255, 4259, 4262, 4265, 4269, 4273,
    4277, 4280, 4283, 4286, 4289, 4292, 4295, 4298, 4301, 4304, 4308, 4312, 4316, 4320, 4324, 4328,
    4332, 4337, 4340, 4343, 4346, 4349, 4352, 4359, 4366, 4372, 4377, 4380, 4384, 4388, 4391, 4394,
    4399, 4405, 4409, 4413, 4417, 4421, 4425, 4429, 4433, 4437, 4442, 4446, 4451, 4456, 4461, 4466,
    4471, 4476, 4481, 4486, 4491, 4496, 4501, 4507, 4512, 4518, 4523, 4528, 4534, 4541, 4547, 4554,
    4560, 4567, 4574, 4582, 4589, 4597, 4603, 4610, 4617, 4624, 4629, 4634, 4641, 4648, 4653, 4658,
    4662, 4667, 4673, 4677, 4682, 4688, 4693, 4699, 4705, 4711, 4718, 4725, 4728, 4731, 4735, 4740,
    4746, 4752, 4759, 4764, 4770, 4777, 4781, 4786, 4792, 4796, 4801, 4807, 4813, 4818, 4824, 4830,
    4836, 4841, 4847, 4852, 4856, 4861, 4866, 4870, 4875, 4880, 4884, 4889, 4894, 4899, 4905, 4910,
    4916, 4922, 4927, 4932, 4939, 4947, 4954, 4962, 4969, 4976, 4984, 4989, 4997, 5005, 5013, 5019,
    5024, 5029, 5034, 5040, 5046, 5053, 5059, 5064, 5068, 5073, 5079, 5084, 5090, 5095, 5101, 5107,
    5111, 5116, 5122, 5126, 5131, 5137, 5143, 5148, 5154, 5160, 5166, 5171, 5177, 5182, 5187, 5191,
    5196, 5201, 5205, 5210, 5215, 5220, 5226, 5231, 5237, 5243, 5248, 5254, 5259, 5264, 5269, 5275,
    5281, 5287, 5292, 5299, 5303, 5309, 5314, 5320, 5325, 5331, 5334, 5338, 5342, 5346, 5351, 5356,
    5360, 5364, 5369, 5374, 5377, 5383, 5387, 5392, 5397, 5403, 5409, 5416, 5423, 5431, 5437, 5444,
    5451, 5459, 5466, 5474, 5482, 5491, 5496, 5502, 5507, 5513, 5517, 5522, 5526, 5531, 5534, 5537,
    5541, 5546, 5551, 5554, 5557, 5561, 5564, 5569, 5576, 5580, 5584, 5588, 5592, 5597, 5602, 5606,
    5609, 5613, 5617, 5620, 5623, 5627, 5632, 5637, 5642, 5647, 5652, 5657, 5662, 5667, 5672, 5677,
    5681, 5685, 5689, 5693, 5697, 5701, 5705, 5709, 5715, 5721, 5727, 5733, 5739, 5745, 5751, 5757,
    5763, 5769, 5775, 5781, 5787, 5793, 5799, 5805, 5809, 5813, 5819, 5825, 5831, 5837, 5841, 5845,
    5849, 5853, 5857, 5862, 5867, 5871, 5875, 5879, 5884, 5889, 5893, 5897, 5901, 5905, 5909, 5913,
    5918, 5921, 5925, 5930, 5934, 5938, 5944, 5948, 5952, 5961, 5967, 5973, 5979, 5985, 5991, 5997,
    6003, 6009, 6015, 6021, 6027, 6033, 6041, 6049, 6057, 6065, 6073, 6081, 6090, 6099, 6105, 6111,
    6117, 6123, 6129, 6135, 6141, 6147, 6152, 6157, 6163, 6170, 6176, 6180, 6184, 6188, 6194, 6201,
    6208, 6215, 6222, 6229, 6236, 6243, 6249, 6255, 6260, 6265, 6270, 6276, 6282, 6287, 6293, 6298,
    6304, 6309, 6315, 6319, 6324, 6328, 6333, 6337, 6342, 6347, 6353, 6358, 6364, 6371, 6378, 6385,
    6392, 6399, 6406, 6413, 6420, 6427, 6434, 6441, 6448, 6452, 6458, 6462, 6466, 6471, 6477, 6483,
    6489, 6495, 6499, 6504, 6509, 6515, 6523, 6531, 6537, 6543, 6547, 6551, 6556, 6561, 6566, 6571,
    6577, 6582, 6587, 6592, 6597, 6602, 6608, 6614, 6620, 6626, 6631, 6638, 6643, 6648, 6655, 6662,
    6669, 6675, 6681, 6687, 6693, 6698, 6703, 6708, 6713, 6717, 6721, 6725, 6729, 6733, 6738, 6743,
    6748, 6754, 6760, 6766, 6772, 6779, 6786, 6793, 6799, 6805, 6811, 6817, 6824, 6831, 6838, 6844,
    6850, 6856, 6862, 6869, 6876, 6883, 6888, 6893, 6898, 6903, 6909, 6915, 6921, 6927, 6933, 6939,
    6945, 6951, 6957, 6963, 6969, 6973, 6977, 6981, 6985, 6989, 6993, 6997, 7001, 7005, 7009, 7013,
    7017, 7021, 7025, 7029, 7033, 7037, 7041, 7045, 7049, 7053, 7057, 7061, 7065, 7069, 7073, 7077,
    7081, 7087, 7093, 7099, 7105, 7109, 7113, 7117, 7121, 7125, 7129, 7132, 7137, 7142, 7146, 7149,
    7153, 7159, 7165, 7171, 7177, 7183, 7189, 7195, 7201, 7207, 7213, 7219, 7225, 7231, 7237, 7243,
    7249, 7255, 7261, 7267, 7273, 7280, 7287, 7294, 7301, 7308, 7315, 7322, 7328, 7334, 7340, 7346,
    7351, 7356, 7361, 7366, 7372, 7378, 7384, 7390, 7396, 7402, 7409, 7416, 7422, 7428, 7434, 7440,
    7445, 7450, 7456, 7462, 7469, 7476, 7484, 7492, 7499, 7506, 7514, 7522, 7530, 7538, 7547, 7556,
    7562, 7568, 7575, 7582, 7588, 7594, 7598, 7602, 7606, 7611, 7616, 7623, 7627, 7634, 7639, 7645,
    7649, 7653, 7658, 7664, 7670, 7676, 7682, 7689, 7694, 7699, 7704, 7709, 7716, 7723, 7730, 7738,
    7747, 7756, 7763, 7771, 7780, 7789, 7795, 7802, 7809, 7816, 7823, 7832, 7841, 7845, 7850, 7856,
    7863, 7869, 7873, 7878, 7883, 7889, 7895, 7900, 7905, 7910, 7915, 7921, 7927, 7933, 7939, 7944,
    7949, 7953, 7957, 7961, 7964, 7967, 7970, 7974, 7978, 7982, 7987, 7993, 7999, 8005, 8011, 8018,
    8025, 8031, 8036, 8041, 8046, 8052, 8058, 8064, 8070, 8077, 8083, 8090, 8097, 8102, 8107, 8112,
    8117, 8121, 8125, 8130, 8135, 8141, 8147, 8151, 8155, 8159, 8163, 8167, 8171, 8175, 8179, 8184,
    8189, 8194, 8199, 8204, 8209, 8214, 8219, 8224, 8229, 8234, 8239, 8243, 8251, 8259, 8267, 8275,
    8280, 8286, 8291, 8296, 8302, 8308, 8314, 8320, 8325, 8331, 8336, 8342, 8346, 8351, 8356, 8362,
    8367, 8373, 8379, 8386, 8392, 8398, 8403, 8409, 8415, 8422, 8428, 8435, 8442, 8450, 8456, 8463,
    8470, 8478, 8484, 8491, 8498, 8506, 8514, 8523, 8532, 8542, 8550, 8559, 8568, 8578, 8584, 8591,
    8597, 8604, 8610, 8617, 8625, 8634, 8642, 8651, 8658, 8666, 8674, 8683, 8690, 8698, 8706, 8715,
    8722, 8730, 8738, 8747, 8756, 8766, 8776, 8787, 8796, 8806, 8816, 8827, 8834, 8842, 8849, 8857,
    8864, 8872, 8881, 8891, 8900, 8910, 8914, 8918, 8922, 8926, 8930, 8934, 8939, 8941, 8950, 8959,
    8968, 8977, 8986, 8995, 9006, 9017, 9027, 9037, 9047, 9057, 9062, 9067, 9073, 9079, 9086, 9093,
    9099, 9105, 9111, 9117, 9124, 9131, 9138, 9145, 9150, 9155, 9160, 9165, 9172, 9179, 9183, 9190,
    9197, 9202, 9208, 9213, 9218, 9225, 9230, 9235, 9240, 9245, 9249, 9253, 9258, 9264, 9271, 9277,
    9283, 9290, 9296, 9303, 9310, 9318, 9324, 9331, 9338, 9346, 9352, 9359, 9366, 9374, 9382, 9390,
    9396, 9403, 9410, 9415, 9420, 9425, 9430, 9436, 9443, 9450, 9455, 9460, 9466, 9473, 9480, 9488,
    9496, 9502, 9509, 9513, 9517, 9521, 9524, 9528, 9532, 9536, 9541, 9545, 9553, 9560, 9566, 9572,
    9580, 9587, 9595, 9599, 9605, 9612, 9618, 9622, 9627, 9632, 9639, 9642, 9648, 9652, 9655, 9658,
    9661, 9664, 9667, 9670, 9673, 9676, 9680, 9684, 9689, 9694, 9699, 9704, 9709, 9714, 9719, 9724,
    9729, 9732, 9735, 9741, 9746, 9752, 9757, 9763, 9769, 9774,
];
