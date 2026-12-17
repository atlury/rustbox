"""Archive, parallel codec and kernel module utility contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_archive",)
    files = [p for p in files if p.name.startswith("rustbox_archive-") and "fn archives::run(" in p.read_text()]
    check_layouts(arch, out, crates, {
        "archives::zip::Writer": "named offset expanded central names deflate",
        "archives::Opt": ("named cpio zip image console op file root names fmt compression strip verbose null stdout "
                          "keep reproducible recursive uid gid mtime preserve_time permissions"),
        "archives::FdBuf": "named fd buf",
        "archives::Links": "named waiting saved delivered seen",
    })
    names = ("zipRun mtime extra64 central pushZip zipRead zipEncode zipCommit finishZip readZip zipMember "
             "zipChunk zipSummary archiveRun action selected write verbose initramfs tree create createBody "
             "createWalk createData createEnd operands argList sources walk childOrder readNames nameEntry "
             "member directory unpack readMember unpackCpio linkGroup linkOrder deferred linkTarget hardLink "
             "symlinkPath selectedNewc decideNewc deliverNewc stageNewc flushNewc finishLinks releaseLink "
             "threads encodeFrame parallel worker destination compressRun optionLevel job launch retire sink "
             "decodeLimited decodeChunk readModule moduleData moduleChunk moduleParse fields root lsmod "
             "lookup aliases info modinfo scan acyclic closureOrder depmod moduleSort moduleAlias active "
             "matchActive validPath component parameters manage manageEach command startup combined contains "
             "limit err label input inputReader inputChunk stage output version").split()
    variants = ("tree", "create", "walk", "unpack", "readMember", "job", "launch", "retire", "moduleData", "scan", "stage")
    return certify(arch, out, files, "archivecmd", "ArchiveTools", "ArchiveCmdConstants", crates, 130, names, variants)
