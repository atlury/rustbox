"""Join the compiled-effect checks to their original per-body graph contracts."""
import csv
from compose import require


def validate(arch, files, out):
    import admin_path, boot_path, config_path, event_path, platform_path, timer_path
    groups = {
        "initadmin": (admin_path,),
        "initboot": (boot_path,),
        "initconfig": (config_path,),
        "initevents": (event_path, timer_path),
        "initplatform": (platform_path,),
    }
    join(arch, files, out, "init", groups)


def archives(arch, files, out):
    import archive_stage, zip_command, zip_delivery, zip_directory, zip_extract, zip_writer
    files = [p for p in files if p.name.startswith("rustbox_archive-") and "fn archives::run(" in p.read_text()]
    claims = set(("zipRun mtime extra64 central pushZip zipRead zipEncode zipCommit finishZip "
                  "readZip zipMember zipChunk zipSummary stage output deferred linkTarget linkGroup unpackCpio").split())
    join(arch, files, out, "archive", {"archivecmd": (
        zip_command, zip_directory, zip_writer, zip_delivery, zip_extract, archive_stage)}, claims)
    archive_stage.crc(arch,out)


def join(arch, files, out, label, groups, claims=None):
    with (out/(arch+".tsv")).open() as source:
        rows = csv.DictReader(source, delimiter="\t", quoting=csv.QUOTE_NONE)
        expected = {(row["mir"],int(row["line"]),row["signature"]): (row["family"],row["certificate"])
                    for row in rows if row["family"] in groups and
                    (claims is None or row["certificate"] in claims)}
    if claims is not None:
        require({name for _,name in expected.values()},claims)
    mapped = {}
    for family, readers in groups.items():
        for reader in readers:
            hits = reader.validate(arch,files,out)
            require(mapped.keys().isdisjoint(hits),True)
            for key, (name, claim) in hits.items():
                require((reader.__name__,expected[key]),(name,(family,claim)))
            mapped.update(hits)
    require(mapped.keys(),expected.keys())
    with (out/(arch+"-"+label+"-paths.tsv")).open("w") as log:
        print("mir","line","signature","group","path_reader","claim",sep="\t",file=log)
        for key,(family,_) in expected.items():
            print(*key,family,*mapped[key],sep="\t",file=log)
    print(arch,len(mapped),label,"graph contracts with compiled path checks")
