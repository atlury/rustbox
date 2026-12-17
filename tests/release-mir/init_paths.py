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


def archives(arch, files, out, workers):
    import arch_create, archive_front, compression_job, module_path, newc_path
    import archive_stage, zip_command, zip_delivery, zip_directory, zip_extract, zip_writer
    import compression_args, lz_match, module_kernel
    # These proofs reuse existing contracts across families. Keep the
    # primary archive map one-to-one even when another proof uses a row.
    lz_match.validate(arch,files,out)
    module_kernel.validate(arch,files,out)
    files = [p for p in files if p.name.startswith("rustbox_archive-") and "fn archives::run(" in p.read_text()]
    # The parallel codec proof spans ArchiveTools and Platform.
    parallel = {k:v for k,v in workers.items() if v[1] in ("threads","encodeFrame","parallel")}
    require(len(parallel),3)
    join(arch, files, out, "archive", {"archivecmd": (
        zip_command, zip_directory, zip_writer, zip_delivery, zip_extract, archive_stage,
        archive_front, arch_create, newc_path, compression_job, module_path)}, parallel)
    compression_args.validate(arch,files,out)
    archive_stage.crc(arch,out)


def join(arch, files, out, label, groups, parallel=None):
    with (out/(arch+".tsv")).open() as source:
        rows = csv.DictReader(source, delimiter="\t", quoting=csv.QUOTE_NONE)
        expected = {(row["mir"],int(row["line"]),row["signature"]): (row["family"],row["certificate"])
                    for row in rows if row["family"] in groups}
    mapped = dict(parallel or {})
    for key,(reader,claim) in mapped.items():
        require((reader,expected[key]),("worker_path",("archivecmd",claim)))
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
