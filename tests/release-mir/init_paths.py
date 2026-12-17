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
    with (out/(arch+".tsv")).open() as source:
        rows = csv.DictReader(source, delimiter="\t", quoting=csv.QUOTE_NONE)
        expected = {(row["mir"],int(row["line"]),row["signature"]): (row["family"],row["certificate"])
                    for row in rows if row["family"] in groups}
    mapped = {}
    for family, readers in groups.items():
        for reader in readers:
            hits = reader.validate(arch,files,out)
            require(mapped.keys().isdisjoint(hits),True)
            for key, (name, claim) in hits.items():
                require((reader.__name__,expected[key]),(name,(family,claim)))
            mapped.update(hits)
    require(mapped.keys(),expected.keys())
    with (out/(arch+"-init-paths.tsv")).open("w") as log:
        print("mir","line","signature","group","path_reader","claim",sep="\t",file=log)
        for key,(family,_) in expected.items():
            print(*key,family,*mapped[key],sep="\t",file=log)
    print(arch,len(mapped),"init graph contracts with compiled path checks")
