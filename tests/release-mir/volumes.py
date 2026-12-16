"""Paths, mounted filesystems, volume identification and partition images."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "resolve::CanMode": "Existing AllButLast Missing",
        "shuf::Random": "named source sys buf at end",
        "mounts::findmnt::Row": "named m parent tid root vfs fs extra freq pass",
        "mounts::findmnt::Node": "named index depth more",
        "partitions::MbrEntry": "named boot first_chs sys last_chs starting_lba sectors",
        "partitions::MbrHeader": "named disk_signature entries",
        "partitions::EbrWalk": "named ext_start rel_lba",
        "partitions::Part": "named n start size kind extra extended",
        "partitions::Table": "named label id usable parts",
    })
    names = ("number storage range findfs zram partx ext copies decode randomUuid uuidArg stamp "
             "parseUuid uuidTime uuidField zone pop push suffix canonical component prefixPath common "
             "relative fill shuffle shuffleArg shufflePick mode time value fsValue render stat statArg "
             "line status mounted point append parse table filter cell cellArg order orderKey orderId "
             "quoted find findArg lookup lookupArg mount mountArg unmount handoff swap make blank volume "
             "volumeArg volumeFind volumeField volumePart human lsblk lsKey lsName lsPart lsValue "
             "signatures probe identify blkid wipe wipeArg uuid fdisk createGpt gptArg fromDisk toDisk "
             "fromEntry toEntry entry next feed sector dos guid gpt gptRead read validate partition "
             "create edit partType typeArg").split()
    scope = ("append_field blank blkid canonicalize_path compute_relpath dos edit ext ext_copies fdisk "
             "file_value findfs findmnt format_human_time format_mode_string fs_value gpt gpt_write guid "
             "handoff identify local_zone lsblk make mount mounts order part_type partitions partx "
             "path_common_prefix path_prefix point pop_path_component push_path_component sector shuf "
             "signatures stamp stat storage_more suffix_requires_dir_check swap unmount uuid volume wipe "
             "zram").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn canonicalize_path(" in p.read_text()]
    hits = certify(arch, out, files, "volumes", "Volumes", "VolumesConstants",
                   crates, 145, names, ["canonical", "component"], scope)
    disk = {s: graph(b) for _, s, b in bodies(files[0].read_text())
            if s.startswith(("fn sector(", "fn partitions::<impl "))}
    sector, = [body for sig, body in disk.items() if sig.startswith("fn sector(")]
    feed, = [body for sig, body in disk.items() if "::feed(" in sig]
    if ("::checked_mul(move _2, const 512_u64)" not in sector.splitlines()[0] or
        "LBA overflow" not in sector.splitlines()[1] or
        feed.count("u32>::checked_add(") != 2):
        raise ValueError("expected checked sector and EBR offsets")
    return hits
