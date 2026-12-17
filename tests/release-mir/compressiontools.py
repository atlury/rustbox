"""Compression driver contracts for input boundaries, progress and output."""
import compression_path, deflate_path, legacy_path, stream_path
from compose import require
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_compression",)
    check_layouts(arch, out, crates, {
        "Format": "Plain Deflate Gzip Xz Bzip2: Zstd Lz4: Legacy",
        "Options": "named level favor_decode xz_dict branch checksum dictionary",
        "DeflatePool": "named enc dec",
    })
    names = ("encode zstdPush pump chunks chunkFeed legacyDecode legacyRead decodeWith replay "
             "decodeStep poolEncode poolPump poolDecode poolRead").split()
    original = certify(arch, out, files, "compressiontools", "CompressionTools", "CodecConstants", crates, 21, names)
    checked = {}
    for reader in (compression_path, deflate_path, legacy_path, stream_path):
        hits = reader.validate(arch, files, out)
        require(checked.keys().isdisjoint(hits), True)
        for key, (module, claim) in hits.items():
            require((module, original[key]), (reader.__name__, ("compressiontools", claim)))
        checked.update(hits)
    require(checked.keys(), original.keys())
    with (out/(arch+"-compression-paths.tsv")).open("w") as log:
        print("mir", "line", "signature", "reader", "claim", sep="\t", file=log)
        for key, value in sorted(checked.items()):
            print(*key, *value, sep="\t", file=log)
    return original
