"""Compression driver contracts for input boundaries, progress and output."""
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
    return certify(arch, out, files, "compressiontools", "CompressionTools", "CodecConstants", crates, 21, names)
