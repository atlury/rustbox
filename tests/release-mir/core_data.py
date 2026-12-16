"""Generate independent expected bytes for core_data.rs on the host."""
import hashlib
import subprocess
import sys

lengths = sorted({0, 1, 7, 8, 31, 32, 33} | {n+i for n in [56,64,72,104,112,128,136,144,65536] for i in [-1,0,1]})
for length in lengths:
    data = bytes((i*197+23) % 256 for i in range(length))
    sys.stdout.buffer.write(length.to_bytes(4, "little"))
    for name in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512"):
        sys.stdout.buffer.write(hashlib.new(name, data).digest())
    for width in (1, 32, 64):
        sys.stdout.buffer.write(hashlib.blake2b(data, digest_size=width).digest())
    sys.stdout.buffer.write(subprocess.check_output(["openssl", "dgst", "-sm3", "-binary"], input=data))
