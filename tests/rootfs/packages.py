"""Sign two service updates or a tools overlay for the disposable guest."""
import base64
import gzip
import hashlib
import io
from pathlib import Path
from subprocess import run, PIPE, DEVNULL
from tempfile import TemporaryDirectory
import sys
import tarfile

def archive(name, data, extra=()):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT) as t:
        for path,content in [(name,data),*extra]:
            entry = tarfile.TarInfo(path)
            entry.size = len(content)
            entry.mode = 0o644
            t.addfile(entry, io.BytesIO(content))
    return gzip.compress(stream.getvalue(), mtime=0)

dest = Path(sys.argv[1])
dest.mkdir(parents=True, exist_ok=True)
# One disposable test key per generation. Only its public half enters the guest.
with TemporaryDirectory() as tmp:
    private = Path(tmp)/'test.pem'
    public = dest/'rustbox-test.rsa.pub'
    run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048',
         '-out',private],stderr=DEVNULL,check=True)
    run(['openssl','pkey','-in',private,'-pubout','-out',public],check=True)
    def sign(encoded):
        signature = run(['openssl','dgst','-sha256','-sign',private],
                        input=encoded,stdout=PIPE,check=True).stdout
        proof = Path(tmp)/'test.sig'
        proof.write_bytes(signature)
        run(['openssl','dgst','-sha256','-verify',public,'-signature',proof],
            input=encoded,check=True)
        return archive(".SIGN.RSA256."+public.name, signature) + encoded

    if len(sys.argv) == 4:
        arch, overlay = sys.argv[2:]
        if arch not in ("aarch64", "x86_64"):
            raise SystemExit("unknown guest architecture")
        data = Path(overlay).read_bytes()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            size = sum(entry.size for entry in t)
        control = (f"pkgname = rb-tools\npkgver = 1.0-r0\narch = {arch}\nsize = {size}\n"
                   f"pkgdesc = Rustbox guest tools\ndatahash = {hashlib.sha256(data).hexdigest()}\n")
        (dest / "rb-tools-1.0-r0.apk").write_bytes(sign(archive(".PKGINFO", control.encode())) + data)
        sys.exit(0)

    for v in (1, 2):
        service = (f'[[service]]\nname = "rb-service"\nrunlevel = "sysinit"\n'
                   f'exec = "/usr/bin/probe record {v}"\noneshot = true\n').encode()
        data = archive("usr/share/rustbox/version", f"{v}\n".encode(),
                       [("etc/rust-init/package/services/rb-service.toml", service)])
        control = (f"pkgname = rb-test\npkgver = {v}.0-r0\narch = noarch\nsize = {2+len(service)}\n"
                   f"pkgdesc = Rustbox guest probe\ndatahash = {hashlib.sha256(data).hexdigest()}\n")
        phase = "post-install" if v == 1 else "post-upgrade"
        script = (f'#!/bin/sh\nset -eu\ntest -f /persistent-test\n'
                  f'read version < /usr/share/rustbox/version\n'
                  f'echo "{phase} $PKG_NAME $PKG_VERSION $version" >> /rb-hooks\n')
        encoded = archive(".PKGINFO", control.encode(), [("."+phase, script.encode())])
        package = sign(encoded) + data
        repo = dest/str(v)
        repo.mkdir(exist_ok=True)
        (repo/f"rb-test-{v}.0-r0.apk").write_bytes(package)
        # The APK v2 control identifier uses Q1. Both signatures use RSA/SHA-256.
        checksum = "Q1"+base64.b64encode(hashlib.sha1(encoded).digest()).decode()
        index = (f"C:{checksum}\nP:rb-test\nV:{v}.0-r0\nA:noarch\nS:{len(package)}\n"
                 f"I:{len(service)+2}\nT:Rustbox guest probe\n\n")
        (repo/"APKINDEX.tar.gz").write_bytes(sign(archive("APKINDEX",index.encode())))
