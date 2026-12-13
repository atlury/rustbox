"""Two signed, script-free offline APK fixtures for the disposable rust-init guest."""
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
    for v in (1, 2):
        service = (f'[[service]]\nname = "rb-service"\nrunlevel = "sysinit"\n'
                   f'exec = "/usr/bin/probe record {v}"\noneshot = true\n').encode()
        data = archive("usr/share/rustbox/version", f"{v}\n".encode(),
                       [("etc/rust-init/package/services/rb-service.toml", service)])
        control = (f"pkgname = rb-test\npkgver = {v}.0-r0\narch = noarch\nsize = {2+len(service)}\n"
                   f"pkgdesc = Rustbox guest probe\ndatahash = {hashlib.sha256(data).hexdigest()}\n")
        encoded = archive(".PKGINFO", control.encode())
        signature = run(['openssl','dgst','-sha256','-sign',private],
                        input=encoded,stdout=PIPE,check=True).stdout
        proof = Path(tmp)/'test.sig'
        proof.write_bytes(signature)
        run(['openssl','dgst','-sha256','-verify',public,'-signature',proof],
            input=encoded,check=True)
        signed = archive(".SIGN.RSA256."+public.name, signature)
        (dest/f"rb-test-{v}.0-r0.apk").write_bytes(signed + encoded + data)
