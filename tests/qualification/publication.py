"""Force competing operations between staging and rename in a disposable guest."""
import os, signal, subprocess, sys, tempfile, time
from pathlib import Path

stage = Path(sys.argv[1]).resolve(strict=True)
if not __debug__ or sys.platform != 'linux' or stage not in (Path('/full/usr/bin'), Path('/compact/usr/bin')):
    sys.exit('requires the disposable qualification guest with assertions')
src, dst = Path('source'), Path('other/dst')
data = b'01234567' * (1024 * 1024)


def staging():
    return any(name.startswith('.rb-') for name in os.listdir(dst.parent))


def compete(case):
    if case == 'copy':
        assert dst.read_bytes() == b'previous'
        dst.rename(dst.parent/'held')
        dst.symlink_to('held')
    elif case == 'noclobber':
        assert not dst.exists()
        dst.write_bytes(b'other')
    else:
        assert dst.read_bytes() == b'previous'
        if case == 'source':
            src.rename('original')
            src.write_bytes(b'rebound')
        else:
            Path('second').write_bytes(b'other')
            subprocess.run([stage/'install','second',dst],check=True,timeout=10)
            assert dst.read_bytes() == b'other'


def check(case, *args):
    for _ in range(4):
        src.write_bytes(data)
        if case != 'noclobber':
            dst.write_bytes(b'previous')
        p = subprocess.Popen([stage/args[0],*args[1:],src,dst],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while p.poll() is None and time.monotonic() < deadline and not staging():
                pass
            p.send_signal(signal.SIGSTOP)
            observed = (p.returncode is None and
                        os.waitid(os.P_PID,p.pid,os.WSTOPPED|os.WEXITED|os.WNOWAIT).si_code == os.CLD_STOPPED
                        and staging())
            if observed:
                compete(case)
            p.send_signal(signal.SIGCONT)
            out, err = p.communicate(timeout=10)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        expected = {dst, dst.parent/'held'} if observed and case == 'copy' else {dst}
        assert not out and set(dst.parent.iterdir()) == expected
        if observed:
            assert p.returncode == (case != 'install') and bool(err) == (case != 'install'), (case,err)
            if case == 'copy':
                assert os.readlink(dst) == 'held' and dst.read_bytes() == b'previous'
                assert b'destination changed' in err
                (dst.parent/'held').unlink()
            else:
                assert dst.read_bytes() == (b'other' if case == 'noclobber' else data)
            assert src.read_bytes() == (b'rebound' if case == 'source' else data)
            if case == 'source':
                assert Path('original').read_bytes() == data
            dst.unlink()
            return
        assert p.returncode == 0 and not err and dst.read_bytes() == data
        dst.unlink()
    raise RuntimeError('missed staging window for '+case)


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    dst.parent.mkdir()
    subprocess.run(['/bin/busybox','mount','-t','tmpfs','tmpfs',dst.parent],check=True)
    try:
        assert dst.parent.stat().st_dev != Path('.').stat().st_dev
        check('copy','cp')
        check('install','install')
        check('noclobber','mv','-n')
        check('source','mv')
    finally:
        subprocess.run(['/bin/busybox','umount',dst.parent],check=True)
print('Four publication interleavings passed',stage)
