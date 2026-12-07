"""Select a version-identified GNU executable; never infer identity from its name."""
from dataclasses import dataclass
import os
import hashlib
import re
from pathlib import Path
import subprocess


@dataclass(frozen=True)
class Oracle:
    path: str
    metadata: dict


def identify(name, candidates, probe=None):
    def version(path):
        result = subprocess.run([str(path), '--version'], capture_output=True,
                                timeout=10)
        expected_status = 1 if name == 'false' else 0
        if result.returncode != expected_status:
            raise subprocess.CalledProcessError(result.returncode, [str(path), '--version'])
        return result.stdout.decode('utf-8', errors='replace').splitlines()[0]
    probe = probe or version
    package = {'grep': 'GNU grep', 'hello': 'GNU Hello', 'cmp': 'GNU diffutils', 'diff': 'GNU diffutils', 'strings': 'GNU Binutils', 'which': 'GNU which', 'uuencode': 'GNU sharutils', 'uudecode': 'GNU sharutils'}.get(name, 'GNU coreutils')
    rejected = []
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_file():
            continue
        try:
            first = probe(path)
        except (OSError, subprocess.SubprocessError, IndexError) as error:
            rejected.append(f'{path}: {type(error).__name__}')
            continue
        pattern = (r'^GNU strings \(GNU Binutils(?: for [^()]*)?\) [0-9]' if name == 'strings'
                   else r'^GNU which v[0-9]' if name == 'which'
                   else r'^dd \(coreutils\) [0-9]' if name == 'dd'
                   else rf'^{re.escape(name)} \({re.escape(package)}\) [0-9]')
        if not re.match(pattern, first):
            rejected.append(f'{path}: {first}')
            continue
        return Oracle(str(path), {'path': str(path), 'resolved_path': str(path.resolve()),
                                 'version': first, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
    raise RuntimeError(f'No verified {package} oracle for {name}; checked: {rejected}')


def gnu_tool(name):
    local = Path(__file__).resolve().parents[1] / '.tools/gnu-reference/bin'
    configured = os.environ.get('RBOXV_GNU_COREUTILS_BIN')
    candidates = ([str(Path(configured) / name)] if configured else [])
    candidates += [str(local / name), f'/usr/bin/gnu{name}', f'/usr/bin/{name}',
                   f'/bin/gnu{name}', f'/bin/{name}']
    return identify(name, candidates)
