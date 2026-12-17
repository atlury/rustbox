"""Index archived command specifications and generate a distinct reference workload."""
import csv
import hashlib
import json
import runpy
from collections import Counter
from pathlib import Path
import sys

archive = Path(__file__).resolve().parents[2] / 'backup'
stage, out, *depfiles = map(Path, sys.argv[1:])
out.mkdir(parents=True, exist_ok=False)
specs = archive / 'specs'
names = {x.name for x in stage.iterdir() if x.is_file()}
xcu = {x['name'] for x in json.loads((specs / 'posix-2024/xcu.json').read_bytes())['utilities']}
overlay = json.loads((specs / 'overlays/gnu-bootstrap.json').read_bytes())
bootstrap = {a for group in overlay['required_bootstrap_applets'].values() for a in group}
# The archived generator reads an obsolete dispatch table. Freeze its command
# population separately from names actually found in the installed directory.
shipped = set(Path(__file__).with_name('archived-names.txt').read_text().split())
uapi = runpy.run_path(str(archive / 'scripts/gen_and_run_uapi_tests.py'))
html = runpy.run_path(str(archive / 'scripts/run_html_denominator_tests.py'))
counts = Counter()
jobs = {}
direct = {}
guarded = uapi['GUARDED_APPLETS'] | html['HARD_GUARDED_APPLETS']
ids = set()
sources = set()
with (out / 'rows.csv').open('w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['id', 'command', 'kind', 'source', 'line', 'mode', 'job', 'direct'])
    for group, folder, build in [
        ('posix-xcu', 'posix-2024/uapi', uapi['build_xcu_items']),
        ('gnu', 'gnu/uapi', uapi['build_gnu_items']),
        ('html', 'html-uapi', html['build_html_items']),
    ]:
        texts = {}
        rows = build(shipped)
        stored = archive / 'work/spec-tests' / group / 'items.jsonl'
        if stored.exists() and rows != list(map(json.loads, stored.read_bytes().splitlines())):
            raise ValueError(f'generated rows differ from {stored}')
        for row in rows:
            rel, number = row['source'].rsplit(':', 1)
            source = specs / folder / rel
            if source not in texts:
                texts[source] = source.read_text().splitlines()
            text = texts[source][int(number)-1].strip()
            if row['id'] in ids or not row['raw'] or row['raw'] not in (text, text[:180]):
                raise ValueError(row['id'])
            sources.add(source)
            ids.add(row['id'])
            app = row['applet']
            counts[app, group] += 1
            probe = row.get('exec_probe') or {}
            mode = probe.get('mode', 'none')
            job = ''
            if mode == 'oracle_match':
                default = 'alpha beta 1 2\n' + ('gamma delta 3 4\n' if group == 'html' else '')
                key = (app, probe['oracle'], tuple(probe.get('oracle_prefix', [])),
                       tuple(probe['args']), probe.get('stdin', default), group == 'posix-xcu',
                       probe.get('compare', 'default'))
                job = jobs.setdefault(key, len(jobs) + 1)
            check = ''
            if app in names and (mode == 'help_version' and probe['args'] in (['--help'], ['--version'])
                                 or mode in ('nonzero_diag', 'zero_and_nonempty_out', 'exact_stdout')
                                 and app not in guarded):
                normalized = dict(probe)
                normalized.setdefault('stdin', 'alpha beta 1 2\n' + ('gamma delta 3 4\n' if group == 'html' else ''))
                key = json.dumps([app, normalized, group == 'posix-xcu'], sort_keys=True)
                check = direct.setdefault(key, len(direct) + 1)
            writer.writerow([row['id'], app, row['kind'], source.relative_to(archive), number, mode, job, check])
if (len(ids), len(jobs)) != (44020, 119):
    raise ValueError('archive population changed')
(out / 'jobs.json').write_text(json.dumps(list(jobs)))
(out / 'direct.json').write_text(json.dumps([json.loads(k) for k in direct]))
# Count distinct scheduled probes. A help response cannot establish command semantics.
kinds = ('information', 'rejection', 'nonempty', 'exact', 'reference')
probes = Counter()
def observe(app, args, kind):
    if '--help' in args or '--version' in args:
        kind = 'information'
    probes[app, kind] += 1

for app, _, _, args, _, _, check in jobs:
    observe(app, args, 'rejection' if check == 'nonzero_with_diag' else 'reference')
for key in direct:
    app, probe, _ = json.loads(key)
    observe(app, probe['args'], {'help_version': 'information', 'nonzero_diag': 'rejection',
            'zero_and_nonempty_out': 'nonempty', 'exact_stdout': 'exact'}[probe['mode']])
if sum(probes.values()) != len(jobs) + len(direct):
    raise ValueError('incomplete probe classification')

with (out / 'commands.csv').open('w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['command', 'installed', 'bootstrap', 'xcu', 'posix_rows', 'gnu_rows', 'html_rows', *kinds])
    for a in sorted(names | xcu | bootstrap | {a for a, _ in counts}):
        writer.writerow([a, int(a in names), int(a in bootstrap), int(a in xcu),
                         counts[a, 'posix-xcu'], counts[a, 'gnu'], counts[a, 'html'], *(probes[a, k] for k in kinds)])
print(len(ids), 'source rows,', len(jobs), 'distinct reference comparisons')

# Keep package-wide statements intact. An option list is not a test case.
packages = json.loads((specs / 'overlays/gnu-extensions.json').read_bytes())['packages']
with (out / 'extensions.csv').open('w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['package', 'version', 'scope', 'entry'])
    for package, body in packages.items():
        for scope, entries in body.items():
            if scope == 'version':
                continue
            groups = entries if isinstance(entries, dict) else {scope: entries}
            for group, items in groups.items():
                for item in items:
                    writer.writerow([package, body.get('version', ''), group, item])

# Optional rustc depfiles identify the archive modules actually compiled.
modules = None
for depfile in depfiles:
    paths = depfile.read_text().splitlines()[0].split()
    files = {archive / p.removeprefix('../../backup/') for p in paths if p.startswith('../../backup/')}
    if not files or (modules is not None and files != modules):
        raise ValueError(f'inconsistent test driver dependencies in {depfile}')
    modules = files
with (out / 'files.csv').open('w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['file', 'sha256', 'activity'])
    for base in (archive / 'tests', specs):
        for path in sorted(base.rglob('*')):
            if not path.is_file() or path.name == '.DS_Store' or '__pycache__' in path.parts:
                continue
            label = 'inventory'
            if path in sources:
                label = 'generated row source'
            elif path.name in ('xcu.json', 'gnu-bootstrap.json', 'gnu-extensions.json'):
                label = 'mapped'
            elif modules and path in modules:
                label = 'compiled into posix driver'
            writer.writerow([path.relative_to(archive.parent), hashlib.sha256(path.read_bytes()).hexdigest(), label])
