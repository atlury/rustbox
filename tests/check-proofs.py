"""Check the repository's Lean modules and TLC configurations in a fresh directory.

Executable traces for each specification are checked separately by the consumer tests.
"""
from concurrent.futures import ThreadPoolExecutor
from graphlib import TopologicalSorter
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

src = Path(__file__).resolve().parents[1] / "proofs"
out = Path(sys.argv[1]).resolve()
jar = Path(os.environ["TLA_JAR"]).resolve(strict=True)
out.mkdir()
env = dict(os.environ, LEAN_PATH=str(out))
modules = {p.stem: p for p in src.glob("*.lean")}
models = {p.stem for p in src.glob("*.tla")}
if not modules or not models or models != {p.stem for p in src.glob("*.cfg")}:
    sys.exit("expected Lean sources and paired TLC configs")
graph = TopologicalSorter()
for name, path in modules.items():
    deps = re.findall(r"^import\s+(\w+)", path.read_text(), re.M)
    graph.add(name, *(dep for dep in deps if dep in modules))


def run(directory, command, log):
    with log.open("wb") as output:
        result = subprocess.run(command, cwd=directory, env=env, stdout=output,
                                stderr=subprocess.STDOUT, timeout=600)
    if result.returncode:
        raise RuntimeError(f"failed with status {result.returncode}, see {log}")
    return log.read_text()


def lean(name):
    log = out / (name + ".lean.log")
    text = run(src, ["lean", "-j2", "-o", str(out / (name + ".olean")), str(modules[name])], log)
    if "declaration uses 'sorry'" in text:
        raise RuntimeError(f"unfinished declaration in {log}")
    print(name, "Lean passed", flush=True)


def tlc(name):
    work = out / name
    work.mkdir()
    for suffix in (".tla", ".cfg"):
        shutil.copyfile(src / (name + suffix), work / (name + suffix))
    log = out / (name + ".tlc.log")
    # TLC extracts bundled standard modules to java.io.tmpdir.
    # Concurrent JVMs must not share files while parsing those modules.
    tmp = work / "tmp"
    tmp.mkdir()
    text = run(work, ["java", f"-Djava.io.tmpdir={tmp}", "-Xmx1g", "-XX:+UseParallelGC", "-cp", str(jar),
                      "tlc2.TLC", "-workers", "2", name], log)
    match = re.search(r"([\d,]+) distinct states found, 0 states left on queue", text)
    if "Model checking completed. No error has been found." not in text or not match:
        raise RuntimeError(f"incomplete model check in {log}")
    print(name, "TLC passed", match[1], "states", flush=True)


with ThreadPoolExecutor(max_workers=3) as pool:
    graph.prepare()
    while graph.is_active():
        ready = graph.get_ready()
        list(pool.map(lean, ready))
        graph.done(*ready)
    list(pool.map(tlc, sorted(models)))
print(len(modules), "Lean modules and", len(models), "TLC models passed")
