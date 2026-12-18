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


def run(directory, command, log, expected=0):
    with log.open("wb") as output:
        result = subprocess.run(command, cwd=directory, env=env, stdout=output,
                                stderr=subprocess.STDOUT, timeout=600)
    if result.returncode != expected:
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
    command = ["java", f"-Djava.io.tmpdir={tmp}", "-Xmx1g", "-XX:+UseParallelGC", "-cp", str(jar),
               "tlc2.TLC", "-workers", "2"]
    text = run(work, [*command,name], log)
    match = re.search(r"([\d,]+) distinct states found, 0 states left on queue", text)
    if "Model checking completed. No error has been found." not in text or not match:
        raise RuntimeError(f"incomplete model check in {log}")
    print(name, "TLC passed", match[1], "states", flush=True)
    flags = {"EchoDelivery":"OwnBuffer", "ProcessorSample":"KeepSample", "Printenv":"FlushEach", "ContextRead":"KeepSample", "BackupRace":"NoReplace", "DeniedPeer":"NoRollback", "DirectoryOperand":"Recheck",
             "EntryRace":"Atomic", "MoveExchange":"Atomic", "MoveBatch":"RenameLocal", "FollowAppend":"Pinned",
             "StagedReplace":"Staged", "StageFailure":"CleanupSibling", "LinkMetadata":"Pinned"}
    if name in flags:
        flag = flags[name]
        cfg = (work / (name+".cfg")).read_text()
        (work / "Replace.cfg").write_text(cfg.replace(flag+" = TRUE",flag+" = FALSE"))
        trace = run(work, [*command,"-config","Replace.cfg",name],
                    out / (name+".Replace.log"), expected=12)
        if "Invariant Preserved is violated" not in trace:
            raise RuntimeError("missing invariant failure in "+name)
    invariants = {"CodecBatch":("JoinAll","InOrder"),
                  "FlushBatch":("Pinned","ReleaseAll"),
                  "RadixDecode":("RejectHex","SkipNul","FlushPrefix")}
    if name in invariants:
        config = (work/(name+".cfg")).read_text()
        for flag in invariants[name]:
            (work/"Broken.cfg").write_text(config.replace(flag+" = TRUE",flag+" = FALSE"))
            trace = run(work, [*command,"-config","Broken.cfg",name],
                        out / f"{name}.{flag}.log", expected=12)
            if "Invariant Preserved is violated" not in trace:
                raise RuntimeError("missing invariant violation for  "+flag)
    if name in ("MoveExchange","MoveBatch"):
        extra = ("Undo","NoRollback") if name=="MoveExchange" else ("Lost","KeepFailed")
        for tag,flag in [extra,("Redirect","Pinned")]:
            (work / (tag+".cfg")).write_text(cfg.replace(flag+" = TRUE",flag+" = FALSE"))
            trace = run(work, [*command,"-config",tag+".cfg",name],
                        out / f"{name}.{tag}.log", expected=12)
            if "Invariant Preserved is violated" not in trace:
                raise RuntimeError("missing "+name+" invariant failure "+flag)
    if name in ("StageFailure","LinkMetadata"):
        variants = ([("Private","ReportOperand"),("Times","RequireTimes")] if name=="StageFailure"
                    else [("Referent","NoFollow"),("Ownership","RequireOwner")])
        for tag,flag in variants:
            (work / (tag+".cfg")).write_text(cfg.replace(flag+" = TRUE",flag+" = FALSE"))
            trace = run(work, [*command,"-config",tag+".cfg",name],
                        out / f"{name}.{tag}.log", expected=12)
            if "Invariant Preserved is violated" not in trace:
                raise RuntimeError(f"missing {name} invariant failure {flag}")
    if name == "DirectoryOperand":
        (work / "Guard.cfg").write_text(cfg.replace("Guard = TRUE","Guard = FALSE"))
        trace = run(work, [*command,"-config","Guard.cfg",name],
                    out / "DirectoryOperand.Guard.log", expected=12)
        if "Invariant Preserved is violated" not in trace:
            raise RuntimeError("missing file-only removal failure")
    waits = {"EchoDelivery":[("Stuck","ReturnError")],
             "RadixDecode":[("Stuck","ReturnError")],
             "ProcessorSample":[("Stuck","ReturnError")],
             "Printenv":[("Stuck","ReturnError")],
             "ContextRead":[("Stuck","ReturnError")],
             "WriterProgress":[("Stuck","DrainBeforeJoin"), ("Held","UnlockOnExit"),
                              ("WouldBlock","ReturnOnWouldBlock")],
             "EncodingPipe":[("Stuck","RespondEarly"),("Write","ReturnError")],
             "FlushBatch":[("Stuck","FinishClosed")],
             "CodecBatch":[("Stuck","ReturnError")],
             "DirectoryOperand":[("Stuck","FinishError")],
             "LinkMetadata":[("Stuck","ReturnOnClose")],
             "StageFailure":[("Stuck","ReturnOnClose")],
             "MoveBatch":[("Stuck","ReturnOnError")],
             "MoveExchange":[("Stuck","FinishClosed")],
             "DeniedPeer":[("Stuck","DropBeforeWrite")]}
    if name in waits:
        config = (work / (name+".cfg")).read_text()
        for tag,flag in waits[name]:
            (work / "Stuck.cfg").write_text(config.replace(flag+" = TRUE",flag+" = FALSE"))
            trace = run(work, [*command,"-config","Stuck.cfg",name],
                        out / f"{name}.{tag}.log", expected=11)
            if "Deadlock reached" not in trace:
                raise RuntimeError("missing blocked writer deadlock "+flag)
    if name == "EntryRace":
        # Withhold completion after an I/O fault. Progress must fail independently.
        spec = (work / "EntryRace.tla").read_text()
        stuck = spec.replace("MODULE EntryRace","MODULE Stuck").replace(
            "i \\in ready /\\ pending'", "i \\in ready /\\ i \\notin faults /\\ pending'")
        (work / "Stuck.tla").write_text(stuck)
        trace = run(work, [*command,"-config","EntryRace.cfg","Stuck"],
                    out / "EntryRace.Stuck.log", expected=11)
        if "Deadlock reached" not in trace:
            raise RuntimeError("missing EntryRace deadlock")
    if name == "Xargs":
        spec = (work / "Xargs.tla").read_text()
        for label, old, new, status, error in (
            ("Early", r"running = {} /\ done'", r"TRUE /\ done'", 12, "Invariant AllJoined is violated"),
            ("Excess", "Cardinality(running) < 2", "Cardinality(running) <= 2", 12, "Invariant Bounded is violated"),
            ("Stuck", r"j \in running", r"j \in running /\ status \notin Fatal", 11, "Deadlock reached"),
        ):
            mutant = spec.replace(old,new).replace("MODULE Xargs", "MODULE "+label)
            (work / (label+".tla")).write_text(mutant)
            trace = run(work, [*command,"-config","Xargs.cfg",label],
                        out / ("Xargs."+label+".log"), expected=status)
            if error not in trace:
                raise RuntimeError("missing Xargs counterexample "+label)
    if name == "ModuleLifetime":
        spec = (work / (name+".tla")).read_text()
        for label, old, new, status, error in (
            ("Stuck", "Release(i))", "FALSE)", 11, "Deadlock reached"),
            ("Drop", "IF loaded = {} THEN FALSE ELSE fat", "FALSE", 12, "Invariant Safe is violated"),
        ):
            mutant = spec.replace(old,new).replace("MODULE "+name, "MODULE "+label)
            (work / (label+".tla")).write_text(mutant)
            log = out / (name+"."+label+".log")
            trace = run(work, [*command,"-config",name+".cfg",label], log, expected=status)
            if error not in trace or '"active"' not in trace:
                raise RuntimeError(f"missing active consumer counterexample in {log}")
    if name == "ArchiveDurability":
        config = (work / (name+".cfg")).read_text()
        for flag in ("SyncFile","SyncDir"):
            (work / (flag+".cfg")).write_text(config.replace(flag+" = TRUE",flag+" = FALSE"))
            log = out / (name+"."+flag+".log")
            trace = run(work, [*command,"-config",flag+".cfg",name], log, expected=12)
            if "Invariant Recoverable is violated" not in trace or "source = FALSE" not in trace:
                raise RuntimeError(f"missing lost copy without {flag} in {log}")
    if name == "ArchiveVisibility":
        config = (work / (name+".cfg")).read_text()
        # Isolate both risks. Each trace must reach actual deletion of
        # the replacement, not merely allow a change to a directory entry.
        for flag, rebind in (("PrivateHeld", 'held = "alien"'), ("ClaimFirst", 'src = "other"')):
            changed = config.replace(flag+" = TRUE", flag+" = FALSE")
            (work / (flag+".cfg")).write_text(changed)
            log = out / (name+"."+flag+".log")
            trace = run(work, [*command,"-config",flag+".cfg",name], log, expected=12)
            if "Invariant Retention is violated" not in trace or rebind not in trace or '"lost"' not in trace:
                raise RuntimeError(f"missing replacement deletion counterexample in {log}")
        model = work / (name+".tla")
        stuck = model.read_text().replace(r"\/ Claim" + "\n", r"\/ FALSE /\ Claim" + "\n")
        (work / "Stuck.tla").write_text(stuck.replace("MODULE ArchiveVisibility", "MODULE Stuck"))
        log = out / "ArchiveVisibility.stuck.log"
        trace = run(work, [*command,"-config",name+".cfg","Stuck"], log, expected=11)
        if "Deadlock reached" not in trace or 'pc = <<"claim"' not in trace:
            raise RuntimeError(f"missing stalled input claim in {log}")


with ThreadPoolExecutor(max_workers=3) as pool:
    graph.prepare()
    while graph.is_active():
        ready = graph.get_ready()
        list(pool.map(lean, ready))
        graph.done(*ready)
    list(pool.map(tlc, sorted(models)))
print(len(modules), "Lean modules and", len(models), "TLC models passed")
