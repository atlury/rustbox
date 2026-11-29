"""Link Coreutils and util-linux compiler archives into their exact production slots."""
# SPDX-License-Identifier: GPL-3.0-or-later
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import re
import shutil
import subprocess
import sys

from check_cargo_private_inlines import ROOT, digest
from small_batch_namespace import batch_c_symbols, namespace_batch_archive

PACKAGES = {"coreutils-9.12":"coreutils", "util-linux-2.42.4":"util-linux"}
TRUE_FALSE = "work/analysis/coreutils-9.12/translations/c2rust-0.22.1/true-false-stable/target/release/libtrue_false_reachable.a"
BUILD = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")


def read(path):
    return json.loads(path.read_bytes())


def batch_name(key):
    if str(key) == TRUE_FALSE:
        return "true-false"
    package = PACKAGES.get(Path(key).parts[2])
    if not package:
        return None
    m = re.fullmatch(r"lib" + package.replace("-", "_") + r"_small_([0-9]{2})(?:_normalized)?_reachable\.a", Path(key).name)
    if m:
        name = f"{package}-small-{m[1]}"
        if (ROOT / "batches" / (name + ".json")).is_file():
            return name
    return None


def check_runtime_members(archive, candidate, members):
    # GNU gzip obtains these common object files from Coreutils small batch 01.
    with TemporaryDirectory() as tmp:
        expected = None
        for archive_file, name in ((archive, "control"), (candidate, "candidate")):
            folder = Path(tmp) / name
            folder.mkdir()
            names = subprocess.check_output(["ar", "t", archive_file], text=True).splitlines()
            if len(names) != len(set(names)) or not set(members) <= set(names):
                raise ValueError("runtime provider has missing or ambiguous members")
            subprocess.run(["ar", "x", archive_file, *members], cwd=folder, check=True)
            hashes = {member:digest(folder / member) for member in members}
            if expected is not None and hashes != expected:
                raise ValueError("shared runtime object bytes changed")
            expected = hashes


def link_input(key, row, directory, release, argv, *, control_hash=None):
    original = ROOT / key
    candidate = directory / original.name
    same_file = original.samefile(candidate)
    control_sha = digest(original)
    candidate_sha = control_sha if same_file else digest(candidate)
    if (not batch_name(key) or row["control_sha256"] != release["source_library_sha256"][key]
            or control_sha != row["control_sha256"] or candidate_sha != row["candidate_sha256"]):
        raise ValueError(f"unexpected compiler archive for {key}")
    if not same_file and batch_c_symbols(original) != batch_c_symbols(candidate):
        raise ValueError(f"strong C symbols changed for {key}")
    symbols = release["namespaced_symbols"].get(original.name, [])
    if symbols:
        pattern = re.escape(str(BUILD / "src")) + r"/\.rustbox-namespaced-([0-9]+)-" + re.escape(original.name)
        indices = [int(match[1]) for arg in argv if (match := re.fullmatch(pattern, arg))]
        if len(indices) != 1 or str(original) in argv:
            raise ValueError(f"ambiguous namespaced linker slot for {key}")
        index = indices[0]
        installed = None
        if control_hash is not None:
            proof = read(ROOT / "evidence/small-batch-production-link-slots.json")
            entry = proof["archives"].get(key) if proof["control_sha256"] == control_hash else None
            if entry:
                relative = Path("src") / f".rustbox-namespaced-{index:02d}-{original.name}"
                slot = BUILD / relative
                if (entry["batch"] != batch_name(key) or entry["archive_sha256"] != control_sha or entry["direct"]
                        or entry["linker_path"] != str(slot) or entry["occurrences"] != 1 or argv.count(str(slot)) != 1
                        or digest(slot) != entry["linker_input_sha256"]):
                    raise ValueError(f"installed {key} differs from its reproduced linker slot")
                installed = slot
    elif batch_name(key) == "coreutils-small-01":
        if argv.count(str(original)) != 2:
            raise ValueError("both Coreutils runtime provider positions must be present")
        if not same_file:
            check_runtime_members(original, candidate, release["gzip_coalesced_runtime_members"])
    elif argv.count(str(original)) != 1:
        raise ValueError(f"missing direct linker slot for {key}")

    def prepare(side, stage):
        source = original if side == "parent" else candidate
        expected = control_sha if side == "parent" else candidate_sha
        if symbols:
            (stage / "src").mkdir(parents=True, exist_ok=True)
            if side == "parent" and installed is not None:
                local = stage / "src" / installed.name
                local.symlink_to(installed)
                if digest(local) != entry["linker_input_sha256"]:
                    raise ValueError(f"installed linker input changed for {key}")
            else:
                local = namespace_batch_archive(index, source, symbols, stage, expected_sha256=expected)
        else:
            local = stage / key
            local.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, local)
            if digest(local) != expected:
                raise ValueError(f"staged compiler archive differs from its receipt: {source}")
        return [local], {local}, {"archive_sha256":expected}
    return prepare, (None if symbols else Path(key))


def completed_report(path, binary, token, cases):
    """Recover a successful differential only for its exact executable and invocation."""
    try:
        entry = read(path)
        raw = entry["report"].encode("utf-8")
        checksum = sha256(raw).hexdigest()
        report = json.loads(raw)
        if (entry["binary_sha256"] == binary and entry["invocation_sha256"] == token
                and entry["report_sha256"] == checksum and report["passed"] == report["cases"] == cases):
            return checksum
    except (FileNotFoundError, ValueError, TypeError, AttributeError, KeyError):
        pass
    return None


def run_batches(package, cc, elf, stage, names, *, verified=None, checkpoints=None):
    group = PACKAGES[package]
    if not names:
        raise ValueError(f"no changed {group} batches selected")
    pins = read(ROOT / "evidence/small-batch-canonical-programs.json")
    baseline = read(ROOT / "evidence/rustbox-multicall.json")["batch_differential"]
    expected = {row["batch"]:row["result"]["cases"] for row in baseline["records"]}
    results = {}
    previous = {}
    binary = digest(elf) if verified is not None or checkpoints is not None else None
    if verified is not None:
        if verified["binary_sha256"] != binary or verified["side"] != "candidate":
            raise ValueError("batch comparisons belong to another executable")
        previous = verified["suites"].get(group + "-" + cc, {}).get("batches", {})
    reused = []
    for name in sorted(names, key=lambda n: (n != "util-linux-small-13", n)):
        # The standalone true/false crate predates the numbered manifests. Both
        # use the same pinned full Coreutils program in the canonical build.
        pin_name = "coreutils-small-01" if name == "true-false" else name
        manifest = ROOT / "batches" / (pin_name + ".json")
        spec = read(manifest)
        inventory = pins[pin_name]
        source = inventory["compilers"][cc]
        upstream = Path("/rustbox-" + group) / source["build"]
        expected_programs = dict(source["binaries"])
        if name == "coreutils-small-04":
            expected_programs["src/libstdbuf.so"] = read(ROOT / "batches/coreutils-stdbuf-helpers.json")[cc]
        binaries = {tool: digest(upstream / tool) for tool in expected_programs}
        if (inventory["manifest_sha256"] != digest(manifest) or spec["name"] != pin_name or binaries != expected_programs
                or digest(upstream / "compile_commands.json") != source["database_sha256"]):
            raise ValueError(f"canonical {name} {cc} inputs changed")
        if group == "coreutils":
            driver = ROOT / "tests" / ("coreutils_true_false_differential.py" if name == "true-false" else spec["differential_harness"])
            args = ["--canonical", upstream / "src/coreutils", "--hybrid", elf]
            if name == "coreutils-small-04":
                args.extend(["--exclude", "runcon", "--relocate-stdbuf"])
        else:
            driver = ROOT / "tests" / (name + "-differential.py")
            invocation = stage / ("rustbox-" + name)
            invocation.symlink_to(elf)
            args = ["--canonical-directory", upstream, "--hybrid", invocation]
        # Ignore only the staging directory. Preserve invocation basename,
        # argument order, oracle inputs and flags such as --exclude runcon.
        normalized = [str(arg) for arg in args]
        normalized[3] = "<candidate>/" + Path(args[3]).name
        signature = dict(package=package, compiler=cc, batch=name, argv=normalized,
                         manifest=inventory["manifest_sha256"], database=source["database_sha256"],
                         canonical=binaries, driver=digest(driver))
        token = sha256(json.dumps(signature, sort_keys=True).encode()).hexdigest()
        saved = previous.get(name, {})
        if (saved.get("invocation_sha256") == token and saved.get("passed") == expected[name]
                and saved.get("canonical_sha256") == binaries and saved.get("driver_sha256") == signature["driver"]
                and re.fullmatch("[0-9a-f]{64}", saved.get("report_sha256", ""))):
            results[name] = saved
            reused.append(name)
            continue
        output = stage / (name + ".json")
        checkpoint = None
        if checkpoints is not None:
            directory = checkpoints / binary / cc / name
            directory.mkdir(parents=True, exist_ok=True)
            checkpoint = directory / (token + ".json")
            checksum = completed_report(checkpoint, binary, token, expected[name])
            if checksum:
                results[name] = dict(passed=expected[name], canonical_sha256=binaries, invocation_sha256=token,
                                     report_sha256=checksum, driver_sha256=signature["driver"])
                reused.append(name)
                continue
        process = subprocess.run([sys.executable, driver, *args, "--output", output])
        if process.returncode and output.exists():
            details = read(output).get("failures")
            if details:
                print(json.dumps(details), file=sys.stderr, flush=True)
        process.check_returncode()
        result = read(output)
        if not expected[name] or not result["cases"] == result["passed"] == expected[name]:
            raise ValueError(f"incomplete {name} {cc} differential")
        if digest(driver) != signature["driver"]:
            raise ValueError(f"{name} differential driver changed during execution")
        results[name] = dict(passed=result["passed"], canonical_sha256=binaries, invocation_sha256=token,
                             report_sha256=digest(output), driver_sha256=signature["driver"])
        if checkpoint:
            from qualify_iproute2_combined_names import write_result
            write_result(checkpoint, dict(binary_sha256=binary, invocation_sha256=token,
                                          report_sha256=results[name]["report_sha256"],
                                          report=output.read_bytes().decode("utf-8")))
    summary = dict(passed=sum(row["passed"] for row in results.values()), batches=results)
    if verified is not None:
        summary["reused_batches"] = reused
    return group + "-" + cc, summary


def canonical_inventory():
    """Fingerprint canonical GCC and Clang executables against the recorded build manifests."""
    from functools import lru_cache
    checksum = lru_cache(maxsize=None)(digest)
    pins = {}
    for version, group in PACKAGES.items():
        for path in sorted((ROOT / "batches").glob(group + "-small-*.json")):
            spec = read(path)
            name = spec["name"]
            history = read(ROOT / "evidence" / (version + "-c2rust-small-" + name[-2:] + ".json"))
            if history["batch"]["manifest_sha256"] != checksum(path):
                raise ValueError(f"batch manifest changed for {name}")
            programs = {}
            for cc in ("gcc", "clang"):
                dirname = spec.get("canonical_build", "canonical-clang-compdb").replace("clang", cc)
                build = Path("/rustbox-" + group) / dirname
                database = checksum(build / "compile_commands.json")
                local = ROOT / "work/analysis" / version / dirname.removesuffix("-compdb") / "compile_commands.json"
                if database != checksum(local):
                    raise ValueError(f"unexpected compilation database for {name} {cc}")
                recorded = history["input"].get(cc + "_database_sha256")
                if group == "coreutils" and cc == "clang":
                    recorded = history["input"]["compile_database_sha256"]
                if recorded and recorded != database:
                    raise ValueError(f"database differs from translated {name} {cc} inputs")
                tools = ["src/coreutils"]
                if group == "util-linux":
                    # Libtool wrappers execute the binaries in .libs with the
                    # corresponding uninstalled libraries on the search path.
                    aliases = {name: engine for engine, entry in spec.get("entrypoints", {}).items()
                               for name in entry.get("public_names", [])}
                    engines = {name if (build / name).is_file() else aliases.get(name, name) for name in spec["applets"]}
                    tools = sorted(engines)
                    tools.extend(".libs/" + tool for tool in sorted(engines) if (build / ".libs" / tool).is_file())
                    tools.extend(str(p.relative_to(build)) for p in sorted((build / ".libs").glob("lib*.so*")) if p.is_file())
                programs[cc] = dict(database_sha256=database, binaries={n:checksum(build / n) for n in tools}, build=dirname)
            pins[name] = dict(manifest_sha256=checksum(path), compilers=programs)
    return pins


if __name__ == "__main__":
    import argparse
    from qualify_iproute2_combined_names import write_result
    cli = argparse.ArgumentParser(description="Record the canonical programs used by grouped Linux package comparisons.")
    cli.add_argument("output", type=Path)
    write_result(cli.parse_args().output, canonical_inventory())
