#!/usr/bin/env python3
"""Replay the Linux multicall link with the 38 explicit libraries available as archives."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
from shutil import copy2
import re
import subprocess
from tempfile import TemporaryDirectory

from grouped_engine_control import BUILD
from multicall_elf_linkage import inspect
from preview_cargo_multicall import linker_arguments
from verify_unused_type_rebase import ROOT, digest, read, write_result


GSS_LIBRARIES = ("gssapi_krb5", "krb5", "k5crypto", "krb5support", "keyutils")


def gss_inputs(directory, receipt, system_dir=Path("/usr/lib/x86_64-linux-gnu"), *, glibc_bundle=None):
    oracle = read(ROOT / "evidence/static-gss-client-oracle.json")
    abi = read(receipt)
    names = {f"lib{name}.a" for name in GSS_LIBRARIES}
    if {p.name for p in directory.iterdir()} != names:
        raise ValueError("unexpected GSS provider directory contents")
    providers = {name: digest(directory / name) for name in sorted(names)}
    if (abi["compared_static"] is not True or abi["provider_sha256"] != providers
            or any(abi[key] != oracle[key] for key in ("cases", "shared_sha256", "c_source_sha256", "output_sha256"))):
        raise ValueError("GSS archives or comparisons differ from the qualified client")
    system = {}
    if glibc_bundle is not None:
        from prepare_static_glibc_sysroot import MANIFEST
        pins = read(MANIFEST)
    for line in (ROOT / "batches/static-gss-system-archives.sha256").read_text().splitlines():
        expected, name = line.split()
        libpath = system_dir / name
        if glibc_bundle is not None:
            if name in pins["glibc"]:
                libpath = glibc_bundle / "sysroot/usr/lib" / name
                expected = pins["glibc"][name]
            selected = abi.get("static_link_inputs", {})
            if selected.get(name) != expected or selected.get("libc.a") != pins["prepared_libc_sha256"]:
                raise ValueError(f"the static GSS test used another libc or {name}")
        system[name] = digest(libpath)
        if system[name] != expected:
            raise ValueError(f"GSS system archive differs: {name}")
    return dict(kerberos_inputs=providers, gss_system_inputs=system, gss_comparisons_sha256=digest(receipt))


def production_coreutils_inputs(release):
    """Reproduce the support archive installed by link_rustbox_multicall.py."""
    lib = BUILD / "lib"
    canonical, installed = lib / "libcoreutils.a", lib / ".rustbox-libcoreutils.a"
    imports = release["coreutils_acl_imports"]
    if not imports or imports != sorted(set(imports)) or not set(imports) <= set(release["acl_namespaced_symbols"]):
        raise ValueError("unexpected private ACL imports in the multicall release")
    with TemporaryDirectory() as tmp:
        archive = Path(tmp) / installed.name
        acl = Path(tmp) / "acl.map"
        acl.write_text("".join(f"{name} rustbox_acl_private_{name}\n" for name in imports))
        if digest(acl) != digest(lib / ".rustbox-coreutils-acl.map"):
            raise ValueError("installed ACL symbol map differs from the release")
        copy2(canonical, archive)
        subprocess.run(["objcopy", "--redefine-sym", "crc32=rustbox_coreutils_gnulib_crc32", archive], check=True)
        subprocess.run(["objcopy", "--redefine-syms=" + str(acl), archive], check=True)
        if digest(archive) != digest(installed):
            raise ValueError("reconstructed Coreutils support archive differs from the production input")
        return dict(original_sha256=digest(canonical), linked_sha256=digest(installed),
                    acl_imports=imports, acl_map_sha256=digest(acl))


def linked_glibc(link_map, working_directory, bundle, stage, pins):
    lib = bundle.resolve() / "sysroot/usr/lib"
    private = stage.resolve() / "providers"
    expected = {name: (lib / name, checksum) for name, checksum in pins["glibc"].items()}
    expected["libc.a"] = (private / "libc.a", pins["prepared_libc_sha256"])
    expected["libm.a"] = (private / "libm.a", digest(private / "libm.a"))
    selected = {}
    for line in link_map.read_text().splitlines():
        if not line.startswith("LOAD "):
            continue
        path = (working_directory / line[5:].strip()).resolve()
        if path.name in expected:
            wanted, checksum = expected[path.name]
            if path != wanted or digest(path) != checksum:
                raise ValueError(f"linker used a different glibc input: {path}")
            selected[path.name] = checksum
    required = {"libc.a", "libresolv.a", "libm.a", "libm-2.44.a", "libmvec.a", "crt1.o", "crti.o", "crtn.o"}
    if not required <= selected.keys():
        raise ValueError(f"missing GNU linker inputs: {sorted(required - selected.keys())}")
    return selected


def probe(control, linker_log, directory, output, group, prepared=False, gss_directory=None, gss_receipt=None,
          *, stage_arguments=None, production_coreutils=False, glibc_bundle=None):
    if glibc_bundle is not None and not (production_coreutils and gss_directory and gss_receipt and prepared):
        raise ValueError("the alternate libc requires the production Coreutils and verified GSS inputs")
    if bool(gss_directory) != bool(gss_receipt) or (gss_directory and not prepared):
        raise ValueError("GSS requires prepared bindings and both the provider directory and ABI receipt")
    pin = read(ROOT / "evidence/multicall-static-archive-inputs.json")["static_archive_inputs"]
    release = read(control)
    if digest(BUILD / "src/rustbox") != release["binary"]["sha256"]:
        raise ValueError("static probe requires the original multicall release volume")
    extra = []
    names = {f"lib{n}.a" for n in pin["missing"]}
    if prepared:
        bindings = read(ROOT / "evidence/multicall-static-symbol-bindings.json")
        expected = bindings["prepared_provider_sha256"]
        names = set(expected)
        for name, checksum in expected.items():
            if digest(directory / name) != checksum:
                raise ValueError(f"prepared provider differs: {name}")
        for name, checksum in bindings["transitive_system_archives"].items():
            if digest(Path("/usr/lib/x86_64-linux-gnu") / f"lib{name}.a") != checksum:
                raise ValueError(f"transitive system archive differs: {name}")
        extra = ["-lacl", "-laudit", "-lcap-ng"]
        group = True
    contents = directory.iterdir() if prepared else directory.glob("lib*")
    if {p.name for p in contents} != names:
        raise ValueError("unexpected supplementary provider directory contents")
    new = {}
    for name, row in pin["libraries"].items():
        if row:
            if digest(Path(row["filename"])) != row["sha256"]:
                raise ValueError(f"system archive changed for {name}")
        else:
            new[name] = digest(directory / f"lib{name}.a")
    output.mkdir(parents=True, exist_ok=True)
    name = "grouped-system-libraries" if group else "original-library-order"
    if prepared:
        name = "static-namespaced-acl-pre-gss"
    gss = {}
    search = ["-L" + str(directory.resolve())]
    if gss_directory:
        gss = gss_inputs(gss_directory, gss_receipt, glibc_bundle=glibc_bundle)
        search.append("-L" + str(gss_directory.resolve()))
        extra.extend("-l" + lib for lib in (*GSS_LIBRARIES, "com_err", "resolv"))
        name = "static-namespaced-complete"
    args = linker_arguments(linker_log)
    coreutils = None
    if production_coreutils:
        coreutils = production_coreutils_inputs(release)
        if "lib/libcoreutils.a" not in args:
            raise ValueError("unrecognized Coreutils support slot")
        coreutils["occurrences"] = args.count("lib/libcoreutils.a")
        args = [str(BUILD / "lib/.rustbox-libcoreutils.a") if x == "lib/libcoreutils.a" else x for x in args]
    if stage_arguments is not None:
        args = stage_arguments(args)
    cmd = [args[0], "-static", *search, *args[1:]]
    if group:
        libraries = dict.fromkeys(x for x in args if x.startswith("-l"))
        cmd += ["-Wl,--start-group", *libraries, *extra, "-Wl,--end-group"]
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        if glibc_bundle is not None:
            from prepare_static_glibc_sysroot import MANIFEST, prepare
            glibc_pins = read(MANIFEST)
            flags = prepare(glibc_bundle, stage, glibc_pins)
            cmd[2:2] = flags
        elf = stage / "rustbox"
        cmd[cmd.index("-o") + 1] = str(elf)
        cmd[cmd.index("-Wl,-Map=src/rustbox.map")] = "-Wl,-Map=" + str(stage / "link.map")
        log = output / (name + ".log")
        with log.open("w") as stream:
            rc = subprocess.run(cmd, cwd=BUILD, stdout=stream, stderr=subprocess.STDOUT).returncode
        diagnostics = log.read_text()
        def names(pattern):
            return sorted(set(re.findall(pattern + r" [`‘']([^’']+)[’']", diagnostics)))
        result = dict(control_elf_sha256=release["binary"]["sha256"], compiler_control_sha256=digest(control),
                      linker_command_sha256=pin["linux_link_command_sha256"], system_inputs=len(pin["libraries"]),
                      added_archives=new, returncode=rc, undefined_symbols=names("undefined reference to"),
                      duplicate_definitions=names("multiple definition of"))
        if coreutils:
            result["coreutils_support"] = coreutils
        if prepared:
            result.update(prepared_provider_sha256=expected, extra_libraries=extra)
        if gss:
            if gss_inputs(gss_directory, gss_receipt, glibc_bundle=glibc_bundle) != gss:
                raise ValueError("GSS inputs changed during the multicall link")
            result.update(gss)
        if rc == 0:
            if glibc_bundle is not None:
                if ".sframe); no .sframe will be created" in diagnostics:
                    raise ValueError("linker discarded unsupported glibc unwind sections")
                inputs = linked_glibc(stage / "link.map", BUILD, glibc_bundle, stage, glibc_pins)
                result["glibc_map"] = inputs
                result["glibc_manifest_sha256"] = digest(MANIFEST)
                result["prepared_provider_sha256"] = dict(expected, **{"libc.a": inputs["libc.a"]})
            result.update(sha256=digest(elf), bytes=elf.stat().st_size, **inspect(elf))
            if result["interpreter"] or result["direct_needed"]:
                raise ValueError("linker produced a dynamically loaded executable")
            copy2(elf, output / (name + ".elf"))
        write_result(output / (name + ".json"), result)
        return rc


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "linker_log", "archive_directory", "output"):
        cli.add_argument(key, type=Path)
    cli.add_argument("--group-system-libraries", action="store_true")
    cli.add_argument("--prepared-bindings", action="store_true", help="use the audited private provider namespaces and transitive ACL/audit libraries")
    cli.add_argument("--gss-provider-dir", type=Path, help="directory containing the five static GSS client archives")
    cli.add_argument("--gss-test-receipt", type=Path, help="static comparison output from tests/static-link-bindings/gss.py")
    cli.add_argument("--production-coreutils", action="store_true", help="reproduce the production CRC32 and ACL namespace on the GNU support archive")
    cli.add_argument("--glibc-bundle", type=Path, help="link with the pinned alternate GNU libc and binutils")
    a = cli.parse_args()
    raise SystemExit(probe(a.control, a.linker_log, a.archive_directory, a.output, a.group_system_libraries,
                           a.prepared_bindings, a.gss_provider_dir, a.gss_test_receipt, production_coreutils=a.production_coreutils,
                           glibc_bundle=a.glibc_bundle))
