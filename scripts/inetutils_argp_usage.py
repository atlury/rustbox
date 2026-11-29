"""Replace private GNU argp help iterators and their void-pointer write cursor with bounded traversal."""
# SPDX-License-Identifier: LGPL-3.0-or-later
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from prune_private_inlines import POINTER
from test_inetutils_argp_usage import SOURCE, CANONICAL, HELPER
from verify_c_string_sources import syntax_tool
from verify_unused_type_rebase import digest

FUNCTIONS = {
    "hol_entry_short_iterate": {"e620f8ae9e572cc5388cbd6954e72c60c204fd5202bbe4b051e82efaa2c6d6d9"},
    "hol_entry_long_iterate": {"2fcb1488d642973e2a722fd070701092460707ac6258d3d51025655d8160fc59"},
    "until_short": {"688730cc8ba819f5dd68accdc9114166c8d6b3ee49b205c3ff6edf497fc914a5"},
    "hol_entry_first_short": {"21bc3b97495eec002def5f1ca113246aaaa60eac306a5ae7548705690053b0c8"},
    "hol_entry_first_long": {"91186d0b798242be20022dd85a11123f27aefe4620ae69bf27192a3a05d435c2"},
    "add_argless_short_opt": {"233644a486eedb92140ad161161adb338f7921e01abd24ac85109d6bac574eb0"},
    "hol_usage": {
        "61ecebfd7207184712395e9fcc126e0c15beb4c81e574aef9503fe8f7dbeb318",
        "fcdb16fbcfdb9e7445fb4a629c1151cca9dcf4bc2f53796a224351e4fa932d10",
    },
}
READ_ONLY_CALLBACKS = {
    "usage_argful_short_opt": {"43c51d9f5bb39eab0ecf2c2a3dffb5ac9429f97b8ba79b2b9e5ff486e8cfea30",
                              "e4819027872fa80472bf9f0113366767148aa4893fac40ede3d0699bc78760b1"},
    "usage_long_opt": {"011c3b99dec4bce24f7d08487cea690f5bc125fd2ef88dc77f3804891be9bb83",
                       "d1f37dd0d1ccfd271d77ef01cfbf52820e67e234ce908a263b235bb15aef4509"},
}
DISCARDED = {"hol_entry_short_iterate", "hol_entry_long_iterate", "until_short", "add_argless_short_opt"}
NAMES = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")


def substitute(crate, sources):
    if digest(SOURCE) != CANONICAL:
        raise ValueError("unexpected Inetutils argp implementation")
    helper = HELPER.read_bytes()
    changes, facts = {}, {}
    for module in sources:
        if Path(module).name != "argp_help.rs":
            continue
        data = (crate / module).read_bytes()
        checksum = sha256(data).hexdigest()
        if checksum != sources[module]:
            raise ValueError("Inetutils help module differs from its compiler input")
        with TemporaryDirectory() as temp:
            (Path(temp) / checksum).write_bytes(data)
            parsed = json.loads(subprocess.check_output([syntax_tool("pointer-functions"), temp],
                                input=json.dumps([checksum]).encode()))[checksum]
        callbacks = [name for name, start, end, *_ in parsed if name in READ_ONLY_CALLBACKS
                     and sha256(data[start:end]).hexdigest() in READ_ONLY_CALLBACKS[name]]
        if sorted(callbacks) != sorted(READ_ONLY_CALLBACKS):
            continue
        ranges = [(start, end, name) for name, start, end, *_ in parsed if name in FUNCTIONS]
        hashes = {name: sha256(data[a:b]).hexdigest() for a, b, name in ranges}
        if len(ranges) != len(FUNCTIONS) or hashes.keys() != FUNCTIONS.keys():
            continue
        if any(h not in FUNCTIONS[name] for name, h in hashes.items()):
            continue
        if any(name in data for name in (b"visit_argp_options", b"argp_entry_options", b"visit_argp_short")):
            raise ValueError("Inetutils usage helper name already exists")
        result = data
        for start, end, _ in sorted(ranges, reverse=True):
            result = result[:start] + b"\n" * data.count(b"\n", start, end) + result[end:]
        if set(NAMES.findall(result)) & {n.encode() for n in DISCARDED}:
            raise ValueError("discarded Inetutils callbacks still have callers")
        candidate = result + b"\n" + helper
        gain = len(POINTER.findall(data)) - len(POINTER.findall(candidate))
        if gain <= 0:
            raise ValueError("expected a smaller help traversal pointer count")
        changes[module] = candidate
        facts[module] = dict(function_sha256=hashes, raw_pointer_types_removed=gain)
    return changes, dict(modules=facts, canonical_sha256=CANONICAL, helper_sha256=digest(HELPER),
                         raw_pointer_types_removed=sum(v["raw_pointer_types_removed"] for v in facts.values()))
