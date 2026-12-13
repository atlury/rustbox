#!/usr/bin/python3
"""Launch instrumented M4 on Linux hosts where MSan sometimes fails before main."""
from pathlib import Path
import signal, subprocess as sp, sys

startup = (b"FATAL: MemorySanitizer: unable to disable ASLR (perhaps sandboxing is enabled?).\n"
           b"FATAL: Please rerun without sandboxing and/or ASLR.\n")
binary = Path(__file__).resolve().with_name("m4-msan")
for _ in range(40):
    # Leave stdin and stdout connected to the original pipes, including for -i.
    p = sp.Popen(["m4", *sys.argv[1:]], executable=binary, stderr=sp.PIPE)
    signal.signal(signal.SIGINT, lambda sig, frame: p.send_signal(sig))
    _, diagnostic = p.communicate()
    if p.returncode == 1 and diagnostic == startup:
        with binary.with_suffix(".retries").open("ab") as log:
            log.write(b"1\n")
        continue
    sys.stderr.buffer.write(diagnostic)
    if b"Sanitizer:" in diagnostic or p.returncode < 0:
        binary.with_suffix(".failed").touch()
        sys.exit(99)
    sys.exit(p.returncode)
sys.stderr.buffer.write(startup)
binary.with_suffix(".failed").touch()
sys.exit(99)
