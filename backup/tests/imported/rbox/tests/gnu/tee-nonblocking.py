#!/usr/bin/env python3
"""Exercise GNU tee's write_wait EAGAIN -> poll -> retry transition."""

import fcntl
import os
import subprocess
import sys
import time


def run(command: list[str], payload_path: str, candidate: bool) -> tuple[int, bytes, bytes]:
    read_fd, write_fd = os.pipe()
    try:
        try:
            fcntl.fcntl(write_fd, fcntl.F_SETPIPE_SZ, 4096)
        except (AttributeError, OSError):
            pass
        flags = fcntl.fcntl(write_fd, fcntl.F_GETFL)
        fcntl.fcntl(write_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        environment = {"LC_ALL": "C", "PATH": "/usr/bin:/bin", "TZ": "UTC0"}
        if candidate:
            environment["_RBOX_TEST_NATIVE_COREUTILS"] = "tee"
        with open(payload_path, "rb") as source:
            process = subprocess.Popen(
                command,
                stdin=source,
                stdout=write_fd,
                stderr=subprocess.PIPE,
                env=environment,
                close_fds=True,
            )
        os.close(write_fd)
        write_fd = -1
        # Let one BUFSIZ write fill the deliberately small pipe so the next
        # write must enter the EAGAIN readiness state.
        time.sleep(0.05)
        output = bytearray()
        while True:
            chunk = os.read(read_fd, 257)
            if not chunk:
                break
            output.extend(chunk)
            time.sleep(0.0001)
        stderr = process.stderr.read() if process.stderr is not None else b""
        return process.wait(timeout=30), bytes(output), stderr
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def main() -> int:
    if len(sys.argv) != 4:
        return 2
    gnu, rbox, payload = sys.argv[1:]
    expected = run([gnu], payload, False)
    actual = run([rbox, "tee"], payload, True)
    if actual != expected:
        print(
            f"nonblocking mismatch: status={expected[0]}/{actual[0]} "
            f"bytes={len(expected[1])}/{len(actual[1])} "
            f"stderr={expected[2]!r}/{actual[2]!r}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
