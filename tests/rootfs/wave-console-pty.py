#!/usr/bin/env python3
"""Exercise real terminal paths in a disposable Linux guest with /rb installed."""
import errno
import os
import pty
import select
import subprocess
import tempfile
import termios
import time
from pathlib import Path


def session(name, args, keys, expected):
    pid, fd = pty.fork()
    if not pid:
        os.execv("/rb/" + name, [name, *args])
    screen = bytearray()
    try:
        while True:
            if not select.select([fd], [], [], 5)[0]:
                raise TimeoutError(name, screen[-200:])
            try:
                chunk = os.read(fd, 65536)
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
                break  # Linux reports EIO after the terminal closes.
            if not chunk:
                break
            screen.extend(chunk)
            if keys:
                os.write(fd, keys)
                keys = None
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    if status or expected not in screen:
        raise AssertionError((name, status, screen[-200:]))


def terminal_state(cancel):
    # Hold the slave open so we can check the original terminal after exit.
    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (24, 80))
        saved = termios.tcgetattr(slave)
        output = "cancel" if cancel else "resize"
        cmd = 'printf begin; read -r value; stty size'
        with subprocess.Popen(["/rb/script", "-qec", cmd, output], stdin=slave, stdout=slave) as proc:
            try:
                if not select.select([master], [], [], 5)[0] or os.read(master, 1024) != b"begin":
                    raise AssertionError("missing PTY prompt")
                if cancel:
                    proc.terminate()
                    if not proc.wait(5):
                        raise AssertionError("interrupted command returned success")
                else:
                    termios.tcsetwinsize(slave, (48, 100))
                    time.sleep(0.6)
                    os.write(master, b"token\n")
                    if proc.wait(5) or Path(output).read_bytes() != b"begin48 100\r\n":
                        raise AssertionError("window size did not propagate")
            finally:
                if proc.poll() is None:
                    proc.kill()
        if termios.tcgetattr(slave) != saved:
            raise AssertionError("terminal settings were left changed")
    finally:
        os.close(master)
        os.close(slave)


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    session("vi", ["sample"], b"ihello\033:wq\n", b"-- INSERT --")
    if Path("sample").read_bytes() != b"hello":
        raise AssertionError("unexpected saved text")
    Path("page").write_text(".TH NAME 1\n.SH TEST\n" + "hello\n" * 90)
    session("man", ["-l", "page"], b"q", b"TEST")
    session("less", ["sample"], b"q", b"hello")
    # Only the shell's two printf calls should reach the transcript. Input
    # goes to a canonical PTY reader with echo disabled before the child starts.
    command = 'printf begin; IFS= read -r answer && test "$answer" = token && printf received'
    session("script", ["-qec", command, "transcript"], b"token\n", b"received")
    if Path("transcript").read_bytes() != b"beginreceived":
        raise AssertionError("unexpected terminal transcript")
    terminal_state(False)
    terminal_state(True)
    print("PTY_PASS")
