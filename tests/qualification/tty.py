"""Supply a real terminal task for ps -a in an otherwise headless Linux guest."""
import os
import subprocess
import sys

master, slave = os.openpty()
pid = os.fork()
if pid == 0:
    os.login_tty(slave)
    os.close(master)
    os.execv('/bin/sh', ['sh', '-c', 'sleep 300 & wait'])
os.close(slave)
try:
    # Wait for a non-leader in the foreground session before running the suite.
    import time
    for _ in range(100):
        if os.tcgetpgrp(master) == pid and open(f'/proc/{pid}/task/{pid}/children').read().split():
            break
        time.sleep(.01)
    else:
        sys.exit('no terminal child')
    sys.exit(subprocess.call(sys.argv[1:]))
finally:
    os.close(master)
    os.waitpid(pid, 0)
