"""Compare path modes and exercise the guest's loopback device and HTTP clients."""
from hashlib import sha256
import subprocess
from offline_guest import run


def prepare(root, gnu):
    folder = root/"tree"
    (folder/"a/b").mkdir(parents=True)
    (folder/"link").symlink_to("a/b")
    (folder/"file").touch()
    script = "cd /tree\n"
    for i, cmd in enumerate(["readlink link", "readlink -n link", "readlink -z link",
                             "readlink -f link/..", "readlink -m link/../new",
                             "realpath -s link/..", "realpath -L link/..", "realpath -P link/..",
                             "realpath -e link", "realpath -m link/new/../tail",
                             "realpath --relative-to=a link", "realpath --relative-base=a link file"]):
        app, *args = cmd.split()
        want = subprocess.check_output([gnu/app, *args], cwd=folder, env={"LC_ALL":"C"})
        (folder/f"want{i}").write_bytes(want.replace(bytes(folder.resolve()), b"/tree"))
        script += f"i={i}; /rb/{cmd} >got; /bin/busybox cmp got want{i}\n"
    data = bytes(range(256))*257
    (root/"data").write_bytes(data)
    (root/"ok").write_bytes(f"HTTP/1.1 200 OK\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)
    (root/"missing").write_bytes(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    (root/"etc/hosts").write_bytes(b"127.0.0.1 guest.test\n")
    return script + """
i=paths
if /rb/realpath -e missing 2>/dev/null; then exit 1; fi
if /rb/readlink file 2>/dev/null; then exit 1; fi
cd /
i=link
/bin/busybox mount -t sysfs sysfs /sys
/rb/ip link set lo up
idx=$(/bin/busybox cat /sys/class/net/lo/ifindex)
mtu=$(/bin/busybox cat /sys/class/net/lo/mtu)
test "$(/rb/ip link show dev lo)" = "$idx: lo: mtu $mtu state UP"
/rb/ip -4 addr show dev lo | /bin/busybox grep -F '127.0.0.1/8'
i=http
serve() {
    /bin/busybox nc -l -p "$1" <"$2" >/request &
    pid=$!
    /bin/busybox sleep 1
}
serve 8181 /ok
/rb/ss -lnt >/table
/bin/busybox grep -F ':8181 ' /table
/rb/curl --sha256 DIGEST -o /out http://127.0.0.1:8181/data
/bin/busybox cmp /out /data
wait "$pid"
serve 8182 /ok
/rb/wget -O - http://guest.test:8182/data >/got
/bin/busybox cmp /got /data
wait "$pid"
i=missing
serve 8183 /missing
if /rb/curl -o /out http://127.0.0.1:8183/missing; then exit 1; fi
wait "$pid"
/bin/busybox cmp /out /data
""".replace("DIGEST", sha256(data).hexdigest())


run("interface", "ip ss curl wget readlink realpath", prepare)
