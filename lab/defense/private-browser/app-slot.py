#!/usr/bin/python3
"""One-shot Linux handoff of the app's Node IPC channel."""
import array
import signal
import contextlib
import fcntl
import os
import pathlib
import re
import select
import socket
import stat
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
SLOT = "app-slot.sock"
RENDEZVOUS_SECONDS = 60


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def endpoint(directory):
    path = pathlib.Path(directory)
    info = path.lstat()
    require(path.is_absolute() and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "Expected a private run directory owned by the service UID")
    return str(path / SLOT)


def hold(directory):
    """Take the run directory's exclusive instance lock; the kernel drops it when the holder exits, however it exits."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException as error:
        os.close(fd)
        if isinstance(error, BlockingIOError):
            raise RuntimeError("Another app slot instance holds this run directory") from None
        raise
    return fd


def listening(address):
    """Whether a socket in this network namespace is listening on the path (an instance that holds no lock)."""
    with open("/proc/net/unix", "rb") as table:
        next(table, None)
        for line in table:
            fields = line.split(None, 7)
            if len(fields) == 8 and fields[7].rstrip(b"\n") == address.encode() and int(fields[3], 16) & 0x10000:
                return True
    return False


def vacate(address):
    """Remove an endpoint left by a dead instance. The caller holds the directory lock, so no corrected instance owns it."""
    try:
        info = os.lstat(address)
    except FileNotFoundError:
        return
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(),
            "Refusing to replace a path that is not a socket of the service UID")
    require(not listening(address), "A live listener already owns the app slot endpoint")
    os.unlink(address)


def check_peer(conn):
    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    require(uid == os.getuid(), "Unexpected slot peer UID")


def release():
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"]).strip()
    require(re.fullmatch(b"[0-9a-f]{40}", sha), "Missing release identity")
    return sha


def attach():
    fd = int(os.environ["NODE_CHANNEL_FD"])
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.connect(endpoint(os.environ["LIMITMARK_APP_SLOT"]))
        check_peer(conn)
        conn.settimeout(10)
        sha = release()
        require(conn.recv(128) == sha, "Unexpected application release")
        conn.sendmsg([sha], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
        conn.settimeout(None)
        os.close(fd)
        require(conn.recv(16) == b"clean", "Private app worker rejected launch or exited unexpectedly")
        return 0


def launch(conn, directory):
    check_peer(conn)
    conn.settimeout(10)
    sha = release()
    conn.sendall(sha)
    message, entries, flags, _ = conn.recvmsg(128, socket.CMSG_SPACE(4))
    require(flags == 0 and len(entries) == 1, "Incomplete slot handoff")
    level, kind, data = entries[0]
    require((level, kind, len(data)) == (socket.SOL_SOCKET, socket.SCM_RIGHTS, 4),
            "Expected one IPC descriptor")
    ipc, = struct.unpack("i", data)
    with socket.socket(fileno=ipc) as channel:
        require(message == sha, "Unexpected supervisor release")
        require(channel.family == socket.AF_UNIX and channel.type == socket.SOCK_STREAM,
                "Expected Unix IPC stream")
        channel.getpeername()
        cookie = getattr(socket, "SO_NETNS_COOKIE", 71)
        with socket.socket(socket.AF_UNIX) as local:
            require(channel.getsockopt(socket.SOL_SOCKET, cookie, 8) != local.getsockopt(socket.SOL_SOCKET, cookie, 8),
                    "App and supervisor share a network namespace")
        env = {"PATH": os.defpath + ":/usr/local/bin", "NODE_ENV": "production",
               "NEXT_TELEMETRY_DISABLED": "1", "NODE_CHANNEL_FD": str(ipc),
               "NODE_CHANNEL_SERIALIZATION_MODE": "json", "LIMITMARK_APP_SOCKET": os.path.join(directory, "http.sock")}
        app = subprocess.Popen(["node", "--import", "tsx", str(HERE.parent / "next-app-main.ts")],
                               pass_fds=(ipc,), env=env, stdin=subprocess.DEVNULL)
    try:
        while app.poll() is None:
            if select.select([conn], [], [], 0.1)[0]:
                raise RuntimeError("App supervisor disconnected")
        conn.sendall(b"clean" if app.returncode == 0 else b"failed")
        return 0 if app.returncode == 0 else 1
    finally:
        if app.poll() is None:
            app.kill()
        app.wait()


def serve(directory):
    require(os.getuid() != 0 and {name for _, name in socket.if_nameindex()} == {"lo"},
            "Expected an unprivileged app with only loopback")
    require(not subprocess.check_output(["git", "status", "--porcelain"]), "Expected clean app checkout")
    address = endpoint(directory)
    os.umask(0o077)
    lock = hold(directory)
    try:
        vacate(address)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
            server.bind(address)
            try:
                server.listen(1)
                server.settimeout(RENDEZVOUS_SECONDS)
                connection, _ = server.accept()
                server.close()
                os.unlink(address)
                with connection:
                    return launch(connection, directory)
            finally:
                if server.fileno() != -1:
                    os.unlink(address)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(directory, "http.sock"))
    finally:
        os.close(lock)


def terminate(_signum, _frame):
    raise SystemExit(1)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "serve":
        signal.signal(signal.SIGTERM, terminate)
        sys.exit(serve(sys.argv[2]))
    sys.exit(attach())
