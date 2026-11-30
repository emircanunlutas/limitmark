#!/usr/bin/python3
"""One-shot Linux handoff of the app's Node IPC channel and HTTP listener."""
import array
import contextlib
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
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            conn.sendmsg([sha], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                         array.array("i", [fd, listener.fileno()]))])
        conn.settimeout(None)
        os.close(fd)
        return 0 if conn.recv(16) == b"clean" else 1


def launch(conn):
    check_peer(conn)
    conn.settimeout(10)
    sha = release()
    conn.sendall(sha)
    message, entries, flags, _ = conn.recvmsg(128, socket.CMSG_SPACE(8))
    require(flags == 0 and len(entries) == 1, "Incomplete slot handoff")
    level, kind, data = entries[0]
    require((level, kind, len(data)) == (socket.SOL_SOCKET, socket.SCM_RIGHTS, 8),
            "Expected exactly two socket descriptors")
    ipc, http = struct.unpack("2i", data)
    with socket.socket(fileno=ipc) as channel, socket.socket(fileno=http) as listener:
        require(message == sha, "Unexpected supervisor release")
        # Linux SO_NETNS_COOKIE identifies the namespace of the open socket itself.
        cookie = getattr(socket, "SO_NETNS_COOKIE", 71)
        with socket.socket() as local:
            require(listener.getsockopt(socket.SOL_SOCKET, cookie, 8) != local.getsockopt(socket.SOL_SOCKET, cookie, 8),
                    "App and listener share a network namespace")
        require(channel.family == socket.AF_UNIX and channel.type == socket.SOCK_STREAM
                and listener.family == socket.AF_INET and listener.type == socket.SOCK_STREAM
                and listener.getsockname()[0] == "127.0.0.1"
                and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
                "Unexpected app descriptor type or bind")
        env = {"PATH": os.defpath + ":/usr/local/bin", "NODE_ENV": "production",
               "NEXT_TELEMETRY_DISABLED": "1", "NODE_CHANNEL_FD": str(ipc),
               "NODE_CHANNEL_SERIALIZATION_MODE": "json", "LIMITMARK_APP_LISTEN_FD": str(http)}
        app = subprocess.Popen(["node", "--import", "tsx", str(HERE.parent / "next-app-main.ts")],
                               pass_fds=(ipc, http), env=env, stdin=subprocess.DEVNULL)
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
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(address)
        try:
            server.listen(1)
            server.settimeout(60)
            connection, _ = server.accept()
            with connection:
                return launch(connection)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(address)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "serve":
        sys.exit(serve(sys.argv[2]))
    sys.exit(attach())
