#!/usr/bin/python3
"""Scenario driver for lab/defense/private-browser/app-slot.py (Linux only), used by tests/private-app-slot-recovery.test.ts.

It runs the real `serve()` of the module it is given in child processes against the real kernel (SEQPACKET sockets, flock,
SIGKILL), with two stubs: the environment guards that need a container (`socket.if_nameindex` and `git status`) and `launch`,
which would start the Node app. The container topology is covered by `tests/private-app-slot.sh`.

  app-slot-harness.py --module PATH --list
  app-slot-harness.py --module PATH [--only NAME]      prints one JSON document, exit 0 whenever the scenarios ran
"""
import importlib.util
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import fcntl

sys.dont_write_bytecode = True
LOCK_MESSAGE = "Another app slot instance holds this run directory"
LIVE_MESSAGE = "A live listener already owns the app slot endpoint"
REFUSE_MESSAGE = "Refusing to replace a path that is not a socket of the service UID"


def load(path):
    spec = importlib.util.spec_from_file_location("app_slot_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ----- child processes ---------------------------------------------------------------------------------------------

def child_serve(module_path, directory):
    module = load(module_path)
    socket.if_nameindex = lambda: [(1, "lo")]
    real = subprocess.check_output
    subprocess.check_output = lambda command, *a, **k: b"" if command[:2] == ["git", "status"] else real(command, *a, **k)

    def launch(conn, _directory):
        conn.sendall(b"launched")
        print(json.dumps({"event": "launched"}), flush=True)
        return 0

    module.launch = launch
    if "RENDEZVOUS_SECONDS" in os.environ:
        module.RENDEZVOUS_SECONDS = float(os.environ["RENDEZVOUS_SECONDS"])
    signal.signal(signal.SIGTERM, module.terminate)
    if "GO_AT" in os.environ:
        time.sleep(max(0.0, float(os.environ["GO_AT"]) - time.time()))
    try:
        code = module.serve(directory)
    except BaseException as error:
        print(json.dumps({"event": "error", "type": type(error).__name__, "errno": getattr(error, "errno", None),
                          "message": str(error)}), flush=True)
        sys.exit(1)
    sys.exit(code)


def child_listener(directory):
    """An instance that holds no lock (an uncorrected one): bind, listen, hand one launch to the first peer."""
    address = os.path.join(directory, "app-slot.sock")
    os.umask(0o077)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(address)
        server.listen(1)
        server.settimeout(30)
        connection, _ = server.accept()
        with connection:
            connection.sendall(b"legacy")
        os.unlink(address)


# ----- helpers -------------------------------------------------------------------------------------------------------

class Case:
    def __init__(self, module_path):
        self.module_path = module_path
        self.corrected = hasattr(load(module_path), "hold")
        self.children = []
        self.directories = []

    def directory(self):
        path = tempfile.mkdtemp(prefix="slot-")
        self.directories.append(path)
        return path

    def spawn(self, role, directory, **env):
        command = [sys.executable, "-I", os.path.abspath(__file__), role]
        command += [self.module_path, directory] if role == "child-serve" else [directory]
        child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                 env={**os.environ, **{k: str(v) for k, v in env.items()}})
        self.children.append(child)
        return child

    def cleanup(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
            try:
                child.communicate()
            except ValueError:
                pass
        for directory in self.directories:
            for name in os.listdir(directory):
                full = os.path.join(directory, name)
                if os.path.isdir(full) and not os.path.islink(full):
                    os.rmdir(full)
                else:
                    os.unlink(full)
            os.rmdir(directory)


def address_of(directory):
    return os.path.join(directory, "app-slot.sock")


def listening(address):
    """The kernel's socket inode of the listener on the path, or None. An independent reading of /proc/net/unix: the module's own
    check is not used, and a file's inode number would not do because the filesystem reuses a freed number at once."""
    with open("/proc/net/unix", "rb") as table:
        next(table, None)
        for line in table:
            fields = line.split(None, 7)
            if len(fields) == 8 and fields[7].rstrip(b"\n") == address.encode() and int(fields[3], 16) & 0x10000:
                return int(fields[6])
    return None


def wait_listening(address, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = listening(address)
        if found is not None:
            return found
        time.sleep(0.02)
    raise AssertionError("no instance became the listener within %.0f s" % timeout)


def supervise(address, timeout=10.0):
    """Connect as the supervisor does and return what the launch stub sent."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
                conn.settimeout(5)
                conn.connect(address)
                return conn.recv(64)
        except (ConnectionRefusedError, FileNotFoundError):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.02)


def outcome(child, timeout=10.0):
    try:
        out, err = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise AssertionError("child did not exit within %.0f s" % timeout)
    events = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    return child.returncode, events, err


def error_event(events):
    return next((event for event in events if event.get("event") == "error"), None)


def lock_is_free(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def make_stale(case, directory):
    """The original failure: an instance killed with SIGKILL while it waited, which leaves its endpoint behind."""
    victim = case.spawn("child-serve", directory)
    wait_listening(address_of(directory))
    victim.kill()
    outcome(victim)
    assert stat.S_ISSOCK(os.lstat(address_of(directory)).st_mode), "SIGKILL left no endpoint to recover from"
    assert listening(address_of(directory)) is None, "the killed instance still listens"


def expect_refusal(case, directory, message):
    code, events, err = outcome(case.spawn("child-serve", directory), timeout=10)
    assert code != 0, "second instance exited 0"
    failure = error_event(events)
    assert failure is not None, "no error event: " + err[-300:]
    if case.corrected:
        assert message in failure["message"], "unexpected refusal: " + failure["message"]
    return failure


# ----- scenarios -----------------------------------------------------------------------------------------------------

def normal_startup(case):
    directory = case.directory()
    info = os.lstat(directory)
    server = case.spawn("child-serve", directory)
    address = address_of(directory)
    wait_listening(address)
    endpoint = os.lstat(address)
    assert stat.S_IMODE(endpoint.st_mode) == 0o700 and endpoint.st_uid == os.getuid(), "endpoint is not private to the service UID"
    assert supervise(address) == b"launched"
    code, events, _ = outcome(server)
    assert code == 0 and [e["event"] for e in events] == ["launched"], (code, events)
    assert not os.path.exists(address), "the one-shot endpoint was left behind"
    try:
        supervise(address, timeout=0.3)
        raise AssertionError("a second supervisor reached the one-shot endpoint")
    except (ConnectionRefusedError, FileNotFoundError):
        pass
    after = os.lstat(directory)
    assert (after.st_uid, stat.S_IMODE(after.st_mode), after.st_ino) == (info.st_uid, 0o700, info.st_ino)
    assert os.listdir(directory) == [], "run directory not empty: %r" % os.listdir(directory)
    assert lock_is_free(directory), "instance lock outlived the instance"
    return "mode 0700 endpoint, one launch, endpoint removed, directory empty, lock released"


def delayed_supervisor(case):
    directory = case.directory()
    server = case.spawn("child-serve", directory)
    address = address_of(directory)
    wait_listening(address)
    time.sleep(2.5)
    assert server.poll() is None, "instance gave up before the supervisor arrived"
    assert supervise(address) == b"launched"
    assert outcome(server)[0] == 0
    return "supervisor connected 2.5 s after the endpoint appeared"


def stale_endpoint_recovery(case):
    directory = case.directory()
    make_stale(case, directory)
    started = time.monotonic()
    server = case.spawn("child-serve", directory)
    try:
        wait_listening(address_of(directory), timeout=10)
    except AssertionError:
        code, events, err = outcome(server, timeout=5)
        failure = error_event(events)
        raise AssertionError("no recovery: exit %s %s" % (code, failure or err[-300:]))
    elapsed = time.monotonic() - started
    assert supervise(address_of(directory)) == b"launched"
    assert outcome(server)[0] == 0
    assert os.listdir(directory) == [] and lock_is_free(directory)
    return "stale endpoint replaced after SIGKILL; listening again in %.2f s" % elapsed


def stale_endpoint_delayed_supervisor(case):
    directory = case.directory()
    make_stale(case, directory)
    server = case.spawn("child-serve", directory)
    address = address_of(directory)
    wait_listening(address)
    time.sleep(2.5)
    assert supervise(address) == b"launched" and outcome(server)[0] == 0
    return "recovered instance still served a supervisor 2.5 s later"


def live_instance_not_replaced(case):
    directory = case.directory()
    first = case.spawn("child-serve", directory)
    address = address_of(directory)
    inode = wait_listening(address)
    expect_refusal(case, directory, LOCK_MESSAGE)
    assert listening(address) == inode, "second instance disturbed the live endpoint"
    assert first.poll() is None
    assert supervise(address) == b"launched", "the live instance lost its one launch"
    assert outcome(first)[0] == 0
    return "second instance refused (instance lock); the first kept its endpoint and its one launch"


def live_unlocked_listener_not_replaced(case):
    directory = case.directory()
    legacy = case.spawn("child-listener", directory)
    address = address_of(directory)
    inode = wait_listening(address)
    expect_refusal(case, directory, LIVE_MESSAGE)
    assert listening(address) == inode, "a live listener without a lock was replaced"
    assert supervise(address) == b"legacy", "the listener lost its connection"
    assert outcome(legacy)[0] == 0
    return "instance without a lock left alone (kernel socket table)"


def concurrent_starts_over_stale(case):
    rounds, width = 3, 6
    for number in range(rounds):
        directory = case.directory()
        make_stale(case, directory)
        address = address_of(directory)
        go = time.time() + 1.0
        starters = [case.spawn("child-serve", directory, GO_AT=go) for _ in range(width)]
        time.sleep(max(0.0, go - time.time()) + 3.0)
        alive = [child for child in starters if child.poll() is None]
        if len(alive) != 1:
            results = [(child.returncode, error_event(outcome(child, timeout=2)[1])) for child in starters if child.poll() is not None]
            raise AssertionError("round %d: %d instances alive (want 1); exits: %s" % (number, len(alive), results[:2]))
        inode = wait_listening(address, timeout=2)
        assert listening(address) == inode, "a loser replaced the winner's endpoint"
        assert supervise(address) == b"launched"
        winner_code, winner_events, _ = outcome(alive[0])
        assert winner_code == 0 and [e["event"] for e in winner_events] == ["launched"]
        for child in starters:
            if child is alive[0]:
                continue
            code, events, _ = outcome(child, timeout=5)
            failure = error_event(events)
            assert code == 1 and failure is not None and all(e["event"] != "launched" for e in events), (code, events)
            if case.corrected:
                assert LOCK_MESSAGE in failure["message"], failure
    return "%d rounds of %d simultaneous starts over a stale endpoint: exactly one recovered, the rest refused" % (rounds, width)


def non_socket_leftovers(case):
    kinds = []
    for kind in ("file", "symlink", "directory"):
        directory = case.directory()
        address = address_of(directory)
        victim = os.path.join(directory, "victim")
        if kind == "file":
            with open(address, "wb") as handle:
                handle.write(b"precious")
        elif kind == "symlink":
            with open(victim, "wb") as handle:
                handle.write(b"precious")
            os.symlink(victim, address)
        else:
            os.mkdir(address)
        expect_refusal(case, directory, REFUSE_MESSAGE)
        if kind == "file":
            assert open(address, "rb").read() == b"precious"
        elif kind == "symlink":
            assert os.readlink(address) == victim and open(victim, "rb").read() == b"precious"
        else:
            assert os.path.isdir(address) and os.listdir(address) == []
        assert listening(address) is None
        kinds.append(kind)
        if kind == "directory":
            os.rmdir(address)
    return "refused and left untouched: " + ", ".join(kinds)


def rendezvous_timeout_rearms(case):
    if "RENDEZVOUS_SECONDS" not in vars(load(case.module_path)):
        return "SKIP: the module has no RENDEZVOUS_SECONDS"
    directory = case.directory()
    address = address_of(directory)
    first = case.spawn("child-serve", directory, RENDEZVOUS_SECONDS=1.5)
    wait_listening(address)
    code, events, _ = outcome(first, timeout=8)
    failure = error_event(events)
    assert code == 1 and failure is not None and failure["type"] in ("TimeoutError", "timeout"), (code, events)
    assert not os.path.exists(address) and os.listdir(directory) == [] and lock_is_free(directory)
    second = case.spawn("child-serve", directory)
    wait_listening(address)
    assert supervise(address) == b"launched" and outcome(second)[0] == 0
    return "expired rendezvous cleaned up and the next start armed again"


def sigterm_cleanup(case):
    directory = case.directory()
    server = case.spawn("child-serve", directory)
    address = address_of(directory)
    wait_listening(address)
    server.send_signal(signal.SIGTERM)
    code, _, _ = outcome(server, timeout=5)
    assert code == 1 and not os.path.exists(address) and os.listdir(directory) == [] and lock_is_free(directory)
    return "SIGTERM while waiting: exit 1, endpoint removed, lock released"


def lock_not_inherited(case):
    module = load(case.module_path)
    if not hasattr(module, "hold"):
        return "SKIP: the module has no instance lock"
    directory = case.directory()
    fd = module.hold(directory)
    try:
        assert not os.get_inheritable(fd), "lock descriptor is inheritable"
        try:
            module.hold(directory)
            raise AssertionError("second hold succeeded while the first was held")
        except RuntimeError as error:
            assert LOCK_MESSAGE in str(error)
    finally:
        os.close(fd)
    os.close(module.hold(directory))
    return "descriptor is close-on-exec, exclusive while held, free after close"


SCENARIOS = [
    ("normal-startup", normal_startup),
    ("delayed-supervisor", delayed_supervisor),
    ("stale-endpoint-recovery", stale_endpoint_recovery),
    ("stale-endpoint-delayed-supervisor", stale_endpoint_delayed_supervisor),
    ("live-instance-not-replaced", live_instance_not_replaced),
    ("live-unlocked-listener-not-replaced", live_unlocked_listener_not_replaced),
    ("concurrent-starts-over-stale", concurrent_starts_over_stale),
    ("non-socket-leftovers", non_socket_leftovers),
    ("rendezvous-timeout-rearms", rendezvous_timeout_rearms),
    ("sigterm-cleanup", sigterm_cleanup),
    ("lock-not-inherited", lock_not_inherited),
]


def run(module_path, only):
    report = []
    for name, scenario in SCENARIOS:
        if only and name != only:
            continue
        case = Case(module_path)
        try:
            detail = scenario(case)
            report.append({"name": name, "ok": True, "skipped": detail.startswith("SKIP"), "detail": detail})
        except BaseException as error:
            report.append({"name": name, "ok": False, "skipped": False, "detail": "%s: %s" % (type(error).__name__, error)})
        finally:
            case.cleanup()
    return {"module": module_path, "corrected": hasattr(load(module_path), "hold"), "scenarios": report}


def main(argv):
    if argv[1:2] == ["child-serve"]:
        return child_serve(argv[2], argv[3])
    if argv[1:2] == ["child-listener"]:
        return child_listener(argv[2])
    options = dict(zip(argv[1::2], argv[2::2]))
    if "--list" in argv:
        print(json.dumps([name for name, _ in SCENARIOS]))
        return 0
    if os.getuid() == 0:
        print(json.dumps({"error": "run as an unprivileged user: app-slot refuses the superuser"}))
        return 2
    print(json.dumps(run(os.path.abspath(options["--module"]), options.get("--only"))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
