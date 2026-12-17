"""Closed catalogue for local system utilities. No user-supplied command strings."""
import json
import os
import re
import subprocess  # nosec B404
from pathlib import Path

from policy import compile_rule

ToolError = subprocess.SubprocessError
CommandFailed = subprocess.CalledProcessError

DOCKER_FIELDS = "{{.Id}} {{.Name}} {{.State.Pid}} {{.HostConfig.NetworkMode}}"
SOCKETS = ("ss", "-Hantup", "--cgroup")
RULESET = ("nft", "-j", "-a", "list", "ruleset")
READS = frozenset({
    RULESET,
    SOCKETS,
    ("ip", "-j", "address", "show"),
    ("ufw", "status", "verbose"),
    ("nft", "-n", "list", "ruleset"),
    ("docker", "ps", "--no-trunc", "-q"),
    ("docker", "ps", "--format", "{{json .}}"),
    ("docker", "network", "ls", "--format", "{{.Name}} {{.Driver}} {{.Scope}}"),
    ("incus", "list", "local:", "--format=json"),
    ("incus", "network", "list", "local:", "--format=json"),
})
CHECK = ("nft", "-c", "-f", "-")
APPLY = ("nft", "-f", "-")
SYSTEM_PATHS = (Path("/usr/sbin"), Path("/usr/bin"))


def _binary(name):
    for directory in SYSTEM_PATHS:
        path = directory / name
        if not path.is_file():
            continue
        resolved = path.resolve(strict=True)
        meta = resolved.stat()
        if resolved.parent not in SYSTEM_PATHS or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise PermissionError("Untrusted system executable")
        return str(resolved)
    raise FileNotFoundError(name)


def _inspect(cmd):
    if len(cmd) < 5 or cmd[:3] != ("docker", "inspect", "-f"):
        return False
    if cmd[3] != DOCKER_FIELDS and not (cmd[3] == "{{.State.Pid}}" and len(cmd) == 5):
        return False
    return all(re.fullmatch("[0-9a-f]{64}", cid) for cid in cmd[4:])


def owned_handle(snapshot, owner):
    entries = json.loads(snapshot)["nftables"]
    tables = [e["table"] for e in entries if "table" in e
              and e["table"]["family"] == "inet" and e["table"]["name"] == "ng_guard_v1"]
    if not tables:
        return None
    if not owner or not any("chain" in e and e["chain"]["family"] == "inet"
                            and e["chain"]["table"] == "ng_guard_v1"
                            and e["chain"]["name"] == owner for e in entries):
        raise ValueError("Cannot verify table ownership")
    handle = tables[0]["handle"]
    if type(handle) is not int or handle <= 0:
        raise ValueError("Invalid table handle")
    return handle


def run(*cmd, fd=None, policy=None, owner=None, handle=None):
    if os.name != "posix" or not all(type(arg) is str for arg in cmd):
        raise ValueError("Invalid system command")
    data = None
    if owner is not None and (cmd not in (CHECK, APPLY) or type(owner) is not str
                              or not re.fullmatch(r"ng_[a-f0-9]{32}", owner)):
        raise ValueError("Invalid owner")
    if handle is not None:
        if (cmd != APPLY or owner is None or policy is not None
                or type(handle) is not int or not 0 < handle < 2**64):
            raise ValueError("Invalid table handle")
        if owned_handle(run(*RULESET, fd=fd), owner) != handle:
            raise ValueError("Table changed")
        data = f"delete table inet handle {handle}\n"
    elif cmd in (CHECK, APPLY):
        if os.getenv("NG_ENFORCE") != "1" or not policy:
            raise ValueError("Control disabled or policy missing")
        rule, group = policy
        data = "create table inet ng_guard_v1\n" + compile_rule(rule, group)
        if owner:
            data += f"add chain inet ng_guard_v1 {owner}\n"
    elif policy is not None or (cmd not in READS and not _inspect(cmd)):
        raise ValueError("Unknown operation")
    if fd is not None:
        if type(fd) is not int or fd < 3 or cmd not in (SOCKETS, CHECK, APPLY, RULESET):
            raise ValueError("Invalid network descriptor")
        if not re.fullmatch(r"net:\[\d+\]", os.readlink(f"/proc/self/fd/{fd}")):
            raise ValueError("Not a network namespace")
    args = [_binary(cmd[0]), *cmd[1:]]
    if fd is not None:
        args = [_binary("nsenter"), f"--net=/proc/self/fd/{fd}", "--", *args]
    env = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"}
    if cmd[0] == "incus":
        env["INCUS_CONF"] = "/run/netguard/incus"
    return _execute(args, env, "/", data, fd).decode("utf-8", errors="replace")


def _system_directory():
    import ctypes
    buf = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise OSError("System directory unavailable")
    return Path(buf.value)


def read_windows(operation):
    if os.name != "nt" or operation not in ("processes", "sockets", "interfaces"):
        raise ValueError("Unknown Windows operation")
    system = _system_directory()
    powershell = system / "WindowsPowerShell" / "v1.0"
    env = {"SystemRoot": str(system.parent), "WINDIR": str(system.parent),
           "PATH": str(system), "PSModulePath": str(powershell / "Modules")}
    commands = {
        "processes": [system / "tasklist.exe", "/FO", "CSV", "/NH"],
        "sockets": [system / "netstat.exe", "-ano"],
        "interfaces": [
            powershell / "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            r"Import-Module ($PSHOME + '\Modules\NetTCPIP\NetTCPIP.psd1') -ErrorAction Stop; "
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "Get-NetIPAddress -ErrorAction Stop | Select-Object InterfaceAlias,IPAddress,AddressState | ConvertTo-Json -Compress",
        ],
    }
    return _execute(commands[operation], env, system)


def apple_battery():
    return _execute(["/usr/sbin/ioreg", "-a", "-r", "-c", "AppleSmartBattery", "-d", "1"],
                    {"LC_ALL":"C"}, "/", timeout=2)


def _execute(args, env, cwd, data=None, fd=None, timeout=None):
    # Only closed command builders supply argv. Reviewed in tests/test_system_tools.py.
    if not Path(args[0]).is_absolute():
        raise ValueError("Absolute executable required")
    return subprocess.run(  # nosec B603
        args, shell=False, env=env, cwd=cwd, check=True, capture_output=True,
        close_fds=True, pass_fds=() if fd is None else (fd,),
        stdin=subprocess.DEVNULL if data is None else None,
        input=data.encode("utf-8") if data is not None else None,
        timeout=timeout or (12 if os.name == "nt" else 5),
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    ).stdout


def probe_route():
    """Only the locally configured Tailscale IPv4 peer, never a request parameter."""
    import ipaddress
    peer = ipaddress.IPv4Address(os.environ["NG_TS_PEER"])
    if peer not in ipaddress.IPv4Network("100.64.0.0/10"):
        raise ValueError
    args = [_binary("tailscale"), "ping", "--c=1", "--timeout=3s", str(peer)]
    raw = _execute(args, {"PATH":"/usr/bin","LC_ALL":"C"}, "/").decode("utf8")
    return parse_route(raw)


def parse_route(raw):
    match = re.search(r" via (DERP[(][a-zA-Z0-9-]+[)]|[0-9a-fA-F.:\[\]]+:\d+) in (\d+(?:[.]\d+)?)(ms|µs|us|s)\s*$", raw)
    if not match:
        raise ValueError
    via, value, unit = match.groups()
    ms = float(value) * {"ms":1,"µs":.001,"us":.001,"s":1000}[unit]
    if not 0 <= ms <= 5000:
        raise ValueError
    return dict(route=via if via.startswith("DERP") else "Directa", ms=round(ms,3))
