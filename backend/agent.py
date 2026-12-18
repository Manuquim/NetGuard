"""Agente local de Linux. Ejecutar mediante systemd."""
import json
from inventory import linux
import os
import re
import secrets
import socket
from system_tools import owned_handle, RULESET, CommandFailed, DOCKER_FIELDS, ToolError, run
import time
from pathlib import Path
from policy import compile_rule

SOCK = "/run/netguard/control"
LEASE = Path(SOCK).with_name("lease.json")
active = None
targets = {}


def endpoint(value):
    host, _, port = value.rpartition(":")
    return host.strip("[]"), port


def sockets(fd, scope, label, options):
    lines = run("ss", "-Hantup", "--cgroup", fd=fd).splitlines()
    parsed = [line.split(None, 6) for line in lines]
    listeners = {(a[0], a[4].rpartition(":")[2]) for a in parsed if len(a)>5 and a[1]=="LISTEN"}
    for a in parsed:
        if len(a)<6:
            continue
        proto, state, _, _, local, remote = a[:6]
        extra = a[6] if len(a)>6 else ""
        name = re.search(r'users:\(\("([^"]+)"', extra)
        unit = re.search(r'cgroup:/(system\.slice/([\w@.-]+\.service))(?=\s|$)', extra, re.ASCII)
        pid = re.search(r"pid=(\d+)", extra)
        key = scope
        if unit and scope=="host" and not unit[2].startswith(("ssh", "netguard", "systemd-", "tailscale")):
            key = "unit:"+unit[2]
            options[key] = (unit[2], unit[1], None)
        address, port = endpoint(remote)
        lp = endpoint(local)[1]
        direction = ("listen" if state=="LISTEN" else "unknown" if proto=="udp"
                     else "input" if (proto, lp) in listeners or state=="SYN-RECV" else "output")
        yield dict(pid=pid[1] if pid else "—", service=unit[2] if unit else "—", app=name[1] if name else "—", target=key, scope=label, proto=proto,
                   local=local, remote=remote, state=state, direction=direction,
                   ip=address.split("%")[0] if port!="*" else "", lp=lp, rp=port)


def namespace(pid):
    return os.open(f"/proc/{int(pid)}/ns/net", os.O_RDONLY)


def observe():
    global targets
    opts = {"host": ("Linux", None, None)}
    rows = list(sockets(None, "host", "Linux", opts))
    warnings = []
    try:
        ids = run("docker", "ps", "--no-trunc", "-q").split()
        if ids:
            fmt = DOCKER_FIELDS
            records = run("docker", "inspect", "-f", fmt, *ids).splitlines()
            for record in records:
                cid, name, pid, mode = record.split()
                if mode=="host" or mode.startswith("container:"):
                    warnings.append(name+" comparte red y no admite bloqueo individual.")
                    continue
                fd = namespace(pid)
                try:
                    inode = os.fstat(fd).st_ino
                    if inode == os.stat("/proc/self/ns/net").st_ino or run("docker","inspect","-f","{{.State.Pid}}",cid).strip()!=pid:
                        continue
                    key = "docker:"+cid
                    opts[key] = ("Docker "+name, None, (pid,inode))
                    rows.extend(sockets(fd,key,name,opts))
                finally:
                    os.close(fd)
    except (OSError, ValueError, ToolError):
        warnings.append("Docker no disponible o lectura incompleta.")
    targets = opts
    return dict(inventory=linux(run),rows=rows[:2000], total=len(rows), warnings=warnings,
                targets={k:v[0] for k,v in opts.items()})


class NamespaceUnavailable(ValueError):
    pass


def _restore():
    global active
    if active is not None:
        return
    try:
        record = json.loads(LEASE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return
    if not re.fullmatch(r"ng_[a-f0-9]{32}", record["owner"]):
        raise ValueError("Invalid lease")
    ns = record["ns"]
    fd = None
    if ns:
        try:
            fd = namespace(ns[0])
            if os.fstat(fd).st_ino != ns[1]:
                raise NamespaceUnavailable
        except (FileNotFoundError, ProcessLookupError, NamespaceUnavailable):
            if fd is not None:
                os.close(fd)
            # Never operate on a reused PID. Keep the last unresolved record
            # after the kernel timeout plus the nft execution margin.
            if time.monotonic() <= record["until"] + 10:
                raise NamespaceUnavailable from None
            LEASE.replace(LEASE.with_suffix(".unresolved"))
            return
        except Exception:
            if fd is not None:
                os.close(fd)
            raise
    active = dict(record, fd=fd)


def reconcile(remove=False):
    global active
    _restore()
    if not active:
        if remove:
            owned_handle(run(*RULESET), None)
        return
    fd = active["fd"]
    handle = owned_handle(run(*RULESET, fd=fd), active["owner"])
    if handle is not None:
        if not remove and deadline(active) > time.monotonic():
            return
        # The kernel handle prevents deleting a replacement with the same name.
        run("nft", "-f", "-", handle=handle, owner=active["owner"], fd=fd)
    LEASE.unlink(missing_ok=True)
    if fd is not None:
        os.close(fd)
    active = None
    print("Regla retirada", flush=True)


def clear():
    reconcile(remove=True)


def deadline(record):
    return min(record["until"], record.get("confirmBy", record["until"]))


def confirm_trial(ticket):
    reconcile()
    if not active or not ticket or ticket != active.get("trial") or deadline(active) <= time.monotonic():
        raise ValueError
    record = {k:v for k,v in active.items() if k not in ("fd","trial","confirmBy")}
    pending = LEASE.with_suffix(".pending")
    pending.write_text(json.dumps(record), encoding="utf-8")
    pending.replace(LEASE)
    active.update(record)
    del active["trial"], active["confirmBy"]


def apply(rule, trial=False):
    global active
    reconcile()
    if active or os.getenv("NG_ENFORCE")!="1":
        raise ValueError
    label, group, ns = targets[rule["target"]]
    compile_rule(rule,group)  # Reject invalid filters before opening the namespace.
    fd = namespace(ns[0]) if ns else None
    try:
        if ns and os.fstat(fd).st_ino != ns[1]:
            raise ValueError
        owner = "ng_" + secrets.token_hex(16)
        run("nft","-c","-f","-",policy=(rule,group),fd=fd,owner=owner)
        record = dict(until=time.monotonic()+300, label=label, rule=rule, ns=ns, owner=owner)
        if trial:
            record.update(trial=secrets.token_hex(16), confirmBy=record["until"]-240)
        # Persist intent before nft commits so an interrupted call is recoverable.
        pending = LEASE.with_suffix(".pending")
        pending.write_text(json.dumps(record), encoding="utf-8")
        pending.replace(LEASE)
        run("nft","-f","-",policy=(rule,group),fd=fd,owner=owner)
    except Exception:
        if fd is not None:
            os.close(fd)
        raise
    active = dict(record, fd=fd)
    print("Regla temporal", label, rule["direction"], flush=True)


def handle(req):
    op = req["op"]
    if op=="clear":
        clear()
    elif op=="apply":
        apply(req["rule"], req.get("guard") is True)
    elif op=="confirm":
        confirm_trial(req["ticket"])
    elif op!="state":
        raise ValueError
    unavailable = False
    result = {}
    if op == "state":
        try:
            reconcile()
        except NamespaceUnavailable:
            unavailable = True
        result = observe()
        if unavailable:
            result["warnings"].append("Red Docker perdida. Regla pendiente de caducidad, control suspendido.")
        if LEASE.with_suffix(".unresolved").exists():
            result["warnings"].append("Red Docker perdida. Plazo agotado, retirada sin verificar. Revisar el agente.")
    result.update(enabled=not unavailable and os.getenv("NG_ENFORCE")=="1", active=None)
    if active:
        result["active"] = dict(label=active["label"],rule=active["rule"],
                                trial=active.get("trial"), seconds=max(0,int(deadline(active)-time.monotonic())))
    return result


def serve():
    Path(SOCK).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(SOCK)
        # Linux exige escritura para conectar. Solo root y el grupo del panel.
        os.chmod(SOCK,0o620)  # nosec B103
        server.listen(5)
        server.settimeout(1)
        while True:
            if not active or deadline(active)<=time.monotonic():
                try:
                    reconcile()
                except Exception:
                    print("Revisar tabla caducada",flush=True)
            try:
                conn,_ = server.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(3)
                try:
                    request = json.loads(conn.makefile("rb").readline(4096))
                    conn.sendall(json.dumps(handle(request)).encode())
                except Exception as exc:
                    print(type(exc).__name__,flush=True)
                    try:
                        msg = "Operación rechazada. Revise permisos, ámbito y registro del agente."
                        if isinstance(exc, CommandFailed) and b"socket cgroupv2" in (exc.stderr or b""):
                            msg = "El kernel no reconoce el servicio o socket cgroupv2. No se amplió la regla."
                        conn.sendall(json.dumps({"error":msg}).encode())
                    except OSError:
                        pass


if __name__=="__main__":
    serve()
