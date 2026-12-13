"""Agente local de Linux. Ejecutar mediante systemd."""
import json
from inventory import linux
import os
import re
import socket
import subprocess
import time
from pathlib import Path
from policy import compile_rule

SOCK = "/run/netguard/control"
active = None
targets = {}
table = "inet ng_guard_v1"


def run(*args, fd=None, data=None):
    cmd = ["nsenter", f"--net=/proc/self/fd/{fd}", "--"] if fd is not None else []
    return subprocess.run(cmd + list(args), input=data, capture_output=True, text=True,
                          timeout=5, check=True, pass_fds=() if fd is None else (fd,),
                          env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"}).stdout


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
            fmt = "{{.Id}} {{.Name}} {{.State.Pid}} {{.HostConfig.NetworkMode}}"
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
    except (OSError, ValueError, subprocess.SubprocessError):
        warnings.append("Docker no disponible o lectura incompleta.")
    targets = opts
    return dict(inventory=linux(run),rows=rows[:2000], total=len(rows), warnings=warnings,
                targets={k:v[0] for k,v in opts.items()})


def clear():
    global active
    if active:
        fd = active["fd"]
        run("nft","delete","table","inet","ng_guard_v1",fd=fd)
        if fd is not None:
            os.close(fd)
        active = None
        print("Regla retirada", flush=True)


def apply(rule):
    global active
    if active or os.getenv("NG_ENFORCE")!="1":
        raise ValueError
    label, group, ns = targets[rule["target"]]
    script = "create table "+table+"\n"+compile_rule(rule,group)
    fd = namespace(ns[0]) if ns else None
    try:
        if ns and os.fstat(fd).st_ino != ns[1]:
            raise ValueError
        run("nft","-c","-f","-",data=script,fd=fd)
        run("nft","-f","-",data=script,fd=fd)
    except Exception:
        if fd is not None:
            os.close(fd)
        raise
    active = dict(fd=fd, until=time.monotonic()+300, label=label, rule=rule)
    print("Regla temporal", label, rule["direction"], flush=True)


def handle(req):
    op = req["op"]
    if op=="clear":
        clear()
    elif op=="apply":
        apply(req["rule"])
    elif op!="state":
        raise ValueError
    result = observe() if op=="state" else {}
    result.update(enabled=os.getenv("NG_ENFORCE")=="1", active=None)
    if active:
        result["active"] = dict(label=active["label"],rule=active["rule"],
                                seconds=max(0,int(active["until"]-time.monotonic())))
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
            if active and active["until"]<=time.monotonic():
                try:
                    clear()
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
                        if isinstance(exc, subprocess.CalledProcessError) and "socket cgroupv2" in (exc.stderr or ""):
                            msg = "El kernel no reconoce el servicio o socket cgroupv2. No se amplió la regla."
                        conn.sendall(json.dumps({"error":msg}).encode())
                    except OSError:
                        pass


if __name__=="__main__":
    serve()
