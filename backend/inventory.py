"""Read-only inventory adapters. No remote connections or commands from UI."""
import csv
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path


def family(name):
    key = name.lower()
    for prefix, label in (("tailscale","Tailscale"),("docker","Docker"),("br-","Docker"),
                          ("incus","Incus"),("hc","Puente HC"),("veth","Virtual"),
                          ("loopback","Local"),("lo","Local"),("vethernet","Virtual")):
        if key.startswith(prefix):
            return label
    return "LAN / otra"


def inventory(name):
    return dict(name=name, interfaces=[], docker=[], instances=[], networks=[],
                ufw=[], nft=[], published=[], warnings=[])


def linux(run):
    result = inventory(socket.gethostname())
    def read(label, *cmd):
        try:
            return run(*cmd).strip()
        except (OSError, ValueError, subprocess.SubprocessError):
            result["warnings"].append(label+" sin datos")
            return ""
    def records(label, *cmd):
        try:
            return json.loads(read(label,*cmd) or "[]")
        except ValueError:
            result["warnings"].append(label+" sin interpretar")
            return []
    for adapter in records("Interfaces","ip","-j","address","show"):
        name = adapter["ifname"]
        for item in adapter.get("addr_info",[]):
            result["interfaces"].append([name,family(name),item["local"],adapter["operstate"]])
    result["ufw"] = read("UFW","ufw","status","verbose").splitlines()
    result["nft"] = read("nftables","nft","-n","list","ruleset").splitlines()
    for line in read("Docker","docker","ps","--format","{{json .}}").splitlines():
        try:
            d = json.loads(line)
            result["docker"].append([d["Names"],d["Status"],d["Networks"]])
            for mapping in d["Ports"].split(", "):
                if "->" in mapping:
                    bound,inside=mapping.split("->",1)
                    addr,_,port=bound.rpartition(":")
                    result["published"].append([d["Names"],addr.strip("[]"),port,inside])
        except (ValueError, KeyError):
            result["warnings"].append("Docker incompleto")
    for d in records("Incus","incus","list","local:","--format=json"):
        addresses = [a["address"] for n,v in ((d.get("state") or {}).get("network") or {}).items()
                     if n!="lo" for a in v.get("addresses",[]) if a.get("scope")=="global"]
        result["instances"].append([d["name"],d.get("type","—"),d["status"],", ".join(addresses)])
    for n in records("Redes Incus","incus","network","list","local:","--format=json"):
        result["networks"].append(["Incus",n["name"],n["type"],n.get("status","—")])
    for line in read("Redes Docker","docker","network","ls","--format","{{.Name}} {{.Driver}} {{.Scope}}").splitlines():
        result["networks"].append(["Docker",*line.split()])
    return result


def example():
    info=inventory("Laboratorio · Debian")
    info.update(
        interfaces=[["enp2s0","LAN","192.0.2.33","UP"],["tailscale0","Tailscale","100.88.0.9","UP"],
                    ["docker0","Docker","172.17.0.1","UP"],["incusbr0","Incus","10.44.0.1","UP"],
                    ["lo","Local","127.0.0.1","UP"]],
        docker=[["api","Activo","backend"],["datos","Activo","backend"],["sandbox","Activo","lab"]],
        instances=[["archivos","container","RUNNING","10.44.0.2"]],
        networks=[["Incus","incusbr0","bridge","Created"],["Docker","backend","bridge","local"],["Docker","lab","bridge","local"]],
        ufw=["Status: active","Default: deny (incoming), allow (outgoing)",
             "192.0.2.29 21443/tcp on enp2s0 ALLOW IN 192.0.2.0/24",
             "Anywhere on tailscale0 ALLOW IN Anywhere"],
        nft=["table inet laboratorio {"," chain entrada {","  type filter hook input priority 0; policy drop;","  tcp dport 443 accept"," }","}"],
        published=[["api","127.0.0.1","3081","8000/tcp"],["sandbox",str(ipaddress.IPv4Address(0)),"4510-4559","4510-4559/tcp"],
                   ["sandbox","::","4566","4566/tcp"]])
    return info


_adapters = (0, [])


def windows():
    global _adapters
    if os.name!="nt":
        raise ValueError
    system=Path(os.environ["SystemRoot"])/"System32"
    def read(name,*args):
        return subprocess.run([str(system/name),*args],capture_output=True,check=True,
                              timeout=12,creationflags=subprocess.CREATE_NO_WINDOW).stdout
    info=inventory(socket.gethostname()+" · Windows")
    info["warnings"].append("Datos locales reales · El histórico guarda IP y procesos en este PC. Docker, Incus y reglas Linux se ilustran en Laboratorio.")
    ps="import-module NetTCPIP; [Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetIPAddress | Select-Object InterfaceAlias,IPAddress,AddressState | ConvertTo-Json -Compress"
    try:
        values=[] if time.monotonic() < _adapters[0] else json.loads(read("WindowsPowerShell/v1.0/powershell.exe","-NoProfile","-NonInteractive","-Command",ps))
        for obj in values if isinstance(values,list) else [values]:
            name=obj["InterfaceAlias"]
            info["interfaces"].append([name,family(name),obj["IPAddress"],"Local"])
        if values:
            _adapters=(time.monotonic()+30,info["interfaces"])
        else:
            info["interfaces"]=_adapters[1]
    except (OSError,ValueError,subprocess.SubprocessError):
        info["warnings"].append("Interfaces de Windows no disponibles")
    names={}
    try:
        names={r[1]:r[0] for r in csv.reader(read("tasklist.exe","/FO","CSV","/NH").decode("oem",errors="replace").splitlines()) if len(r)>1}
    except (OSError,subprocess.SubprocessError):
        info["warnings"].append("Procesos no disponibles")
    lines=[line.split() for line in read("netstat.exe","-ano").decode("oem",errors="replace").splitlines()]
    entries=[x for x in lines if len(x)>=4 and x[0] in ("TCP","UDP")]
    ports={x[1].rpartition(":")[2] for x in entries if x[0]=="TCP" and x[2].endswith(":0")}
    rows=[]
    for x in entries:
        proto,local,remote=x[:3]
        pid=x[-1]
        host,_,rp=remote.rpartition(":")
        lp=local.rpartition(":")[2]
        direction=("unknown" if proto=="UDP" else "listen" if rp=="0" else "input" if lp in ports else "output")
        rows.append(dict(app=names.get(pid,"—"),pid=pid,scope="Windows",target="host",proto=proto.lower(),
                         local=local,remote=remote,state=x[3] if proto=="TCP" else "UDP",
                         direction=direction,lp=lp,rp=rp,ip=host.strip("[]") if rp not in ("0","*") else ""))
    return dict(rows=rows[:2000],total=len(rows),warnings=[],targets={"host":"Windows"},enabled=False,active=None,inventory=info)


def annotate(data):
    info=data["inventory"]
    data["warnings"].extend(info["warnings"])
    adapters={addr:name for name,_,addr,_ in info["interfaces"]}
    for row in data["rows"]:
        local=row["local"].rpartition(":")[0].strip("[]").split("%")[0]
        row["interface"]=adapters.get(local,"Todas" if local in (str(ipaddress.IPv4Address(0)),"::","*") else "—")
        if row["target"].startswith("docker:"):
            row["interface"]="Docker · "+row["scope"]
        if local in ("127.0.0.1","::1") or row["app"].lower().startswith(("sshd","tailscale","netguard")) or (
                row["proto"]=="tcp" and {row["lp"],row["rp"]} & {"22","8940","8941"}) or (
                row["proto"]=="udp" and "41641" in (row["lp"],row["rp"])) or (
                row["interface"].lower().startswith(("lo","tailscale"))):
            row["protected"]=True
        else:
            row["protected"]=False
    alerts=[]
    for line in info["ufw"]:
        m=re.match(r"^(\S+) +(\d+(?::\d+)?/\w+) +on +(\S+) +ALLOW IN",line)
        if m and adapters:
            try:
                addr=str(ipaddress.ip_address(m[1]))
            except ValueError:
                continue
            if adapters.get(addr)!=m[3]:
                alerts.append(["Destino UFW no asignado",m[3],addr+" · "+m[2]])
    for name,addr,port,inside in info["published"]:
        if addr in ("::",str(ipaddress.IPv4Address(0)),""):
            alerts.append(["Todas las interfaces",name,addr+" · "+port+" → "+inside])
    data["alerts"]=alerts
    return data
