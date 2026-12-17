"""Local estimates on an existing socket sample. No system writes."""
from ipaddress import ip_address
from policy import compile_rule


def preview(data,rule):
    key=rule["target"]
    if key not in data["targets"]:
        raise ValueError
    group="system.slice/"+key[5:] if key.startswith("unit:") else None
    compile_rule(rule,group,preview=True)
    matches=[]
    for r in data["rows"]:
        if key=="host":
            if r["target"].startswith("docker:"):
                continue
        elif key!=r["target"]:
            continue
        if rule["proto"] not in ("both",r["proto"]):
            continue
        if rule["ip"] and (not r["ip"] or ip_address(r["ip"])!=ip_address(rule["ip"])):
            continue
        port=r["lp"] if rule["direction"]=="input" else r["rp"]
        if rule["port"] and str(int(rule["port"]))!=port:
            continue
        if rule["direction"]=="output" and r["direction"]=="listen":
            continue
        matches.append([r["app"],r["local"],r["remote"],"Protegido" if r["protected"] else
                        "Revisar gestión" if r.get("management") else
                        "Posible" if r["direction"] in ("unknown","listen") else "Coincide"])
    return dict(matches=matches,management=sum(x[-1]=="Revisar gestión" for x in matches),protected=sum(x[-1]=="Protegido" for x in matches),
                total=len(matches),partial=data["total"]>len(data["rows"]))
