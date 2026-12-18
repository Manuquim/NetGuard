"""Políticas temporales para TCP/UDP. Sin shell ni argumentos libres."""
import ipaddress
import re


EXEMPT = {"tcp": ("22", "8940", "8941"), "udp": ("41641",)}
TUNNEL = "tailscale0"
LOOPBACK = "lo"


def exempt(row):
    ports = EXEMPT.get(row["proto"], ())
    return row["interface"] in (LOOPBACK, TUNNEL) or any(
        row[key] in ports for key in ("lp", "rp")
    )


def compile_rule(rule, group=None, preview=False):
    if set(rule) != {"target", "direction", "port", "ip", "proto"}:
        raise ValueError
    target, direction, port, address, proto = (
        rule[k] for k in ("target", "direction", "port", "ip", "proto")
    )
    if direction not in ("input", "output") or proto not in ("tcp", "udp", "both"):
        raise ValueError
    incoming = direction == "input"
    if not all(type(v) is str for v in rule.values()):
        raise ValueError
    if not (address or port or group or re.fullmatch("docker:[a-f0-9]{64}", target)):
        raise ValueError
    parts = ["meta l4proto @lease", ('iifname' if incoming else 'oifname') + f' != "{LOOPBACK}"']
    if address:
        if "%" in address:
            raise ValueError
        ip = ipaddress.ip_address(address)
        parts.append(("ip" if ip.version == 4 else "ip6") +
                     (" saddr " if incoming else " daddr ") + str(ip))
    if port:
        if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise ValueError
        if not preview and any(str(int(port)) in ports for ports in EXEMPT.values()):
            raise ValueError
        parts.append(f"th dport {int(port)}")
    if group:
        if not re.fullmatch(r"system\.slice/[a-zA-Z0-9_@.-]+\.service", group):
            raise ValueError
        parts.append(f'socket cgroupv2 level 2 "{group}"')
    protocols = "tcp, udp" if proto == "both" else proto
    return f"""table inet ng_guard_v1 {{
 set lease {{ type inet_proto; flags timeout; timeout 5m; elements = {{ {protocols} }}; }}
 chain guard {{
  type filter hook {direction} priority 10; policy accept;
  {'iifname' if incoming else 'oifname'} "{TUNNEL}" return
  tcp sport {{ {", ".join(EXEMPT["tcp"][1:])} }} return
  tcp dport {{ {", ".join(EXEMPT["tcp"][1:])} }} return
  udp sport {EXEMPT["udp"][0]} return
  udp dport {EXEMPT["udp"][0]} return
  tcp sport {EXEMPT["tcp"][0]} return
  tcp dport {EXEMPT["tcp"][0]} return
  {' '.join(parts)} counter drop
 }}
}}
"""
