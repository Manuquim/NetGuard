"""Políticas temporales para TCP/UDP. Sin shell ni argumentos libres."""
import ipaddress
import re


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
    parts = ["meta l4proto @lease", ('iifname' if incoming else 'oifname') + ' != "lo"']
    if address:
        if "%" in address:
            raise ValueError
        ip = ipaddress.ip_address(address)
        parts.append(("ip" if ip.version == 4 else "ip6") +
                     (" saddr " if incoming else " daddr ") + str(ip))
    if port:
        if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise ValueError
        if not preview and int(port) in (22,8940,8941,41641):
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
  {'iifname' if incoming else 'oifname'} "tailscale0" return
  tcp sport {{ 8940, 8941 }} return
  tcp dport {{ 8940, 8941 }} return
  udp sport 41641 return
  udp dport 41641 return
  tcp sport 22 return
  tcp dport 22 return
  {' '.join(parts)} counter drop
 }}
}}
"""
