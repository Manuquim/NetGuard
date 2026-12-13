from backend.policy import compile_rule
import subprocess as sp
import os
if os.readlink("/proc/self/ns/net")==os.environ["ORIGINAL_NET"]: raise RuntimeError
for direction in ["input","output"]:
    for group in [os.getenv("TEST_SERVICE")]:
        rule=dict(direction=direction, proto="both", target="host", ip="192.0.2.1", port="443")
        script="create table inet ng_guard_v1\n"+compile_rule(rule,group)
        sp.run(["nft","-f","-"],input=script,text=True,check=True)
        sp.run(["nft","delete","table","inet","ng_guard_v1"],check=True)
        print(direction,group,"OK")
