"""Only check the public release metadata. No executable downloads."""
import http.client
import json
from pathlib import Path
import re
import time


def version(tag):
    match = re.fullmatch(r"v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})", tag)
    if not match:
        raise ValueError("Versión no reconocida")
    return tuple(map(int,match.groups()))


def check():
    conn=http.client.HTTPSConnection("api.github.com",timeout=10)
    try:
        conn.request("GET","/repos/Manuquim/NetGuard/releases/latest",
                     headers={"User-Agent":"NetGuard-release-check"})
        response=conn.getresponse()
        if response.status!=200:
            raise OSError("GitHub no ofrece una versión estable verificable")
        data=response.read(262145)
        if len(data)>262144:
            raise ValueError
        tag=json.loads(data)["tag_name"]
        return dict(tag=tag,available=version(tag)>=(0,6,0),checked=int(time.time()))
    finally:
        conn.close()


if __name__=="__main__":
    result=check()
    file=Path("/var/lib/netguard/update.json")
    tmp=file.with_suffix(".tmp")
    tmp.write_text(json.dumps(result),encoding="utf-8")
    tmp.replace(file)
