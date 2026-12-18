"""Desktop shortcut. Stores only the site URL."""
import os
from pathlib import Path
import plistlib
import re
import sys


def shortcut(host, home, platform):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}[.][a-z]{2,63}",host):
        raise ValueError("Nombre DNS inválido")
    url="https://"+host+"/"
    if platform=="win32":
        folder=home/"Microsoft/Windows/Start Menu/Programs"
        path=folder/"NetGuard.url"
        content=("[InternetShortcut]\r\nURL="+url+"\r\n").encode()
    elif platform=="darwin":
        path=home/"Desktop/NetGuard.webloc"
        content=plistlib.dumps({"URL":url})
    else:
        path=home/".local/share/applications/netguard.desktop"
        content=("[Desktop Entry]\nType=Application\nName=NetGuard\nExec=xdg-open "+url+"\n").encode()
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as file:
        file.write(content)
    return path


if __name__=="__main__":
    home=Path(os.environ["APPDATA"]) if sys.platform=="win32" else Path.home()
    print(shortcut(input("DNS del panel HTTPS: ").strip().lower(),home,sys.platform))
