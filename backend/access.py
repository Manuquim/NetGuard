"""Single administrator. No shared credentials between live and demo."""
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

LIVE_FILE = Path("/etc/netguard/admin.json")


def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def make_record(user, password):
    if not re.fullmatch(r"[a-zA-Z0-9._-]{3,48}", user) or not 15 <= len(password) <= 128 or not password.strip():
        raise ValueError("Usuario de 3 a 48 caracteres y contraseña de 15 a 128.")
    salt = secrets.token_bytes(16)
    return dict(user=user, salt=salt.hex(), digest=derive(password, salt).hex())


def create(path, user, password):
    record = make_record(user, password)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as out:
        json.dump(record, out)
    return record


class Access:
    def __init__(self, path, demo):
        self.lock = threading.Lock()
        self.path = path
        self.record = None if demo and not path.exists() else json.loads(path.read_text())
        self.session = None
        self.failures = []

    def login(self, req):
        with self.lock:
            now = time.monotonic()
            self.failures = [t for t in self.failures if now-t < 60]
            if len(self.failures) >= 5:
                return 429, {"error":"Demasiados intentos. Espera un minuto."}
            user, password = req["user"], req["password"]
            if req["op"] == "setup":
                if self.record is not None:
                    return 403, {"error":"El alta está cerrada."}
                self.record = create(self.path, user, password)
                return 200, {"created":True}
            if not self.record:
                return 403, {"error":"Falta crear la cuenta."}
            digest = derive(password, bytes.fromhex(self.record["salt"]))
            if not hmac.compare_digest(digest.hex(), self.record["digest"]) or user != self.record["user"]:
                self.failures.append(now)
                return 401, {"error":"Usuario o contraseña incorrectos."}
            self.failures.clear()
            self.session = secrets.token_urlsafe(32)
            self.created = self.last = now
            return 200, {"session":self.session}

    def authorized(self, header, op):
        with self.lock:
            now = time.monotonic()
            if not self.session or not hmac.compare_digest(header.encode(), ("Bearer "+self.session).encode()):
                return False
            if now-self.last >= 900 or now-self.created >= 28800:
                self.session = None
                return False
            if op == "logout":
                self.session = None
            elif op not in ("state","detail"):
                self.last = now
            return True


def enroll(path):
    user = input("Usuario administrador de NetGuard: ").strip()
    password = getpass.getpass("Contraseña propia de NetGuard (15–128 caracteres): ")
    if password != getpass.getpass("Repetir contraseña: "):
        raise SystemExit("Las contraseñas no coinciden.")
    if path is None:
        return make_record(user, password)
    return create(path, user, password)


if __name__ == "__main__":
    import sys
    from contextlib import redirect_stdout
    if not sys.stdin.isatty() or not sys.platform.startswith("linux"):
        raise SystemExit("Se requiere una terminal de Linux.")
    if sys.argv[1:] == ["--prepare"] and not sys.stdout.isatty():
        with redirect_stdout(sys.stderr):
            record = enroll(None)
        json.dump(record, sys.stdout)
    elif len(sys.argv) == 1:
        enroll(LIVE_FILE)
    else:
        raise SystemExit("Invocación incorrecta.")
