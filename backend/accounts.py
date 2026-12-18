"""Local provisioning and per-server authorizations for the central panel."""
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import closing

from access import derive, make_record

READ = frozenset(("energy", "state", "preview", "detail"))
WRITE = frozenset(("apply", "confirm", "clear", "route"))
ROLES = {"lectura": READ, "operador": READ | WRITE}
NAME = re.compile(r"[a-zA-Z0-9._-]{1,48}")


def totp(key, step):
    mac = hmac.digest(base64.b32decode(key), step.to_bytes(8, "big"), "sha1")
    offset = mac[-1] & 15
    number = int.from_bytes(mac[offset:offset+4], "big") & 0x7fffffff
    return f"{number % 1000000:06d}"


def fingerprint(token):
    return hashlib.sha256(token.encode()).digest()


class Accounts:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.failures = {}
        self.sessions = {}
        self.dummy = make_record("dummy", secrets.token_hex(24))
        with closing(sqlite3.connect(path)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS accounts
              (name TEXT PRIMARY KEY, credential TEXT, otp TEXT, rights TEXT,
               version TEXT, last_step INTEGER)""")

    def add(self, user, password, rights):
        if not rights or not all(NAME.fullmatch(k) and v in ROLES for k,v in rights.items()):
            raise ValueError("Permisos no válidos")
        record = make_record(user, password)
        key = base64.b32encode(secrets.token_bytes(20)).decode()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO accounts VALUES (?,?,?,?,?,-1)",
                       (user, json.dumps(record), key, json.dumps(rights), secrets.token_hex(16)))
        return key

    def permissions(self, user, rights):
        if not rights or not all(NAME.fullmatch(k) and v in ROLES for k,v in rights.items()):
            raise ValueError("Permisos no válidos")
        with closing(sqlite3.connect(self.path)) as db, db:
            if not db.execute("UPDATE accounts SET rights=?, version=? WHERE name=?",
                              (json.dumps(rights), secrets.token_hex(16), user)).rowcount:
                raise ValueError("Usuario desconocido")

    def revoke(self, user):
        with closing(sqlite3.connect(self.path)) as db, db:
            if not db.execute("DELETE FROM accounts WHERE name=?", (user,)).rowcount:
                raise ValueError("Usuario desconocido")

    def factor(self,name,value):
        return value

    def failed_login(self,db,user):
        pass

    def prune(self, now):
        for k, (_, _, _, start, last) in list(self.sessions.items()):
            if now - start >= 28800 or now - last >= 900:
                del self.sessions[k]

    def login(self, req, peer, servers, *, limiter=None):
        user, password, code = (req.get(k) for k in ("user","password","otp"))
        if not all(isinstance(v,str) for v in (user,password,code)) or len(password)>128:
            raise ValueError
        with self.lock, closing(sqlite3.connect(self.path)) as db, db:
            now = time.monotonic()
            self.prune(now)
            bucket = limiter or peer
            if len(self.failures)>=2048:
                self.failures = {k:v for k,v in self.failures.items() if v and now-v[-1]<300}
                if bucket not in self.failures and len(self.failures)>=2048:
                    return 429,{"error":"Límite temporal de acceso"}
            failures = self.failures[bucket] = [t for t in self.failures.get(bucket,[]) if now-t<300]
            if len(failures)>=5:
                return 429, {"error":"Demasiados intentos. Espera cinco minutos."}
            row = db.execute("SELECT credential,otp,rights,version,last_step FROM accounts WHERE name=?",(user,)).fetchone()
            record = json.loads(row[0]) if row else self.dummy
            digest = derive(password, bytes.fromhex(record["salt"]))
            valid = hmac.compare_digest(digest.hex(),record["digest"])
            step = int(time.time())//30
            matched = -1
            factor=self.factor(user,row[1]) if row else None
            optional = bool(row and factor=="" and getattr(self,"optional",False) and
                            db.execute("SELECT 1 FROM profiles WHERE name=? AND role='user'", (user,)).fetchone())
            if optional:
                matched = max(step, row[4]+1)
            elif row and re.fullmatch("[0-9]{6}",code):
                if hmac.compare_digest(totp(factor,step),code):
                    matched = step
            rights = {k:v for k,v in json.loads(row[2]).items() if k in servers} if row else {}
            if not valid or not rights or matched<0 or not db.execute(
                    "UPDATE accounts SET last_step=? WHERE name=? AND version=? AND last_step<?",
                    (matched,user,row[3],matched)).rowcount:
                if row:
                    self.failed_login(db,user)
                failures.append(now)
                return 401, {"error":"Credenciales o código no válidos."}
            failures.clear()
            token = secrets.token_urlsafe(32)
            self.sessions[fingerprint(token)] = (user,row[3],peer,now,now)
            return 200, dict(session=token, servers=rights, user=user)

    def authorize(self, header, peer, op, source):
        if not header.startswith("Bearer "):
            return 401,None
        key = fingerprint(header[7:])
        with self.lock, closing(sqlite3.connect(self.path)) as db:
            now = time.monotonic()
            self.prune(now)
            session = self.sessions.get(key)
            if not session or session[2]!=peer:
                return 401,None
            user,version,_,start,_ = session
            row = db.execute("SELECT rights FROM accounts WHERE name=? AND version=?",(user,version)).fetchone()
            if not row or op=="logout":
                del self.sessions[key]
                return (200,(user,None)) if row else (401,None)
            role = json.loads(row[0]).get(source)
            if op!="activity" and op not in ROLES.get(role,()):
                return 403,None
            if op not in ("state","energy"):
                self.sessions[key] = (user,version,peer,start,now)
            return 200,(user,role)


if __name__=="__main__":
    if not sys.stdin.isatty() or not sys.stdout.isatty() or len(sys.argv)<4:
        raise SystemExit("Terminal requerida. accounts.py DB add USUARIO nodo=lectura ... | DB revoke USUARIO")
    os.umask(0o077)
    _,path,operation,name,*args = sys.argv
    accounts = Accounts(path)
    if operation=="revoke" and not args:
        accounts.revoke(name)
    elif operation in ("add","permissions") and args:
        permissions = dict(a.split("=",1) for a in args)
        if len(permissions)!=len(args):
            raise SystemExit("Nodo duplicado")
        if operation=="permissions":
            accounts.permissions(name,permissions)
            sys.exit(0)
        password = getpass.getpass("Contraseña exclusiva de 15 a 128 caracteres: ")
        if password!=getpass.getpass("Repetir contraseña: "):
            raise SystemExit("No coincide")
        secret = accounts.add(name,password,permissions)
        print("Registra esta clave en el autenticador (TOTP SHA1, 6 dígitos, 30 s). No compartas la pantalla.")
        print(secret)
    else:
        raise SystemExit("Operación inválida")
