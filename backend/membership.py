"""Managed accounts. Only the local installer can establish or recover the founder."""
import base64
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from contextlib import closing

from identity_security import IdentityControls, Vault, notify, password_record, blocklist
from accounts import Accounts, fingerprint, totp, NAME

MODULES = {"energy", "history", "audit", "route", "firewall", "certificates"}
ADMIN = ("founder", "admin")


def validate(grants, nodes):
    if not isinstance(grants, dict) or not grants or not grants.keys() <= set(nodes):
        raise ValueError
    for items in grants.values():
        if not isinstance(items, list) or not set(items) <= MODULES:
            raise ValueError
    return {n: "operador" if "firewall" in items or "route" in items else "lectura"
            for n, items in grants.items()}


def codes(db):
    values = [secrets.token_urlsafe(24) for _ in range(8)]
    db.execute("DELETE FROM recovery")
    db.executemany("INSERT INTO recovery VALUES (?)", [(fingerprint(v),) for v in values])
    return values


def insert(db, name, password, key, role, grants, nodes, vault, step):
    rights = validate(grants, nodes)
    record = password_record(name, password)
    if key and int(time.time())//30!=step:
        raise ValueError("Código caducado")
    db.execute("INSERT INTO accounts VALUES (?,?,?,?,?,?)",
               (name, json.dumps(record), vault.seal(name,key), json.dumps(rights), secrets.token_hex(16),step))
    db.execute("INSERT INTO profiles VALUES (?,?,?)", (name, role, json.dumps(grants)))


class Members(IdentityControls, Accounts):
    optional = True

    def __init__(self, path, *, migrate=False):
        self.vault=Vault()
        blocklist()
        super().__init__(path)
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS resets(name TEXT PRIMARY KEY,hash BLOB,expiry INTEGER,author TEXT);
            CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,
                event TEXT,stamp INTEGER,seen INTEGER DEFAULT 0);
            CREATE INDEX IF NOT EXISTS alerts_owner ON alerts(name,id);
            CREATE TABLE IF NOT EXISTS profiles(name TEXT PRIMARY KEY,role TEXT,grants TEXT);
            CREATE UNIQUE INDEX IF NOT EXISTS singleton ON profiles(role) WHERE role='founder';
            CREATE TABLE IF NOT EXISTS recovery(hash BLOB PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS invitations(hash BLOB PRIMARY KEY, name TEXT UNIQUE,
                role TEXT, grants TEXT, otp INTEGER, expiry INTEGER, author TEXT);
            CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT, hash BLOB,
                approved INTEGER, UNIQUE(name,hash));
            CREATE TABLE IF NOT EXISTS pairing(hash BLOB PRIMARY KEY, expiry INTEGER);
            """)

        self.vault.verify(path,migrate)

    def founder(self, user, password, key, nodes, recovery=None, *, verified_step=None):
        step=int(time.time())//30
        if verified_step is not None and step!=verified_step:
            raise ValueError("Código caducado")
        if not re.fullmatch("[A-Z2-7]{32}", key):
            raise ValueError
        grants = {node: sorted(MODULES) for node in nodes}
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if recovery is None:
                if db.execute("SELECT 1 FROM accounts").fetchone():
                    raise ValueError("Ya inicializado")
            else:
                if not db.execute("DELETE FROM recovery WHERE hash=?", (fingerprint(recovery),)).rowcount:
                    raise ValueError("Código inválido")
                if db.execute("SELECT name FROM profiles WHERE role='founder'").fetchone() != (user,):
                    raise ValueError("Fundador incorrecto")
                db.execute("DELETE FROM accounts WHERE name=?", (user,))
                db.execute("DELETE FROM profiles WHERE name=?", (user,))
                db.execute("DELETE FROM devices WHERE name=?", (user,))
                db.execute("DELETE FROM invitations")
                db.execute("DELETE FROM resets")
            insert(db,user,password,key,"founder",grants,nodes,self.vault,step)
            notify(db,user,"recovered" if recovery is not None else "enrolled")
            pairing = secrets.token_urlsafe(24)
            db.execute("DELETE FROM pairing")
            db.execute("INSERT INTO pairing VALUES (?,?)", (fingerprint(pairing), time.time()+1800))
            return pairing, codes(db)

    def redeem(self, req, nodes):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT name,role,grants,otp FROM invitations WHERE hash=? AND expiry>?",
                             (fingerprint(req["invite"]),time.time())).fetchone()
            if not row or row[0]!=req["user"]:
                raise ValueError("Invitación inválida")
            user, role, grants, required = row
            key = req.get("secret","")
            step=int(time.time())//30
            if required or key:
                if not re.fullmatch("[A-Z2-7]{32}", key) or not secrets.compare_digest(
                        totp(key,step),req["otp"]):
                    raise ValueError("TOTP incorrecto")
            insert(db,user,req["password"],key,role,json.loads(grants),nodes,self.vault,step)
            notify(db,user,"enrolled")
            db.execute("DELETE FROM invitations WHERE name=?", (user,))
        return {"created":True}

    def device(self, user, token, pairing):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            role, grants = db.execute("SELECT role,grants FROM profiles WHERE name=?", (user,)).fetchone()
            digest = fingerprint(token)
            row = db.execute("SELECT id,approved FROM devices WHERE name=? AND hash=?", (user,digest)).fetchone()
            if role=="founder" and pairing and db.execute("DELETE FROM pairing WHERE hash=? AND expiry>?",
                    (fingerprint(pairing),time.time())).rowcount:
                db.execute("DELETE FROM devices WHERE name=? AND hash=?", (user,digest))
                db.execute("INSERT INTO devices VALUES (?,?,?,1)",(secrets.token_hex(8),user,digest))
            elif not row or not row[1]:
                if not row:
                    if db.execute("SELECT count(*) FROM devices WHERE name=?", (user,)).fetchone()[0]>=20:
                        raise ValueError("Límite de dispositivos")
                    row = (secrets.token_hex(8),0)
                    db.execute("INSERT INTO devices VALUES (?,?,?,0)", (row[0],user,digest))
                notify(db,user,"pending")
                return {"error":"Dispositivo pendiente de aprobación. Referencia "+row[0]}
            notify(db,user,"login")
            return dict(profile=role, modules=json.loads(grants))

    def manage(self, actor, req, nodes):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            role = db.execute("SELECT role FROM profiles WHERE name=?", (actor,)).fetchone()[0]
            if role not in ADMIN:
                raise PermissionError
            action = req["action"]
            if action=="list":
                return dict(devices=db.execute("SELECT id,name,approved FROM devices").fetchall(),
                            users=db.execute("SELECT name,role,grants FROM profiles").fetchall(),
                            nodes=list(nodes), modules=sorted(MODULES))
            name = req["name"]
            if not NAME.fullmatch(name) or len(name)<3:
                raise ValueError
            target = db.execute("SELECT role FROM profiles WHERE name=?", (name,)).fetchone()
            if target and target[0] in ADMIN and role!="founder":
                raise PermissionError
            if action=="invite" and not target:
                new = req["role"]
                if new!="user" and not (new=="admin" and role=="founder"):
                    raise PermissionError
                grants = req["grants"] if new=="user" else {n:sorted(MODULES) for n in nodes}
                validate(grants,nodes)
                token = secrets.token_urlsafe(32)
                db.execute("DELETE FROM invitations WHERE expiry<=?", (time.time(),))
                db.execute("INSERT INTO invitations VALUES (?,?,?,?,?,?,?)",
                    (fingerprint(token),name,new,json.dumps(grants),new=="admin" or req.get("mfa") is not False,
                     time.time()+1800,actor))
                return {"invite":token}
            if action=="cancel":
                db.execute("DELETE FROM invitations WHERE name=? AND (author=? OR ?='founder')",(name,actor,role))
                return {}
            if not target:
                raise ValueError
            if action=="reset":
                if name==actor or target[0]=="founder" or not db.execute(
                        "SELECT 1 FROM devices WHERE name=? AND approved=1",(name,)).fetchone():
                    raise PermissionError
                token=secrets.token_urlsafe(32)
                db.execute("INSERT OR REPLACE INTO resets VALUES(?,?,?,?)",
                           (name,fingerprint(token),time.time()+600,actor))
                notify(db,name,"reset_requested")
                return {"reset":token}
            if action in ("approve","forget"):
                if action=="forget" and target[0]=="founder" and db.execute(
                        "SELECT count(*) FROM devices WHERE name=? AND approved=1",(name,)).fetchone()[0]<=1:
                    raise PermissionError
                sql = "UPDATE devices SET approved=1" if action=="approve" else "DELETE FROM devices"
                if not db.execute(sql+" WHERE id=? AND name=?", (req["id"],name)).rowcount:
                    raise ValueError
                notify(db,name,"approved" if action=="approve" else "forgotten")
                if action=="approve":
                    return {}
            elif action=="grants" and target[0]=="user":
                grants = req["grants"]
                rights = validate(grants,nodes)
                db.execute("UPDATE profiles SET grants=? WHERE name=?", (json.dumps(grants),name))
                db.execute("UPDATE accounts SET rights=? WHERE name=?", (json.dumps(rights),name))
            elif action=="remove" and target[0]!="founder":
                db.execute("DELETE FROM invitations WHERE author=?", (name,))
                db.execute("DELETE FROM resets WHERE name=? OR author=?", (name,name))
                db.execute("DELETE FROM alerts WHERE name=?", (name,))
                db.execute("DELETE FROM accounts WHERE name=?", (name,))
                db.execute("DELETE FROM profiles WHERE name=?", (name,))
                db.execute("DELETE FROM devices WHERE name=?", (name,))
                return {}
            else:
                raise PermissionError
            db.execute("DELETE FROM resets WHERE name=?", (name,))
            db.execute("UPDATE accounts SET version=? WHERE name=?", (secrets.token_hex(16),name))
            return {}


if __name__=="__main__":
    if not sys.stdin.isatty() or not sys.stdout.isatty() or sys.argv[1:] not in (["init"],["recover"],["migrate"]):
        raise SystemExit("Consola privada requerida. membership.py init | recover | migrate")
    os.umask(0o077)
    db = Path("/var/lib/netguard/members.db")
    if sys.argv[1]=="migrate":
        if not db.is_file():
            raise SystemExit("Falta la base anterior")
        Members(db,migrate=True)
        print("Migración verificada")
        sys.exit(0)
    recovery = getpass.getpass("Código de recuperación: ") if sys.argv[1]=="recover" else None
    if recovery is not None and not db.is_file():
        raise SystemExit("Base de datos ausente")
    user = input("Nombre del fundador: ")
    pw = getpass.getpass("Contraseña exclusiva de 15 a 128 caracteres: ")
    if pw!=getpass.getpass("Repetir: "):
        raise SystemExit("No coincide")
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    print("Añade al autenticador TOTP SHA1 de 30 s y 6 cifras",secret)
    code=getpass.getpass("Código actual: ")
    step=int(time.time())//30
    if not secrets.compare_digest(code,totp(secret,step)):
        raise SystemExit("Código incorrecto")
    config = Path("/opt/netguard/remote.json")
    nodes = json.loads(config.read_text())["nodes"] if config.exists() else ["local"]
    pair, values = Members(db).founder(user,pw,secret,nodes,recovery,verified_step=step)
    print("Espera el siguiente código del autenticador para entrar.")
    print("Primer navegador, válido 30 minutos",pair)
    print("Guarda por separado estos códigos de recuperación. Al usar uno se sustituyen todos.")
    print(*values,sep="\n")
