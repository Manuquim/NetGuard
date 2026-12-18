"""Shared controls for the managed edition. No network calls."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from contextlib import closing
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from access import derive, make_record
from accounts import fingerprint, totp

FILTER_SHA256 = "b1511471668d271f1c1ec63829964b3ebc9c686b021529768d9fc14d991633ec"


@lru_cache(maxsize=1)
def blocklist():
    bits = Path(__file__).with_name("passwords.bloom").read_bytes()
    if len(bits)!=131072 or hashlib.sha256(bits).hexdigest()!=FILTER_SHA256:
        raise RuntimeError("Filtro de contraseñas incorrecto")
    return bits


def password_record(user, password):
    if not isinstance(password,str) or not 15<=len(password)<=128:
        raise ValueError("Se requieren de 15 a 128 caracteres")
    value = password.strip().casefold()
    digest = hashlib.sha256(value.encode()).digest()
    bits = blocklist()
    indices = [int.from_bytes(digest[i:i+4],"big") % (8*len(bits)) for i in range(0,32,4)]
    if not value or all(bits[n//8] & (1<<(n%8)) for n in indices):
        raise ValueError("Contraseña frecuente o divulgada. Elige otra.")
    return make_record(user,password)


class Vault:
    def __init__(self):
        directory = Path(os.environ["CREDENTIALS_DIRECTORY"])
        if not directory.is_absolute():
            raise ValueError("Falta la credencial de sistema")
        key = (directory/"otp.key").read_bytes()
        if len(key)!=32:
            raise ValueError("Clave de custodia inválida")
        self.cipher = AESGCM(key)

    def seal(self, name, key):
        nonce = secrets.token_bytes(12)
        raw = nonce+self.cipher.encrypt(nonce,key.encode(),name.encode())
        return "ng1:"+base64.b64encode(raw).decode()

    def open(self, name, value):
        if not value.startswith("ng1:"):
            raise ValueError("Ejecuta la migración protegida antes de iniciar")
        try:
            raw = base64.b64decode(value[4:],validate=True)
            return self.cipher.decrypt(raw[:12],raw[12:],name.encode()).decode()
        except (InvalidTag,ValueError) as exc:
            raise ValueError("Credencial o datos de identidad incorrectos") from exc

    def verify(self, path, migrate):
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA secure_delete=ON")
            with db:
                db.execute("BEGIN IMMEDIATE")
                rows=db.execute("SELECT name,otp FROM accounts").fetchall()
                for name,value in rows:
                    if value.startswith("ng1:") or not migrate:
                        self.open(name,value)
                    else:
                        if not re.fullmatch("[A-Z2-7]{32}",value) and not (value=="" and
                                db.execute("SELECT 1 FROM profiles WHERE name=? AND role='user'",(name,)).fetchone()):
                            raise ValueError("Factor anterior inválido")
                        db.execute("UPDATE accounts SET otp=?,version=? WHERE name=?",
                                   (self.seal(name,value),secrets.token_hex(16),name))
            if migrate:
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                db.execute("VACUUM")
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def notify(db,user,event):
    now=int(time.time())
    # Coalesce repeated failures while preserving other types of security event.
    if event=="login_failed":
        db.execute("DELETE FROM alerts WHERE name=? AND event=? AND stamp>?",(user,event,now-300))
    db.execute("INSERT INTO alerts(name,event,stamp) VALUES(?,?,?)",(user,event,now))
    db.execute("""DELETE FROM alerts WHERE name=? AND id NOT IN
                (SELECT id FROM alerts WHERE name=? ORDER BY id DESC LIMIT 50)""",(user,user))


def matches(record,pw):
    if not isinstance(pw,str) or not 15<=len(pw)<=128:
        return False
    return hmac.compare_digest(derive(pw,bytes.fromhex(record["salt"])).hex(),record["digest"])


class IdentityControls:
    def factor(self,name,value):
        return self.vault.open(name,value)

    def failed_login(self,db,user):
        notify(db,user,"login_failed")

    def alerts(self,user,seen=0):
        with closing(sqlite3.connect(self.path)) as db, db:
            if type(seen)!=int or not 0<=seen<2**63:
                raise ValueError
            if seen:
                db.execute("UPDATE alerts SET seen=1 WHERE name=? AND id<=?",(user,seen))
            return db.execute("SELECT id,event,stamp,seen FROM alerts WHERE name=? ORDER BY id DESC LIMIT 50",
                              (user,)).fetchall()

    def password(self,user,device,req,reset=False):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT credential,otp,last_step FROM accounts WHERE name=?",(user,)).fetchone()
            if not row or not db.execute("SELECT 1 FROM devices WHERE name=? AND hash=? AND approved=1",
                                         (user,fingerprint(device))).fetchone():
                raise ValueError
            previous=json.loads(row[0])
            if reset:
                if not db.execute("SELECT 1 FROM resets WHERE name=? AND hash=? AND expiry>?",
                                  (user,fingerprint(req["reset"]),time.time())).fetchone():
                    raise ValueError
            elif not matches(previous,req["current"]):
                raise ValueError
            key=self.factor(user,row[1])
            step=int(time.time())//30
            if key and (row[2]>=step or not hmac.compare_digest(totp(key,step),req["otp"])):
                raise ValueError
            new=req["password"]
            if matches(previous,new):
                raise ValueError
            record=password_record(user,new)
            if key and int(time.time())//30!=step:
                raise ValueError
            db.execute("UPDATE accounts SET credential=?,last_step=?,version=? WHERE name=?",
                       (json.dumps(record),step,secrets.token_hex(16),user))
            db.execute("DELETE FROM resets WHERE name=?",(user,))
            if reset:
                db.execute("DELETE FROM devices WHERE name=? AND hash<>?",(user,fingerprint(device)))
            notify(db,user,"password_reset" if reset else "password_changed")
