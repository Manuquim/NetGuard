"""Offline-only root. Accept a fixed-purpose intermediate CSR after independent approval."""
import argparse
from datetime import datetime, timezone, timedelta
import getpass
import hashlib
import hmac
import os
from pathlib import Path
import resource
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from renewal import require_luks2, read, verify_authority, spki

VAULT = Path("/srv/netguard/offline")
ISSUER = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"NetGuard Issuing CA")])
ROOT = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"NetGuard Offline Root")])


def preflight():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.umask(0o077)
    require_luks2(VAULT)
    if os.geteuid()!=0 or VAULT.stat().st_uid or VAULT.stat().st_mode & 0o077:
        raise PermissionError("Se requiere custodia exclusiva de root")
    if os.listdir("/sys/class/net")!=["lo"] or len(Path("/proc/swaps").read_text().splitlines())!=1:
        raise PermissionError("Desconecta todas las interfaces y desactiva swap")


def save(path,data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def build(name,key,authority,parent,depth,days):
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(parent)
            .serial_number(x509.random_serial_number()).public_key(key)
            .not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+timedelta(days=days))
            .add_extension(x509.BasicConstraints(True,depth),critical=True)
            .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key),critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.public_key()),critical=False)
            .sign(authority,hashes.SHA384()))


def initialize(password):
    if len(password)<24 or (VAULT/"root.crt").exists():
        raise ValueError("Contraseña insuficiente o raíz existente")
    key = ec.generate_private_key(ec.SECP384R1())
    cert = build(ROOT,key.public_key(),key,ROOT,1,3650)
    save(VAULT/"root.p8",key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,
                                         ser.BestAvailableEncryption(password)))
    save(VAULT/"root.crt",cert.public_bytes(ser.Encoding.PEM))


def check_request(raw,expected):
    if len(raw)>16384 or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected):
        raise ValueError("Huella de solicitud incorrecta")
    csr = x509.load_pem_x509_csr(raw)
    if not csr.is_signature_valid or csr.subject!=ISSUER or len(csr.extensions):
        raise ValueError("Solicitud fuera de perfil")
    pub = csr.public_key()
    if not isinstance(pub,ec.EllipticCurvePublicKey) or not isinstance(pub.curve,ec.SECP384R1):
        raise ValueError("Se requiere P-384")
    return pub


def sign(raw,expected,password):
    pub = check_request(raw,expected)
    cert = read(VAULT/"root.crt")
    key = ser.load_pem_private_key((VAULT/"root.p8").read_bytes(),password)
    if spki(key.public_key())!=spki(cert.public_key()):
        raise ValueError("Identidad de raíz incorrecta")
    issued = build(ISSUER,pub,key,ROOT,0,730)
    verify_authority(cert,issued,datetime.now(timezone.utc))
    file = VAULT/(expected+".crt")
    save(file,issued.public_bytes(ser.Encoding.PEM))
    return file


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("command",choices=["init","sign"])
    parser.add_argument("--csr",type=Path)
    parser.add_argument("--sha256")
    args=parser.parse_args()
    preflight()
    if not sys.stdin.isatty():
        raise SystemExit("Terminal privada requerida")
    if args.command=="init":
        password=getpass.getpass("Frase exclusiva de la raíz, mínimo 24 caracteres: ")
        if password!=getpass.getpass("Repetir: "):
            raise SystemExit("No coincide")
        initialize(password.encode())
    else:
        if not args.csr or not args.sha256:
            parser.error("Se requieren --csr y --sha256")
        with args.csr.open("rb") as f:
            raw=f.read(16385)
        check_request(raw,args.sha256)
        print(sign(raw,args.sha256,getpass.getpass("Frase de la raíz: ").encode()))
