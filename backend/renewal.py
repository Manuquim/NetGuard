"""Private PKI. The optional signer has no network access or leaf private keys."""
from datetime import datetime, timezone, timedelta
import hashlib
import json
import re
import os
from pathlib import Path
import ssl
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID

DAY = timedelta(days=1)
PEM = serialization.Encoding.PEM


def spki(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pin(der):
    key = x509.load_der_x509_certificate(der).public_key()
    return "spki:" + hashlib.sha256(spki(key)).hexdigest()


def read(path):
    with open(path,"rb") as stream:
        return parse(stream.read(65537))


def parse(raw):
    if len(raw)>65536 or raw.count(b"-----BEGIN CERTIFICATE-----")!=1:
        raise ValueError("Se requiere un certificado PEM individual")
    return x509.load_pem_x509_certificate(raw)


def validate(leaf, template, ca, now):
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Emisor no autorizado")
    if not ca.not_valid_before_utc <= now < ca.not_valid_after_utc:
        raise ValueError("CA fuera de plazo")
    leaf.verify_directly_issued_by(ca)
    template.verify_directly_issued_by(ca)
    if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc <= ca.not_valid_after_utc:
        raise ValueError("Certificado fuera de plazo")
    if leaf.subject!=template.subject or spki(leaf.public_key())!=spki(template.public_key()):
        raise ValueError("Cambio de identidad o clave")
    if set(leaf.extensions)!=set(template.extensions):
        raise ValueError("Cambio de extensiones")
    usage = list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    if usage not in ([ExtendedKeyUsageOID.SERVER_AUTH],[ExtendedKeyUsageOID.CLIENT_AUTH]):
        raise ValueError("Uso no permitido")
    if not leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value:
        raise ValueError("Falta SAN")
    for ext in leaf.extensions:
        if ext.oid == ExtensionOID.BASIC_CONSTRAINTS and ext.value.ca:
            raise ValueError("No se renuevan autoridades")
        if ext.oid == ExtensionOID.KEY_USAGE and (ext.value.key_cert_sign or ext.value.crl_sign):
            raise ValueError("Uso de firma no permitido")


def publish(path, leaf, mode=0o600):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(leaf.public_bytes(PEM))
            f.flush()
            os.fchmod(f.fileno(),mode)
            os.fsync(f.fileno())
            f.close()
            os.replace(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)


def issue(template, ca, key, dest, now):
    # Profiles come from private, administrator-approved enrollment, never from clients.
    template.verify_directly_issued_by(ca)
    current = read(dest) if dest.exists() else template
    current.verify_directly_issued_by(ca)
    if current.not_valid_after_utc-now > 10*DAY:
        validate(current,template,ca,now)
        if not dest.exists():
            publish(dest,current,0o644)
            return True
        return False
    if ca.not_valid_after_utc-now <= 30*DAY:
        raise ValueError("Rotar CA antes de emitir")
    builder = (x509.CertificateBuilder().subject_name(template.subject).issuer_name(ca.subject)
               .public_key(template.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+30*DAY))
    for ext in template.extensions:
        builder = builder.add_extension(ext.value,ext.critical)
    leaf = builder.sign(key, hashes.SHA256())
    validate(leaf,template,ca,now)
    publish(dest,leaf,0o644)
    return True


def authorize_profile(path, profile, approvals, now):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}\.crt",path.name):
        raise ValueError("Nombre no permitido")
    approval = approvals[path.stem]
    der = profile.public_bytes(serialization.Encoding.DER)
    if hashlib.sha256(der).hexdigest()!=approval["sha256"]:
        raise ValueError("Perfil sin aprobar")
    until = datetime.fromisoformat(approval["until"])
    if until < now+30*DAY:
        raise ValueError("Revisar el plazo de autorización")


def require_luks2(path):
    if path.is_symlink() or not path.is_mount():
        raise ValueError("Se requiere montaje independiente")
    dev = path.stat().st_dev
    uuid = (Path("/sys/dev/block")/f"{os.major(dev)}:{os.minor(dev)}"/"dm/uuid").read_text().strip()
    if not uuid.startswith("CRYPT-LUKS2-"):
        raise ValueError("Se requiere un volumen LUKS2 directo")


def verify_authority(anchor,ca,now):
    anchor.verify_directly_issued_by(anchor)
    ca.verify_directly_issued_by(anchor)
    if anchor.subject==ca.subject or spki(anchor.public_key())==spki(ca.public_key()):
        raise ValueError("Raíz y emisora deben ser distintas")
    for cert,depth in ((anchor,1),(ca,0)):
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
        if not (bc.critical and bc.value.ca and bc.value.path_length==depth
                and ku.critical and ku.value.key_cert_sign):
            raise ValueError("Restricciones CA incorrectas")
        if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc <= anchor.not_valid_after_utc:
            raise ValueError("Vigencia CA incorrecta")


def signer(root, target):
    require_luks2(root)
    ca = read(root/"ca.crt")
    verify_authority(read(Path("/etc/netguard-issuer/root.crt")),ca,datetime.now(timezone.utc))
    approvals = json.loads((root/"approved.json").read_text(encoding="utf-8"))
    credential = Path(os.environ["CREDENTIALS_DIRECTORY"])/"issuer.key"
    key = serialization.load_pem_private_key(credential.read_bytes(),password=None)
    if not ((isinstance(key,ec.EllipticCurvePrivateKey) and key.key_size>=256) or
            (isinstance(key,rsa.RSAPrivateKey) and key.key_size>=3072)):
        raise ValueError("Clave de firma insuficiente")
    if spki(key.public_key())!=spki(ca.public_key()):
        raise ValueError("Clave de autoridad incorrecta")
    failed = False
    profiles = list((root/"profiles").glob("*.crt"))
    if not profiles:
        raise ValueError("Sin perfiles")
    for path in profiles:
        try:
            now = datetime.now(timezone.utc)
            profile = read(path)
            authorize_profile(path,profile,approvals,now)
            policy = target/"crl"
            if policy.exists() or os.environ.get("NG_REQUIRE_CRL") == "1":
                from revocation import enforce
                if read(policy/"ca.crt") != ca or read(policy/"root.crt") != read(Path("/etc/netguard-issuer/root.crt")):
                    raise ValueError("Ancla incorrecta")
                enforce(policy,target,[profile],now)
            changed = issue(profile,ca,key,target/path.name,now)
            print(path.name,"emitido" if changed else "vigente",flush=True)
        except Exception as exc:
            print(path.name,"rechazado",type(exc).__name__,flush=True)
            failed = True
    if failed:
        raise SystemExit(1)


class Subscriber:
    def __init__(self, config, cache, create_context):
        self.config = config
        self.cache = Path(cache)
        self.create = create_context
        self.template = read(config["cert"])
        self.ca = read(config["ca"])
        self.current = None
        self.problem = None

    def refresh(self):
        now = datetime.now(timezone.utc)
        context = None
        sources = [self.config["renew_from"]]
        if self.current is None:
            sources = [self.config["cert"],self.cache,*sources]
        for path in sources:
            try:
                if path==self.cache and not self.cache.exists():
                    continue
                candidate = read(path)
                validate(candidate,self.template,self.ca,now)
                if self.current and candidate.not_valid_after_utc <= self.current.not_valid_after_utc:
                    if candidate.serial_number!=self.current.serial_number:
                        raise ValueError("Retroceso de vigencia")
                    self.problem = None
                    continue
                # Load the exact verified bytes, without reopening the publication path.
                with tempfile.TemporaryDirectory(dir=self.cache.parent) as private:
                    verified = Path(private)/"verified.crt"
                    verified.write_bytes(candidate.public_bytes(PEM))
                    replacement = self.create(dict(self.config,cert=str(verified)))
                if path not in (self.config["cert"],self.cache):
                    publish(self.cache,candidate)
                self.current = candidate
                self.problem = None
                context = replacement
                print("TLS activo",self.cache.name,candidate.not_valid_after_utc.isoformat(),flush=True)
            except Exception as exc:
                if self.problem!=type(exc).__name__:
                    self.problem=type(exc).__name__
                    print("TLS rechazado",self.cache.name,self.problem,flush=True)
        if self.current is None:
            raise ValueError("No hay certificado verificado disponible")
        return context


if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("renewal.py directorio-privado directorio-publicacion")
    signer(Path(sys.argv[1]),Path(sys.argv[2]))
