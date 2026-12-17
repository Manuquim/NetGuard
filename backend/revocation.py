"""Complete, cumulative CRLs for NetGuard's two-tier private PKI."""
import argparse
from datetime import datetime, timezone, timedelta
import getpass
import hashlib
import os
from pathlib import Path
import sqlite3
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from renewal import read, publish, spki, verify_authority, require_luks2

KEY_ID = x509.ObjectIdentifier("2.25.279819945113629756862046890217659487421")


def identity(cert):
    return hashlib.sha256(spki(cert.public_key())).digest()


def inspect_list(path, authority, now, fresh=True):
    with path.open("rb") as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        raise ValueError("CRL demasiado grande")
    crl = x509.load_pem_x509_crl(raw)
    key = authority.public_key()
    ext = crl.extensions.get_extension_for_class
    number = ext(x509.CRLNumber).value.crl_number
    if (number < 1 or len(crl.extensions) != 2 or crl.issuer != authority.subject
            or not authority.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign
            or ext(x509.AuthorityKeyIdentifier).value != x509.AuthorityKeyIdentifier.from_issuer_public_key(key)
            or not crl.is_signature_valid(key)
            or not crl.last_update_utc <= now < authority.not_valid_after_utc
            or not crl.last_update_utc < crl.next_update_utc <= authority.not_valid_after_utc
            or (fresh and now >= crl.next_update_utc)):
        raise ValueError("CRL inválida o caducada")
    denied = set()
    for entry in crl:
        digest = entry.extensions.get_extension_for_oid(KEY_ID).value.value
        if len(digest) != 32 or entry.revocation_date_utc > now or any(e.critical for e in entry.extensions):
            raise ValueError("Entrada inválida")
        denied.add((entry.serial_number, digest))
    return crl, number, denied


def update(authority, key, path, now, revoke=None, initialize=False):
    import fcntl
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if initialize and path.exists():
            raise ValueError("CRL ya inicializada")
        public = authority.public_key()
        if spki(key.public_key()) != spki(public) or not authority.not_valid_before_utc <= now:
            raise ValueError("Autoridad incorrecta")
        days = 30 if authority.subject == authority.issuer else 3
        builder = (x509.CertificateRevocationListBuilder().issuer_name(authority.subject)
                   .last_update(now).next_update(min(now + timedelta(days=days), authority.not_valid_after_utc))
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), False))
        number = 0
        if not initialize:
            previous, number, denied = inspect_list(path, authority, now, fresh=False)
            for entry in previous:
                builder = builder.add_revoked_certificate(entry)
            if revoke and (revoke.serial_number, identity(revoke)) in denied:
                raise ValueError("Ya revocado")
        if revoke:
            revoke.verify_directly_issued_by(authority)
            if identity(revoke) == identity(authority):
                raise ValueError("No se puede revocar la propia autoridad")
            entry = (x509.RevokedCertificateBuilder().serial_number(revoke.serial_number)
                     .revocation_date(now)
                     .add_extension(x509.UnrecognizedExtension(KEY_ID, identity(revoke)), False)
                     .build())
            builder = builder.add_revoked_certificate(entry)
        result = builder.add_extension(x509.CRLNumber(number + 1), False).sign(key, hashes.SHA384())
        if len(result.public_bytes(serialization.Encoding.PEM)) > 1048576:
            raise ValueError("Capacidad agotada")
        publish(path, result, 0o644)


def enforce(directory, state, certificates, now):
    root, issuer = (read(directory / name) for name in ("root.crt", "ca.crt"))
    verify_authority(root, issuer, now)
    denied = False
    report = []
    db = sqlite3.connect(state / "crl.sqlite", timeout=2)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS seen(id BLOB PRIMARY KEY, n INTEGER, digest BLOB, entries TEXT)")
        for name, authority, subjects in (("root", root, [issuer]), ("ca", issuer, certificates)):
            crl, n, entries = inspect_list(directory / (name + ".crl"), authority, now)
            kid = identity(authority)
            digest = crl.fingerprint(hashes.SHA256())
            markers = {f"{s:x}-{k.hex()}" for s, k in entries}
            old = db.execute("SELECT n,digest,entries FROM seen WHERE id=?", (kid,)).fetchone()
            if old and (n < old[0] or (n == old[0] and digest != old[1])
                        or not markers.issuperset(old[2].split())):
                raise ValueError("Retroceso CRL")
            if not old or n > old[0]:
                db.execute("INSERT OR REPLACE INTO seen VALUES(?,?,?,?)",
                           (kid, n, digest, " ".join(sorted(markers))))
            for cert in subjects:
                cert.verify_directly_issued_by(authority)
                fingerprint = identity(cert)
                denied |= any(cert.serial_number == s or fingerprint == k for s, k in entries)
            report.append(dict(authority=name, number=n, revoked=len(entries),
                               expires=crl.next_update_utc.isoformat()))
    finally:
        # Keep every validated high-water mark even when the next list fails.
        try:
            db.commit()
        finally:
            db.close()
    if denied:
        raise ValueError("Certificado o clave revocados")
    return report


def check(context, connection):
    if not hasattr(context, "crl_policy"):
        return None
    directory, state, own = context.crl_policy
    try:
        now = datetime.now(timezone.utc)
        if not own.not_valid_before_utc <= now < own.not_valid_after_utc:
            raise ValueError
        chain = [own]
        if context.verify_mode:
            chain.append(x509.load_der_x509_certificate(connection.getpeercert(binary_form=True)))
        return enforce(directory, state, chain, now)
    except Exception as error:
        raise ValueError("Acceso denegado por política CRL") from error


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["root", "ca"])
    parser.add_argument("action", choices=["init", "refresh", "revoke"])
    parser.add_argument("--certificate", type=Path)
    args = parser.parse_args()
    if bool(args.certificate) != (args.action == "revoke"):
        parser.error("revoke requiere --certificate")
    os.umask(0o077)
    if args.role == "root":
        import offline_root
        offline_root.preflight()
        directory = offline_root.VAULT
        if not sys.stdin.isatty():
            raise SystemExit("Terminal privada requerida")
        key = serialization.load_pem_private_key((directory / "root.p8").read_bytes(),
                                                  getpass.getpass("Frase de la raíz: ").encode())
    else:
        directory = Path("/srv/netguard/authority")
        require_luks2(directory)
        credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "issuer.key"
        key = serialization.load_pem_private_key(credential.read_bytes(), None)
    authority = read(directory / (args.role + ".crt"))
    if not authority.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
        raise ValueError("Firma de CRL no autorizada")
    if args.role == "ca":
        directory = Path("/var/lib/netguard-issuer/crl")
        if read(directory/"ca.crt") != authority or read(directory/"root.crt") != read(Path("/etc/netguard-issuer/root.crt")):
            raise ValueError("Autoridad incorrecta")
    update(authority, key, directory / (args.role + ".crl"), datetime.now(timezone.utc),
           read(args.certificate) if args.certificate else None, args.action == "init")


if __name__ == "__main__":
    main()
