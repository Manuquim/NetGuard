import sys
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
try:
    import cryptography
except ImportError:
    raise unittest.SkipTest("Requiere python3-cryptography en Debian 13")
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from renewal import issue, read, pin, validate, serialization, Subscriber, publish


class Renewal(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.now=datetime.now(timezone.utc)
        self.sign=ec.generate_private_key(ec.SECP256R1())
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.ca=self.cert(self.sign,True)
        self.leaf=self.cert(self.key,False)
        self.path=self.root/"active.crt"

    def cert(self,key,ca):
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"test")])
        b=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
           .public_key(key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(self.now-timedelta(minutes=2))
           .not_valid_after(self.now+timedelta(days=120 if ca else 1))
           .add_extension(x509.BasicConstraints(ca,None),critical=True))
        if not ca:
            b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName("test.invalid")]),False)
            b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
        return b.sign(self.sign,hashes.SHA256())

    def test_issue_once(self):
        self.assertTrue(issue(self.leaf,self.ca,self.sign,self.path,self.now))
        renewed=read(self.path)
        self.assertNotEqual(self.leaf.serial_number,renewed.serial_number)
        def identity(cert):return pin(cert.public_bytes(serialization.Encoding.DER))
        self.assertEqual(identity(renewed),identity(self.leaf))
        self.assertFalse(issue(self.leaf,self.ca,self.sign,self.path,self.now))
        validate(renewed,self.leaf,self.ca,self.now+timedelta(days=2))

    def test_reject_change_and_rollback(self):
        original=self.root/"original.crt"
        ca=self.root/"authority.crt"
        cached=self.root/"cached.crt"
        publish(ca,self.ca)
        publish(original,self.leaf)
        issue(self.leaf,self.ca,self.sign,self.path,self.now)
        config=dict(cert=original,ca=ca,renew_from=self.path)
        loader=lambda cfg:read(cfg["cert"])
        subscriber=Subscriber(config,cached,loader)
        expected=subscriber.refresh()
        for bad in [self.leaf,self.cert(ec.generate_private_key(ec.SECP256R1()),False)]:
            publish(self.path,bad)
            self.assertIsNone(subscriber.refresh())
            self.assertEqual(read(cached),expected)
        self.path.write_bytes(b"invalid")
        self.assertEqual(Subscriber(config,cached,loader).refresh(),expected)

    def test_expired_or_ca(self):
        for cert in (self.leaf,self.ca):
            with self.assertRaises(ValueError):
                validate(cert,self.leaf,self.ca,self.now+timedelta(days=2))
