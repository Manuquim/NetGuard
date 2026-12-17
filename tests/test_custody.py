import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import tempfile

if sys.platform!="linux":
    raise unittest.SkipTest("Custodia Linux")
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
try:
    import cryptography
except ImportError:
    raise unittest.SkipTest("Se necesita python3-cryptography")
import offline_root as offline
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from renewal import require_luks2,verify_authority
import hashlib


class Custody(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory=Path(tmp.name)
        self.key=ec.generate_private_key(ec.SECP384R1())
        self.issuer=ec.generate_private_key(ec.SECP384R1())
        self.now=datetime.now(timezone.utc)

    def test_unmounted(self):
        with self.assertRaises(ValueError):
            require_luks2(self.directory)

    def test_wrong_parent_and_depth(self):
        anchor=offline.build(offline.ROOT,self.key.public_key(),self.key,offline.ROOT,1,365)
        wrong=ec.generate_private_key(ec.SECP384R1())
        for parent,depth in [(wrong,0),(self.key,1)]:
            leaf=offline.build(offline.ISSUER,self.issuer.public_key(),parent,offline.ROOT,depth,100)
            with self.assertRaises((InvalidSignature,ValueError)):
                verify_authority(anchor,leaf,self.now)

    def test_request_constraints(self):
        for name,key in [(offline.ROOT,self.issuer),(offline.ISSUER,ec.generate_private_key(ec.SECP256R1()))]:
            csr=x509.CertificateSigningRequestBuilder().subject_name(name).sign(key,hashes.SHA384())
            raw=csr.public_bytes(serialization.Encoding.PEM)
            with self.assertRaises(ValueError):
                offline.check_request(raw,hashlib.sha256(raw).hexdigest())

    def test_encrypted_root_and_no_overwrite(self):
        with patch.object(offline,"VAULT",self.directory):
            password=b"only-temporary-test-data-123"
            offline.initialize(password)
            pem=(self.directory/"root.p8").read_bytes()
            self.assertTrue(pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
            with self.assertRaises(ValueError):
                offline.initialize(password)
            csr=x509.CertificateSigningRequestBuilder().subject_name(offline.ISSUER).sign(self.issuer,hashes.SHA384())
            raw=csr.public_bytes(serialization.Encoding.PEM)
            digest=hashlib.sha256(raw).hexdigest()
            with self.assertRaises(ValueError):
                offline.sign(raw,"f"*64,password)
            offline.sign(raw,digest,password)
            with self.assertRaises(FileExistsError):
                offline.sign(raw,digest,password)
