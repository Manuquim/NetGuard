import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))


@unittest.skipUnless(sys.platform == "linux", "Linux PKI")
class Revocation(unittest.TestCase):
    def setUp(self):
        import offline_root as offline
        import revocation as r
        from cryptography.hazmat.primitives.asymmetric import ec
        self.r = r
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.d = d = Path(temp.name)
        self.now = r.datetime.now(r.timezone.utc).replace(microsecond=0)
        self.keys = [ec.generate_private_key(ec.SECP384R1()) for _ in range(5)]
        root, ca, old, _, _ = self.keys
        self.root = offline.build(offline.ROOT, root.public_key(), root, offline.ROOT, 1, 3650)
        self.ca, self.old = [offline.build(offline.ISSUER, k.public_key(), root, offline.ROOT, 0, 730)
                             for k in (ca, old)]
        for name, cert, key in zip(("root","ca"), (self.root,self.ca), (root,ca)):
            r.publish(d/(name+".crt"),cert)
            r.update(cert,key,d/(name+".crl"),self.now,initialize=True)
        self.leaf = self.make(3)

    def make(self, index, old=False):
        r = self.r
        x = r.x509
        return (x.CertificateBuilder().subject_name(x.Name([x.NameAttribute(x.NameOID.COMMON_NAME,"localhost")]))
                .issuer_name(self.ca.subject).public_key(self.keys[index].public_key())
                .serial_number(x.random_serial_number()).not_valid_before(self.now)
                .not_valid_after(self.now+r.timedelta(days=10))
                .add_extension(x.SubjectAlternativeName([x.DNSName("localhost")]), False)
                .sign(self.keys[2 if old else 1],r.hashes.SHA384()))

    def verify(self, *certs):
        return self.r.enforce(self.d,self.d,list(certs),self.now)

    def revoke(self, cert):
        self.r.update(self.ca,self.keys[1],self.d/"ca.crl",self.now,cert)

    def test_rollover(self):
        import subprocess
        d,r = self.d,self.r
        r.update(self.root,self.keys[0],d/"root.crl",self.now,self.old)
        self.verify(self.leaf)
        for old in (False,True):
            issuer = self.old if old else self.ca
            leaf = self.make(4,old)
            r.publish(d/"ca.crt",issuer)
            r.publish(d/"leaf.crt",leaf)
            if old:
                (d/"ca.crl").unlink()
                r.update(issuer,self.keys[2],d/"ca.crl",self.now,initialize=True)
                with self.assertRaisesRegex(ValueError,"revocados"):
                    self.verify(leaf)
            (d/"both.pem").write_bytes((d/"root.crl").read_bytes()+(d/"ca.crl").read_bytes())
            cmd = ["openssl","verify","-CAfile","root.crt","-untrusted","ca.crt"]
            subprocess.run(cmd+["leaf.crt"],cwd=d,check=True,capture_output=True)
            result = subprocess.run(cmd+["-CRLfile","both.pem","-crl_check_all","leaf.crt"],
                                    cwd=d,capture_output=True)
            if old:
                self.assertIn(b"error 23 at 1",result.stderr)
            else:
                self.assertEqual(result.returncode,0,result.stderr)

    def test_replay_and_key(self):
        file = self.d/"ca.crl"
        initial = file.read_bytes()
        self.verify(self.leaf)
        self.revoke(self.leaf)
        for cert in (self.leaf,self.make(3)):
            with self.assertRaisesRegex(ValueError,"revocados"):
                self.verify(cert)
        self.verify(self.make(4))
        file.write_bytes(initial)
        with self.assertRaisesRegex(ValueError,"Retroceso"):
            self.verify(self.leaf)

    def test_forgery(self):
        r = self.r
        file = self.d/"ca.crl"
        crl = r.x509.load_pem_x509_crl(file.read_bytes())
        raw = bytearray(crl.public_bytes(r.serialization.Encoding.DER))
        raw[-1] ^= 1
        r.publish(file,r.x509.load_der_x509_crl(bytes(raw)))
        with self.assertRaises(ValueError):
            self.verify(self.leaf)

    def test_missing_subordinate_does_not_reset_root(self):
        d,r = self.d,self.r
        old = (d/"root.crl").read_bytes()
        r.update(self.root,self.keys[0],d/"root.crl",self.now,self.ca)
        (d/"ca.crl").unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify(self.leaf)
        (d/"root.crl").write_bytes(old)
        with self.assertRaisesRegex(ValueError,"Retroceso"):
            self.verify(self.leaf)

    def test_invalid(self):
        file = self.d/"ca.crl"
        file.write_bytes((self.d/"root.crl").read_bytes())
        with self.assertRaises(ValueError):
            self.verify(self.leaf)
        file.unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify(self.leaf)

    def test_expiry_refresh(self):
        r = self.r
        self.revoke(self.leaf)
        self.now += r.timedelta(days=4)
        with self.assertRaises(ValueError):
            self.verify(self.make(4))
        r.update(self.ca,self.keys[1],self.d/"ca.crl",self.now)
        self.assertEqual(self.verify(self.make(4))[1]["number"],3)
        with self.assertRaises(ValueError):
            self.verify(self.leaf)

    def test_signer(self):
        import hashlib
        import json
        import renewal
        import shutil
        from unittest.mock import patch
        r,d = self.r,self.d
        target = d/"out"
        policy = target/"crl"
        policy.mkdir(parents=True)
        for name in ("root.crt","ca.crt","root.crl","ca.crl"):
            shutil.copy(d/name,policy/name)
        (d/"profiles").mkdir()
        x = r.x509
        profile = (x.CertificateBuilder().subject_name(self.leaf.subject).issuer_name(self.ca.subject)
                   .public_key(self.leaf.public_key()).serial_number(x.random_serial_number())
                   .not_valid_before(self.now).not_valid_after(self.now+r.timedelta(days=2))
                   .add_extension(x.SubjectAlternativeName([x.DNSName("localhost")]), False)
                   .add_extension(x.ExtendedKeyUsage([x.oid.ExtendedKeyUsageOID.SERVER_AUTH]),False)
                   .sign(self.keys[1],r.hashes.SHA384()))
        r.publish(d/"profiles/test.crt",profile)
        digest = hashlib.sha256(profile.public_bytes(r.serialization.Encoding.DER)).hexdigest()
        (d/"approved.json").write_text(json.dumps(dict(test=dict(sha256=digest,
            until=(self.now+r.timedelta(days=60)).isoformat()))))
        (d/"issuer.key").write_bytes(self.keys[1].private_bytes(r.serialization.Encoding.PEM,
            r.serialization.PrivateFormat.PKCS8,r.serialization.NoEncryption()))
        def local(path):
            return self.root if str(path)=="/etc/netguard-issuer/root.crt" else r.read(path)
        with patch.object(renewal,"require_luks2"), patch.object(renewal,"read",local), patch.dict(
                os.environ,CREDENTIALS_DIRECTORY=str(d),NG_REQUIRE_CRL="1"):
            renewal.signer(d,target)
            active = r.read(target/"test.crt")
            self.assertNotEqual(active.serial_number,profile.serial_number)
            r.update(self.ca,self.keys[1],policy/"ca.crl",self.now,active)
            (target/"test.crt").unlink()
            with self.assertRaises(SystemExit):
                renewal.signer(d,target)
            self.assertFalse((target/"test.crt").exists())

    def test_tls(self):
        import central, socket, threading
        r,d = self.r,self.d
        def context(i, server):
            r.publish(d/"own.crt",self.leaf if server else self.make(i))
            (d/"own.key").write_bytes(self.keys[i].private_bytes(r.serialization.Encoding.PEM,
                r.serialization.PrivateFormat.PKCS8,r.serialization.NoEncryption()))
            return central.tls(dict(cert=d/"own.crt",key=d/"own.key",ca=d/"ca.crt",
                                    peer_pin=True,crl_dir=d,crl_state=d),server)
        server,client = context(3,True),context(4,False)
        def attempt():
            a,b = socket.socketpair()
            a.settimeout(4)
            b.settimeout(4)
            outcome = []
            def accept():
                with server.wrap_socket(a,server_side=True) as conn:
                    try:
                        central.verify_crl(conn)
                        outcome.append(True)
                    except ValueError:
                        outcome.append(False)
                    conn.recv(1)
            thread = threading.Thread(target=accept)
            thread.start()
            with client.wrap_socket(b,server_hostname="localhost") as conn:
                try:
                    central.verify_crl(conn)
                    ok = True
                except ValueError:
                    ok = False
                conn.sendall(b"x")
            thread.join(5)
            self.assertEqual(outcome,[ok])
            return ok
        self.assertTrue(attempt())
        self.revoke(self.leaf)
        self.assertFalse(attempt())
