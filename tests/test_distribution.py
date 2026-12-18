import hashlib
import unittest
from datetime import timedelta
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
try:
    import cryptography
except ImportError:
    raise unittest.SkipTest("Requiere python3-cryptography en Debian")
import test_renewal
from distribution import label,accept
from renewal import authorize_profile,issue,read,serialization


class Delivery(unittest.TestCase):
    def setUp(self):
        obj=test_renewal.Renewal()
        self.fixture=obj
        obj.setUp()
        self.addCleanup(obj.doCleanups)
        self.dest=obj.root/"inbox.crt"

    def test_allowed_names(self):
        self.assertEqual(label("norte-1"),"norte-1")
        for value in ("../ca","a/b","a.key","/","",None,"a"*49):
            with self.assertRaises(ValueError):
                label(value)

    def test_approval_scope(self):
        f=self.fixture
        rule=dict(sha256=hashlib.sha256(f.leaf.public_bytes(serialization.Encoding.DER)).hexdigest(),
                  until=(f.now+timedelta(days=60)).isoformat())
        authorize_profile(f.path,f.leaf,{"active":rule},f.now)
        for profile in (dict(rule,sha256="0"*64),dict(rule,until=f.now.isoformat())):
            with self.assertRaises(ValueError):
                authorize_profile(f.path,f.leaf,{"active":profile},f.now)

    def test_roundtrip_and_rollback(self):
        f=self.fixture
        issue(f.leaf,f.ca,f.sign,f.path,f.now)
        renewed=read(f.path)
        self.assertTrue(accept(renewed,f.leaf,f.ca,self.dest,f.now))
        self.assertFalse(accept(renewed,f.leaf,f.ca,self.dest,f.now))
        for bad in (f.leaf,f.ca):
            with self.assertRaises(ValueError):
                accept(bad,f.leaf,f.ca,self.dest,f.now)
            self.assertEqual(read(self.dest),renewed)

    def test_bootstrap_publishes_long_lived_template(self):
        f=self.fixture
        issue(f.leaf,f.ca,f.sign,f.path,f.now)
        current=read(f.path)
        self.assertTrue(issue(current,f.ca,f.sign,self.dest,f.now))
        self.assertEqual(read(self.dest),current)
