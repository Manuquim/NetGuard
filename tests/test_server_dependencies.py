"""Linux-only tests of the read-only diagnostics in an isolated command path."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform=="linux","Linux installer")
class Dependencies(unittest.TestCase):
    def diagnostic(self, *missing):
        root=Path(__file__).resolve().parents[1]
        source=(root/"scripts/install-server.sh").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            for name in "runuser chown python3 ss ip nsenter nft systemctl getent useradd userdel groupdel install mkdir rmdir rm flock".split():
                if name not in missing:
                    (directory/name).symlink_to(sys.executable if name=="python3" else "/bin/true")
            # Exercise only the diagnostic path. Never invoke a package manager.
            prefix=source.split("install_missing()")[0]
            prefix=prefix.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin","PATH="+tmp)
            return subprocess.run(["bash","-c",prefix,"scripts/test","--check"],cwd=root,
                text=True,stdin=subprocess.DEVNULL,capture_output=True,timeout=8)

    def test_missing_grouped(self):
        r=self.diagnostic("nft","ip","ss")
        self.assertEqual(r.returncode,2)
        report=r.stdout+r.stderr
        self.assertIn("nftables",report)
        self.assertIn("ip ss",report)
        self.assertEqual(report.count("iproute2"),1)

    def test_complete(self):
        r=self.diagnostic()
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn("completas",r.stdout)
