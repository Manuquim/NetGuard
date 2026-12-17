import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import access


class Installation(unittest.TestCase):
    def test_prepare_only_returns_derived_credentials(self):
        password = "another local sample"
        with patch("builtins.input", return_value="admin"), patch.object(
                access.getpass, "getpass", side_effect=[password, "oops", password, password]), \
                patch.object(access, "create", side_effect=AssertionError("unexpected write")):
            with self.assertRaises(SystemExit):
                access.enroll(None)
            record = access.enroll(None)
        self.assertEqual(set(record), {"user", "salt", "digest"})
        self.assertEqual(record["user"], "admin")
        self.assertNotIn(password, repr(record))

    def test_interrupted_enrollment_then_retry(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "private" / "admin.json"
            good = "local sample password"
            with patch("builtins.input", return_value="admin"), patch.object(
                    access.getpass, "getpass", side_effect=[good, "oops", "short", "short",
                                                            KeyboardInterrupt(), good, good]):
                for failure in (SystemExit, ValueError, KeyboardInterrupt):
                    with self.assertRaises(failure):
                        access.enroll(target)
                    self.assertFalse(target.parent.exists())
                access.enroll(target)
            self.assertEqual(access.Access(target, False).record["user"], "admin")
            saved = target.read_bytes()
            with self.assertRaises(FileExistsError):
                access.create(target, "other", good)
            self.assertEqual(target.read_bytes(), saved)

    def test_preflight_and_rollback(self):
        script = (Path(__file__).resolve().parents[1] / "scripts/install.sh").read_text()
        check = script.index("/var/lib/netguard")
        cleanup = script.index("trap rollback EXIT")
        enrollment = script.index("python3 -EsB backend/access.py")
        account = script.index("useradd --system")
        self.assertLess(check, cleanup)
        self.assertLess(cleanup, enrollment)
        self.assertLess(enrollment, account)
        self.assertLess(script.index("systemctl start netguard-web"), script.index("trap - EXIT"))
        self.assertLess(script.index("trap 'interrupted=1'"), account)
        self.assertLess(script.index("account=1"), script.index("check_interrupt", account))
        self.assertIn("userdel netguard", script)
        self.assertNotIn("rm -r", script)
