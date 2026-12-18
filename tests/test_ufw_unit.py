import os
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class UfwUnit(unittest.TestCase):
    def setUp(self):
        unit = Path(__file__).resolve().parents[1] / "scripts/netguard-agent.service"
        self.lines = unit.read_text(encoding="utf-8").splitlines()

    def test_sandbox(self):
        for setting in ("ProtectSystem=strict", "ProtectHome=true", "NoNewPrivileges=true"):
            self.assertIn(setting, self.lines)
        paths = [line for line in self.lines if line.startswith("ReadWritePaths=")]
        self.assertEqual(paths, ["ReadWritePaths=-/run/ufw.lock"])

    @unittest.skipUnless(sys.platform == "linux", "Linux lock semantics")
    def test_lock(self):
        command, = [line.split("=", 1)[1] for line in self.lines if line.startswith("ExecStartPre=")]
        binary, flags, option, code = shlex.split(command)
        self.assertEqual((binary, flags, option), ("+/usr/bin/python3", "-ISB", "-c"))
        with tempfile.TemporaryDirectory() as folder:
            lock = Path(folder, "ufw.lock")
            tool = Path(folder, "ufw")
            code = code.replace("/run/ufw.lock", str(lock)).replace("/usr/sbin/ufw", str(tool))
            code = code.replace("st_uid == 0", "st_uid == os.getuid()")

            def prepare():
                return subprocess.run([sys.executable, flags, option, code],
                                      capture_output=True, timeout=5).returncode

            self.assertEqual(prepare(), 0)
            self.assertFalse(lock.exists())
            lock.mkdir()
            self.assertNotEqual(prepare(), 0)
            lock.rmdir()
            tool.touch(mode=0o700)
            self.assertEqual(prepare(), 0)
            self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
            lock.write_bytes(b"held")
            inode = lock.stat().st_ino
            self.assertEqual(prepare(), 0)
            self.assertEqual(lock.stat().st_ino, inode)
            self.assertEqual(lock.read_bytes(), b"held")
            lock.unlink()
            lock.symlink_to(tool)
            self.assertNotEqual(prepare(), 0)
            lock.unlink()
            os.mkfifo(lock)
            self.assertNotEqual(prepare(), 0)
