import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
import central


class Startup(unittest.TestCase):
    def test_waits_until_ready(self):
        with patch.object(central,"interface_ready",side_effect=[OSError(),False,True]), patch("central.time.sleep") as sleep:
            central.wait_interface("100.64.0.1")
            self.assertEqual(sleep.call_count,2)

    def test_timeout(self):
        with patch.object(central,"interface_ready",return_value=False),self.assertRaises(TimeoutError):
            central.wait_interface("100.64.0.1",0)
