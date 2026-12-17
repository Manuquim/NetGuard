import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
import system_tools as tools


class Modules(unittest.TestCase):
    def test_routes(self):
        self.assertEqual(tools.parse_route("pong via DERP(mad) in 13ms"),dict(route="DERP(mad)",ms=13))
        self.assertEqual(tools.parse_route("pong via 192.0.2.1:1234 in 900us"),dict(route="Directa",ms=.9))
        with self.assertRaises(ValueError):
            tools.parse_route("unknown")

    def test_peer(self):
        with patch.dict("os.environ",NG_TS_PEER="127.0.0.1"), patch.object(tools,"_execute") as execute:
            with self.assertRaises(ValueError):
                tools.probe_route()
            execute.assert_not_called()
