import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
import energy
import web
from central import payload
from accounts import ROLES


class EnergyTests(unittest.TestCase):
    def test_api(self):
        self.assertIn("energy", ROLES["lectura"])
        self.assertEqual(payload(dict(op="energy", meter="/etc/passwd")), {"op":"energy"})
        with patch.object(web, "DEMO", True):
            self.assertEqual(web.action(dict(op="energy",source="Laboratorio")), {"demo":True})
        with patch.object(web, "DEMO", False):
            with self.assertRaises(ValueError):
                web.action(dict(op="energy",source="Windows"))
            with patch.object(energy, "device", energy.Energy()), patch.dict(os.environ,NG_WATT_METER="",NG_WATT_FALLBACK_W="25"), patch("equipo_watt.core.system_power",return_value=(None,"linux")):
                row=web.action(dict(op="energy",fallback_watts=999))
                self.assertEqual((row["watts"], row["quality"]),(25,"estimated"))

    def test_gaps_and_cache(self):
        d=energy.Energy()
        with patch.object(energy.time,"monotonic",side_effect=[0,1,5,20,25]), patch.object(energy,"read_power",side_effect=[
                energy.sample(meter_watts=36), energy.sample(meter_watts=108),
                energy.sample(meter_watts=72),dict(energy.sample(meter_watts=72), source="manual")]):
            self.assertIsNone(d.snapshot()["energy_wh"])
            self.assertEqual(d.snapshot()["watts"],36)
            self.assertEqual(d.snapshot()["energy_wh"],0.1)
            self.assertEqual(d.snapshot()["covered_seconds"],5)
            self.assertEqual(d.snapshot()["gaps"],2)

    def test_meter(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/"reading.json"
            with patch.dict(os.environ,NG_WATT_METER=str(file)), patch.object(energy.time,"time",return_value=100):
                for raw in ("{}", "x"*1025, "invalid", json.dumps(dict(timestamp=89,watts=1)),
                            json.dumps(dict(timestamp=101,watts=1)),json.dumps(dict(timestamp=99,watts=True))):
                    file.write_text(raw)
                    self.assertIsNone(energy.read_power()["watts"])
                file.write_text(json.dumps(dict(timestamp=98,watts=0)))
                self.assertEqual(energy.read_power()["quality"],"measured")
