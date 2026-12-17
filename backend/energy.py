"""On-demand, whole-device telemetry shared by authorized readers of one node."""
import json
import os
from pathlib import Path
import threading
import time

from equipo_watt import sample
from equipo_watt.core import handle


def read_power():
    # Only the service administrator can configure the input.
    path = os.getenv("NG_WATT_METER")
    if path:
        try:
            file = Path(path)
            if not file.is_absolute() or not file.is_file() or file.is_symlink():
                raise ValueError
            with file.open("rb") as stream:
                raw = stream.read(1025)
            if len(raw) > 1024:
                raise ValueError
            data = json.loads(raw)
            if type(data) is not dict or set(data) != {"watts", "timestamp"}:
                raise ValueError
            if type(data["timestamp"]) not in (float, int) or not 0 <= time.time()-data["timestamp"] <= 10:
                raise ValueError
            if data["watts"] is None:
                raise ValueError
            return sample(meter_watts=data["watts"])
        except (ValueError, OSError, OverflowError, RecursionError):
            return dict(version="0.1.0", timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
                        scope="whole_device", watts=None, source="meter_unavailable", quality="unavailable")
    fallback = os.getenv("NG_WATT_FALLBACK_W")
    if fallback:
        value = float(fallback)
        if not 0 < value <= 1000000:
            raise ValueError
        return sample(fallback_watts=value)
    return sample()


class Energy:
    def __init__(self):
        self.lock = threading.Lock()
        self.previous = None
        self.wh = self.seconds = 0.0
        self.gaps = 0

    def snapshot(self):
        with self.lock:
            now = time.monotonic()
            if self.previous and now-self.previous[0] < 2:
                return dict(self.previous[1])
            row = read_power()
            if self.previous:
                then, last = self.previous
                dt = now-then
                if (0 < dt <= 12 and last["source"] == row["source"]
                        and last["watts"] is not None and row["watts"] is not None):
                    self.wh += handle(dict(start_w=last["watts"], end_w=row["watts"], seconds=dt))["wh"]
                    self.seconds += dt
                else:
                    self.gaps += 1
            row.update(energy_wh=round(self.wh, 6) if self.seconds else None,
                       energy_quality="estimated" if self.seconds else "unavailable",
                       covered_seconds=round(self.seconds, 1), gaps=self.gaps)
            self.previous = now, row
            return dict(row)


device = Energy()
