"""Whole-device sampling. No background activity or persistent state."""
import sys
import time
from datetime import datetime, timezone

VERSION = "0.1.0"


def system_power():
    if sys.platform == "win32":
        from .windows import read
    elif sys.platform == "darwin":
        from .macos import read
    elif sys.platform.startswith("linux"):
        from .linux import read
    else:
        return None, "unsupported"
    return read(), sys.platform


def _value(value, maximum=1_000_000):
    if type(value) not in (int, float) or not 0 <= value <= maximum:
        raise ValueError("Magnitud fuera de rango")
    return float(value)


def _integral(start, end, seconds):
    return (start + end) * seconds / 7200


def handle(request):
    """Pure JSON adapter for a single valid, contiguous interval."""
    if type(request) is not dict or set(request) != {"start_w", "end_w", "seconds"}:
        return {"error": "invalid"}
    try:
        seconds = _value(request["seconds"], 86400)
        if not seconds:
            return {"error": "invalid"}
        return {"wh": _integral(_value(request["start_w"]), _value(request["end_w"]), seconds)}
    except ValueError:
        return {"error": "invalid"}


def _row(watts, source, quality):
    return dict(version=VERSION, timestamp=datetime.now(timezone.utc).isoformat(),
                scope="whole_device", watts=watts, quality=quality, source=source)


def sample(*, meter_watts=None, fallback_watts=None):
    """External whole-device meter first, then battery, then explicit fallback."""
    if fallback_watts is not None:
        fallback_watts = _value(fallback_watts)
    if meter_watts is not None:
        return _row(_value(meter_watts), "external_meter", "measured")
    try:
        watts, platform = system_power()
        if watts is not None and _value(watts) > 0:
            return _row(float(watts), platform + "_battery", "estimated")
    except (OSError, ValueError, OverflowError):
        pass
    if fallback_watts is not None:
        return _row(fallback_watts, "manual", "estimated")
    return _row(None, "no_reliable_signal", "unavailable")


def monitor(*, count=1, interval=1.0, meter=None, fallback_watts=None):
    """Yield samples and cumulative estimates. A missing meter value is a gap."""
    if type(count) is not int or not 1 <= count <= 86400:
        raise ValueError("Se requieren entre 1 y 86400 muestras")
    interval = _value(interval, 3600)
    if interval < 0.1:
        raise ValueError("Intervalo mínimo de 0,1 s")
    if meter is not None and (not callable(meter) or fallback_watts is not None):
        raise ValueError("Se requiere un lector de vatios sin estimación alternativa")
    energy = covered = 0.0
    gaps = 0
    previous = None
    for index in range(count):
        if index:
            time.sleep(interval)
        if meter is None:
            row = sample(fallback_watts=fallback_watts)
        else:
            try:
                row = _row(_value(meter()), "external_meter", "measured")
            except (OSError, ValueError, OverflowError):
                row = _row(None, "external_meter", "unavailable")
        now = time.monotonic()
        if previous is not None:
            then, watts, source = previous
            dt = now - then
            if (source == row["source"] and watts is not None and row["watts"] is not None
                    and 0 < dt <= max(3 * interval, interval + 1)):
                energy += _integral(watts, row["watts"], dt)
                covered += dt
            else:
                gaps += 1
        previous = now, row["watts"], row["source"]
        yield dict(row, energy_wh=energy if covered else None,
                   energy_quality="estimated" if covered else "unavailable",
                   covered_seconds=covered, gaps=gaps)
