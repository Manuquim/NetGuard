"""Estimate system draw from a single discharging Linux battery."""

import re
from pathlib import Path

_ROOT = Path("/sys/class/power_supply")


def _field(path: Path, default: str | None = None) -> str | None:
    try:
        with path.open("rb") as stream:
            raw = stream.read(65)
    except FileNotFoundError:
        return default
    if len(raw) > 64:
        raise ValueError
    return raw.decode("ascii").removesuffix("\n").removesuffix("\r")


def _positive(value: str | None) -> int:
    if not value or not value.isdecimal() or not 0 < int(value) <= 2147483647:
        raise ValueError
    return int(value)


def read() -> float | None:
    """Return watts or None if exclusive battery operation is uncertain."""
    try:
        battery = None
        for supply in _ROOT.iterdir():
            scope = _field(supply / "scope")
            if scope == "Device":
                continue
            if scope not in (None, "System"):
                return None
            kind = _field(supply / "type")
            if not kind:
                return None
            if kind != "Battery":
                if _field(supply / "online") != "0":
                    return None
                continue
            if "virtual" in _field(supply / "model_name", "").casefold():
                return None
            # Legacy ACPI battery slots often omit scope.
            if scope is None and not re.fullmatch(r"BAT[0-9]+", supply.name):
                return None
            if battery is not None or _field(supply / "present", "1") != "1":
                return None
            battery = supply

        if battery is None or _field(battery / "status") != "Discharging":
            return None
        power = _field(battery / "power_now")
        if power is not None:
            return _positive(power) / 1_000_000
        current = _positive(_field(battery / "current_now"))
        voltage = _positive(_field(battery / "voltage_now"))
        return current * voltage / 1_000_000_000_000
    except (OSError, ValueError):
        return None
