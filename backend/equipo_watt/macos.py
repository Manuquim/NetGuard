"""Read an AppleSmartBattery discharge estimate in watts."""

import plistlib
from system_tools import apple_battery, ToolError


def read() -> float | None:
    try:
        raw = apple_battery()
    except (OSError, ToolError):
        return None

    # plistlib parsers raise several implementation-specific errors (dates,
    # encodings, corrupt binary offsets). Isolate only this decoder boundary.
    if len(raw) > 2_000_000:
        return None
    try:
        batteries = plistlib.loads(raw)
    except Exception:
        return None

    if not isinstance(batteries, list) or len(batteries) != 1:
        return None
    battery = batteries[0]
    if (not isinstance(battery, dict)
            or battery.get("ExternalConnected") is not False
            or battery.get("IsCharging") is not False
            or battery.get("BatteryInstalled") is not True):
        return None

    ma = battery.get("InstantAmperage", battery.get("Amperage"))
    mv = battery.get("Voltage")
    if type(ma) is not int or type(mv) is not int:
        return None
    # ioreg may serialize a negative signed current as an unsigned 64-bit integer.
    if 2**63 <= ma < 2**64:
        ma -= 2**64
    if not (-100_000 <= ma < 0 and 0 < mv <= 100_000):
        return None
    return -ma * mv / 1_000_000
