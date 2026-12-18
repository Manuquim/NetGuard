"""Read the Windows aggregate battery discharge estimate in watts."""

import ctypes


_SYSTEM_BATTERY_STATE = 5
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800
_UNKNOWN_RATE = -(1 << 31)


class _BatteryState(ctypes.Structure):
    _fields_ = [
        ("ac_online", ctypes.c_uint8),
        ("present", ctypes.c_uint8),
        ("charging", ctypes.c_uint8),
        ("discharging", ctypes.c_uint8),
        ("reserved_and_tag", ctypes.c_uint8 * 4),
        ("max_capacity", ctypes.c_uint32),
        ("remaining_capacity", ctypes.c_uint32),
        ("rate", ctypes.c_int32),
        ("estimated_time", ctypes.c_uint32),
        ("alert1", ctypes.c_uint32),
        ("alert2", ctypes.c_uint32),
    ]


def read() -> float | None:
    """Return None unless the battery is the sole supply and reports discharge."""
    state = _BatteryState()
    try:
        library = ctypes.WinDLL("powrprof.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        query = library.CallNtPowerInformation
        query.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
                          ctypes.POINTER(_BatteryState), ctypes.c_uint32)
        query.restype = ctypes.c_int32
        status = query(_SYSTEM_BATTERY_STATE, None, 0, ctypes.byref(state),
                       ctypes.sizeof(state))
    except (AttributeError, OSError):
        return None

    flags = (state.ac_online, state.present, state.charging, state.discharging)
    if status != 0 or flags != (0, 1, 0, 1):
        return None
    if state.rate == _UNKNOWN_RATE or state.rate >= 0:
        return None
    return -state.rate / 1000.0
