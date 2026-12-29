"""Types text at the cursor using the Windows SendInput API."""
import ctypes
import time
from ctypes import wintypes

UNICODE, KEYUP, KEYBOARD = 0x0004, 0x0002, 1
ULONG_PTR = ctypes.c_size_t


class MOUSEINPUT(ctypes.Structure):  # unused, but gives the union its real size
    _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]


class _UNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _UNION)]


def type_text(text: str) -> None:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    for char in text:
        raw = char.encode("utf-16-le", errors="ignore")  # emoji take two units
        events = []
        for i in range(0, len(raw), 2):
            unit = int.from_bytes(raw[i:i + 2], "little")
            for flags in (UNICODE, UNICODE | KEYUP):
                events.append(INPUT(KEYBOARD, _UNION(ki=KEYBDINPUT(0, unit, flags, 0, 0))))
        if not events:
            continue
        batch = (INPUT * len(events))(*events)
        if user32.SendInput(len(batch), batch, ctypes.sizeof(INPUT)) != len(batch):
            raise OSError("Windows blocked the typing")
        time.sleep(0.003)  # some apps drop characters that arrive too fast


VK = {"backspace": 0x08, "enter": 0x0D}


def press(key: str, times: int = 1) -> None:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    for _ in range(times):
        batch = (INPUT * 2)(*(INPUT(KEYBOARD, _UNION(ki=KEYBDINPUT(VK[key], 0, flags, 0, 0)))
                              for flags in (0, KEYUP)))
        if user32.SendInput(2, batch, ctypes.sizeof(INPUT)) != 2:
            raise OSError("Windows blocked the key press")
        time.sleep(0.003)