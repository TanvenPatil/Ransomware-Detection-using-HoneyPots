"""
Shared in-memory state for data exfiltration simulation.
Both ransomware_fake.py and detection.py import this —
Python caches module imports so they share the exact same object.
No files, no race conditions, no path issues.
"""
import threading

_lock  = threading.Lock()
count  = 0
active = False


def increment():
    global count, active
    with _lock:
        count  += 1
        active  = True


def reset():
    global count, active
    with _lock:
        count  = 0
        active = False


def read():
    with _lock:
        return count, active