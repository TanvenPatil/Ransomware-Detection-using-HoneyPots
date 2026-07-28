import os
import hashlib
import math
import json
import time
from collections import deque
import alerting
import config
import logging
import exfil_state

# ============= CONFIG =============
HONEYPOT_FOLDER             = config.HONEYPOT_FOLDER
ENTROPY_SUSPECT             = 7.5
ACCESS_WINDOW               = 10      # seconds — sliding window
ACCESS_THRESHOLD            = 5       # accesses within window → alert
CHECK_INTERVAL              = 2       # seconds between full scans
MAX_ACCESS_CHANGES_OUR_SCAN = 4       # >= this many atime changes = our own scan

SUSPICIOUS_EXTENSIONS = (
    ".encrypted", ".locked", ".enc", ".ransom", ".fake",
    ".crypto", ".crypt", ".exe", ".dll", ".scr", ".vbs", ".bat"
)

if not os.path.exists(HONEYPOT_FOLDER):
    try:
        os.makedirs(HONEYPOT_FOLDER, exist_ok=True)
        alerting.log_both(f"Created honeypot folder: {HONEYPOT_FOLDER}", "info")
    except Exception:
        pass

recent_accesses = deque()


# ================================================================
# HELPERS
# ================================================================
def calculate_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n   = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p    = c / n
            ent -= p * math.log2(p)
    return ent


def get_file_info(path):
    try:
        st = os.stat(path)
        with open(path, "rb") as f:
            data = f.read(min(8192, st.st_size))
        return {
            "hash":     hashlib.md5(data).hexdigest(),
            "entropy":  calculate_entropy(data),
            "access":   st.st_atime,
            "modified": st.st_mtime,
            "size":     st.st_size,
        }
    except Exception as e:
        logging.warning(f"Failed to read file info for {path}: {e}")
        return None


def load_file_states():
    state = {}
    if not os.path.exists(HONEYPOT_FOLDER):
        return state
    for root, _, files in os.walk(HONEYPOT_FOLDER):
        if "_backup" in root:
            continue
        for f in files:
            path = os.path.join(root, f)
            info = get_file_info(path)
            if info:
                state[path] = info
    return state


def export_stats(entropy, access_count, risk="Low"):
    try:
        stats = {
            "entropy":      round(entropy, 2),
            "access_count": int(access_count),
            "timestamp":    time.strftime("%H:%M:%S"),
            "risk":         risk,
        }
        with open("live_stats.json", "w") as f:
            json.dump(stats, f)
    except Exception as e:
        logging.error(f"Failed to export stats: {e}")


# ================================================================
# MAIN HONEYPOT LOOP
# ================================================================
def run_honeypot(stop_condition=lambda: False):
    prev                   = load_file_states()
    initial_baseline_paths = set(prev.keys())
    alerting.log_both("Honeypot monitoring started.", "info")

    alerted_files      = set()
    exfil_alerted      = False  # fire exfil alert only once per session
    total_access_count = 0      # running total of file accesses — drives the graph
    recent_accesses.clear()
    exfil_state.reset()

    # Export initial stats so graph starts immediately (not blank)
    sample_entropy = 0.0
    if prev:
        sample_entropy = next(iter(prev.values()))["entropy"]
    export_stats(sample_entropy, 0, "Low")

    while not stop_condition():
        # Responsive sleep — checks stop flag every 0.1s
        for _ in range(int(CHECK_INTERVAL * 10)):
            if stop_condition():
                alerting.log_both("Stop signal received.", "info")
                exfil_state.reset()
                return
            time.sleep(0.1)

        curr = load_file_states()

        sample_entropy = 0.0
        if curr:
            sample_entropy = next(iter(curr.values()))["entropy"]

        # ============================================================
        # STEP 1 — Content changes & deletions on pre-existing files
        # Runs first so Ransomware/Tampering fires before any
        # rename-based File Drop on the same base path.
        # ============================================================
        access_changed_paths = []

        for path, old in prev.items():
            if path in alerted_files:
                continue

            if path not in curr:
                # Check if file was renamed to a suspicious extension
                # e.g. document.pdf → document.pdf.fake
                renamed_path = None
                for ext in SUSPICIOUS_EXTENSIONS:
                    candidate = path + ext
                    if candidate in curr and candidate not in initial_baseline_paths:
                        renamed_path = candidate
                        break

                if renamed_path:
                    new_info = curr[renamed_path]
                    if new_info["entropy"] > ENTROPY_SUSPECT:
                        alerting.respond_to_attack(
                            "Ransomware: File encrypted and renamed with ransomware extension",
                            renamed_path, "low"
                        )
                        export_stats(new_info["entropy"], total_access_count, "High")
                    else:
                        alerting.respond_to_attack(
                            "File Tampering: File modified and renamed with suspicious extension",
                            renamed_path, "low"
                        )
                        export_stats(new_info["entropy"], total_access_count, "Medium")
                    alerted_files.add(path)
                    alerted_files.add(renamed_path)
                else:
                    # Genuinely deleted
                    alerting.respond_to_attack(
                        "File Deleted: Honeypot file removed", path, "low"
                    )
                    alerted_files.add(path)
                continue

            new = curr[path]
            if new["hash"] != old["hash"]:
                if new["entropy"] > ENTROPY_SUSPECT:
                    alerting.respond_to_attack(
                        "Ransomware: High-entropy modification (file encrypted in place)",
                        path, "low"
                    )
                    export_stats(new["entropy"], total_access_count, "High")
                else:
                    alerting.respond_to_attack(
                        "File Tampering: Content modified without encryption",
                        path, "low"
                    )
                    export_stats(new["entropy"], total_access_count, "Medium")
                alerted_files.add(path)
            elif new["access"] != old["access"]:
                # Only atime changed — candidate for Data Exfiltration
                access_changed_paths.append(path)
                total_access_count += 1   # increment running total for graph

        # ============================================================
        # STEP 2 — Data Exfiltration
        #
        # Path A: in-memory exfil_state counter (set by ransomware_fake)
        #         — reliable, instant, bypasses Windows atime suppression
        # Path B: atime fallback for real external tools
        #
        # Severity = LOW (data read but not modified or destroyed)
        # ============================================================
        exfil_count, exfil_active = exfil_state.read()

        if exfil_active and exfil_count >= ACCESS_THRESHOLD and not exfil_alerted:
            evidence = next(iter(curr.keys()), None)
            alerting.respond_to_attack(
                "Data Exfiltration: Rapid file reads (high access frequency without modification)",
                evidence, "low"
            )
            exfil_alerted = True
            total_access_count += exfil_count   # add exfil reads to graph total
            export_stats(sample_entropy, total_access_count, "Low")
            exfil_state.reset()

        elif exfil_active:
            # Count climbing but below threshold — show on graph
            export_stats(sample_entropy, total_access_count + exfil_count, "Low")

        elif 0 < len(access_changed_paths) < MAX_ACCESS_CHANGES_OUR_SCAN:
            # Path B — atime-based fallback
            for path in access_changed_paths:
                recent_accesses.append(time.time())
                while recent_accesses and time.time() - recent_accesses[0] > ACCESS_WINDOW:
                    recent_accesses.popleft()

                current_count = len(recent_accesses)

                if current_count >= ACCESS_THRESHOLD and not exfil_alerted:
                    alerting.respond_to_attack(
                        "Data Exfiltration: Rapid file reads (high access frequency without modification)",
                        path, "low"
                    )
                    exfil_alerted = True
                    export_stats(curr[path]["entropy"], total_access_count, "Low")
                    recent_accesses.clear()
                    break
                else:
                    export_stats(curr[path]["entropy"], total_access_count, "Low")

        elif access_changed_paths:
            p = access_changed_paths[0]
            if p in curr:
                export_stats(curr[p]["entropy"], total_access_count, "Low")

        else:
            # Idle — always export every tick so graphs never freeze
            export_stats(sample_entropy, total_access_count, "Low")

        # ============================================================
        # STEP 3 — Suspicious File Drop (genuinely new files)
        # Only fires if STEP 1 didn't already handle the path.
        # ============================================================
        for path in curr:
            if path in alerted_files:
                continue
            if path in initial_baseline_paths:
                continue
            if path not in prev:
                base, ext   = os.path.splitext(path)
                has_sus_ext = ext.lower() in SUSPICIOUS_EXTENSIONS

                # If base already handled by STEP 1 rename detection, skip
                if base in alerted_files:
                    alerted_files.add(path)
                    continue

                sev    = "low"   # severity determined purely by risk score
                reason = (
                    "Suspicious File Drop: New file with ransomware extension"
                    if has_sus_ext else
                    "Suspicious File Drop: New file created in honeypot"
                )
                alerting.respond_to_attack(reason, path, sev)
                export_stats(
                    curr[path]["entropy"], total_access_count,
                    "High" if has_sus_ext else "Medium"
                )
                alerted_files.add(path)

        prev = curr

    exfil_state.reset()
    alerting.log_both("Honeypot monitoring stopped by stop signal.", "info")
