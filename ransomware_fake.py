import os
import shutil
import time
import monitoring
import alerting
import json
import exfil_state

HONEYPOT = alerting.HONEYPOT_FOLDER
BACKUP   = os.path.join(HONEYPOT, "_backup_fake")
KEY      = 123


def xor_encrypt_decrypt(data: bytes) -> bytes:
    """Reversible XOR with multi-byte key — produces high entropy."""
    key_bytes = bytes([0x5A, 0xF3, 0x17, 0xAC, 0x89, 0x2E, 0x64, 0xD1])
    return bytes([b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data)])


def _collect_files():
    """Return all non-backup, non-encrypted honeypot files."""
    files = []
    for root, _, names in os.walk(HONEYPOT):
        if "_backup" in root:
            continue
        for f in names:
            path = os.path.join(root, f)
            if path.endswith(".fake"):
                continue
            files.append(path)
    return files


# ============================================================
# 1. RANSOMWARE  →  HIGH
# ============================================================
def attack_ransomware():
    """
    Encrypts files with high-entropy XOR, renames to .fake.
    Triggers: Ransomware (HIGH)
    """
    if not os.path.exists(HONEYPOT):
        alerting.log_both("Honeypot folder not found.", "error")
        return

    os.makedirs(BACKUP, exist_ok=True)
    files = _collect_files()

    for src in files:
        try:
            with open(src, "rb") as fh:
                data = fh.read()

            # Pad small files with random bytes to push entropy over 7.5
            if len(data) < 4096:
                data = data + os.urandom(4096 - len(data))

            # Backup original
            with open(src, "rb") as fh:
                original = fh.read()
            backup_path = os.path.join(BACKUP, os.path.basename(src))
            with open(backup_path, "wb") as b:
                b.write(original)

            encrypted = xor_encrypt_decrypt(data)
            with open(src, "wb") as fh:
                fh.write(encrypted)

            try:
                os.rename(src, src + ".fake")
            except Exception:
                pass

        except Exception as e:
            alerting.log_both(f"Ransomware attack failed for {os.path.basename(src)}: {e}", "error")

    alerting.log_both("Ransomware simulation completed.", "info")


# ============================================================
# 2. FILE TAMPERING  →  MEDIUM
# ============================================================
def attack_file_tampering():
    """
    Appends plaintext to each file — hash changes, entropy stays low.
    Triggers: File Tampering (MEDIUM)
    """
    if not os.path.exists(HONEYPOT):
        alerting.log_both("Honeypot folder not found.", "error")
        return

    os.makedirs(BACKUP, exist_ok=True)
    files = _collect_files()

    if not files:
        alerting.log_both("No files to tamper.", "warning")
        return

    for src in files:
        try:
            with open(src, "rb") as fh:
                original = fh.read()

            backup_path = os.path.join(BACKUP, os.path.basename(src))
            with open(backup_path, "wb") as b:
                b.write(original)

            tamper_payload = (
                b"\n\n--- FILE TAMPERED ---\n"
                b"Your files have been accessed and modified.\n"
                b"This is a honeypot test of File Tampering detection.\n"
                b"--- END TAMPER MARKER ---\n"
            )
            with open(src, "wb") as fh:
                fh.write(original + tamper_payload)

        except Exception as e:
            alerting.log_both(f"Tamper failed for {os.path.basename(src)}: {e}", "error")

    alerting.log_both("File tampering simulation completed.", "info")


# ============================================================
# 3. FILE DROP (NORMAL)  →  MEDIUM
# ============================================================
def attack_file_drop_normal():
    """
    Drops a plain .txt file into the honeypot.
    Triggers: Suspicious File Drop (MEDIUM)
    """
    if not os.path.exists(HONEYPOT):
        alerting.log_both("Honeypot folder not found.", "error")
        return

    drop_path = os.path.join(HONEYPOT, "RANSOM_NOTE.txt")
    try:
        with open(drop_path, "w", encoding="utf-8") as f:
            f.write(
                "YOUR FILES HAVE BEEN ENCRYPTED\n"
                "=============================\n"
                "This is a honeypot test - File Drop (Normal) simulation.\n"
                "Detection expected: Suspicious File Drop (Medium severity)\n"
            )
        alerting.log_both("File drop (normal) simulation completed.", "info")
    except Exception as e:
        alerting.log_both(f"File drop (normal) failed: {e}", "error")


# ============================================================
# 4. FILE DROP (MALICIOUS)  →  HIGH
# ============================================================
def attack_file_drop_malicious():
    """
    Drops a fake .exe into the honeypot.
    Triggers: Suspicious File Drop (HIGH)
    """
    if not os.path.exists(HONEYPOT):
        alerting.log_both("Honeypot folder not found.", "error")
        return

    drop_path = os.path.join(HONEYPOT, "payload_dropper.exe")
    try:
        with open(drop_path, "wb") as f:
            f.write(b"MZ" + b"\x00" * 58 + b"PE\x00\x00" + b"\xFF" * 200)
        alerting.log_both("File drop (malicious .exe) simulation completed.", "info")
    except Exception as e:
        alerting.log_both(f"File drop (malicious) failed: {e}", "error")


# ============================================================
# 5. DATA EXFILTRATION  →  HIGH
# ============================================================
def attack_data_exfiltration():
    if not os.path.exists(HONEYPOT):
        alerting.log_both("Honeypot folder not found.", "error")
        return

    files = _collect_files()
    if not files:
        alerting.log_both("No files available for exfiltration simulation.", "warning")
        return

    alerting.log_both("Data exfiltration simulation: rapidly reading all files...", "info")

    exfil_state.reset()   # start fresh

    count = 0
    for _ in range(2):   # two passes to reliably exceed threshold of 5
        for f in files:
            try:
                with open(f, "rb") as fh:
                    fh.read()
                exfil_state.increment()
                count += 1
                time.sleep(0.15)
            except Exception as e:
                alerting.log_both(f"Exfil read failed for {os.path.basename(f)}: {e}", "warning")

    alerting.log_both(f"Data exfiltration simulation completed. {count} reads.", "info")

# ============================================================
# LEGACY WRAPPER
# ============================================================
def attack_honeypot():
    attack_ransomware()


# ============================================================
# RESTORE
# ============================================================
def restore_files():
    """Restore all honeypot files from backup. Cleans up dropped files too."""
    try:
        monitoring.stop_monitoring()
        alerting.log_both("Monitoring stopped for restoration.", "info")
    except Exception as e:
        alerting.log_both(f"Failed to stop monitoring: {e}", "error")

    # Remove dropped files from File Drop simulations
    for dropped in ("RANSOM_NOTE.txt", "payload_dropper.exe"):
        dp = os.path.join(HONEYPOT, dropped)
        if os.path.exists(dp):
            try:
                os.remove(dp)
                alerting.log_both(f"Removed dropped file: {dropped}", "info")
            except Exception as e:
                alerting.log_both(f"Could not remove {dropped}: {e}", "warning")

    if not os.path.exists(BACKUP):
        alerting.log_both("No backup folder found — nothing to restore.", "warning")
        return

    restored_count = 0
    skipped_files  = []

    for root, _, files in os.walk(BACKUP):
        rel_path    = os.path.relpath(root, BACKUP)
        restore_dir = os.path.join(HONEYPOT, rel_path)
        os.makedirs(restore_dir, exist_ok=True)

        for f in files:
            backup_src   = os.path.join(root, f)
            honeypot_dst = os.path.join(restore_dir, f)
            fake_path    = honeypot_dst + ".fake"

            for attempt in range(5):
                try:
                    with open(backup_src, "rb") as fh:
                        original_data = fh.read()

                    if os.path.exists(fake_path):
                        try:
                            os.remove(fake_path)
                        except PermissionError:
                            time.sleep(0.5)
                            continue
                    elif os.path.exists(honeypot_dst):
                        try:
                            os.remove(honeypot_dst)
                        except PermissionError:
                            time.sleep(0.5)
                            continue

                    with open(honeypot_dst, "wb") as fh:
                        fh.write(original_data)

                    restored_count += 1
                    break

                except PermissionError:
                    alerting.log_both(f"{f} locked, retrying ({attempt+1}/5)...", "warning")
                    time.sleep(1)
                except Exception as e:
                    alerting.log_both(f"Failed to restore {f}: {e}", "error")
                    skipped_files.append(f)
                    break

    time.sleep(2)

    for attempt in range(5):
        try:
            if os.path.exists(BACKUP):
                shutil.rmtree(BACKUP)
            alerting.log_both("Backup folder cleaned.", "info")
            break
        except PermissionError:
            time.sleep(1)
        except Exception as e:
            alerting.log_both(f"Cleanup failed: {e}", "warning")
            break

    try:
        with open("live_stats.json", "w") as f:
            f.write("{}")
    except Exception:
        pass

    time.sleep(2)

    msg = f"Restored {restored_count} files."
    if skipped_files:
        msg += f" Skipped {len(skipped_files)} locked files."
    alerting.log_both(msg, "info")