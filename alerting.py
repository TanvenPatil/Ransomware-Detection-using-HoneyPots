import os
import time
import logging
import threading
import json
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

try:
    import ctypes
except ImportError:
    ctypes = None

try:
    import winsound
except ImportError:
    winsound = None

try:
    import psutil
except ImportError:
    psutil = None

import config

# ================= CONFIG =================
HONEYPOT_FOLDER = config.HONEYPOT_FOLDER
LOG_FILE = "honeypot_alerts.log"
RECENT_ATTACKS_FILE = os.path.join(config.PROJECT_ROOT, "recent_attacks.json")
FULL_ATTACK_LOG     = os.path.join(config.PROJECT_ROOT, "attack_history.json")
MAX_RECENT_ATTACKS = 10

ENABLE_POPUP = True
ENABLE_EMAIL = True
ENABLE_KILL = False  # ⚠️ Dangerous - disabled by default
ENABLE_SHUTDOWN = False  # ⚠️ Dangerous - disabled by default

# Set to False when monitoring is stopped — suppresses all alerts
MONITORING_ACTIVE = False
_alerted_reasons  = set()
_last_alert_time  = 0.0
ALERT_COOLDOWN_S  = 10  
# Email: set env vars HONEYPOT_SMTP_USER, HONEYPOT_SMTP_PASS, HONEYPOT_EMAIL_TO to enable
SMTP_HOST = os.environ.get("HONEYPOT_SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("HONEYPOT_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("HONEYPOT_SMTP_USER", "")
SMTP_PASS = os.environ.get("HONEYPOT_SMTP_PASS", "")
EMAIL_TO = os.environ.get("HONEYPOT_EMAIL_TO", "")

# ================= LOGGING =================
logging.basicConfig(
    filename=LOG_FILE,
    filemode="a",
    format="%(asctime)s - %(levelname)s - %(message)s",
    level=logging.INFO
)

def log_both(msg, level="warning"):
    """Print and log a message."""
    print(msg)
    getattr(logging, level, logging.warning)(msg)


def record_attack(reason, evidence=None, severity="medium", score=0.0):
    """Append this attack to recent_attacks.json (capped) and attack_history.json (full log)."""
    try:
        attack = {
            "reason":    reason,
            "file":      evidence or "",
            "file_name": os.path.basename(evidence) if evidence else "",
            "severity":  severity,
            "time":      time.strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp": time.time(),
            "score":     round(float(score), 2),
        }

        # recent_attacks.json — capped at MAX_RECENT_ATTACKS for UI
        attacks = []
        if os.path.exists(RECENT_ATTACKS_FILE):
            try:
                with open(RECENT_ATTACKS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    attacks = data.get("attacks", [])
            except Exception as e:
                log_both(f"Failed to read existing attacks: {e}", "warning")
        attacks.append(attack)
        attacks = attacks[-MAX_RECENT_ATTACKS:]
        with open(RECENT_ATTACKS_FILE, "w", encoding="utf-8") as f:
            json.dump({"attacks": attacks}, f, indent=2)

        # attack_history.json — full persistent log for reports
        history = []
        if os.path.exists(FULL_ATTACK_LOG):
            try:
                with open(FULL_ATTACK_LOG, "r", encoding="utf-8") as f:
                    history = json.load(f)
            except Exception:
                history = []
        history.append(attack)
        with open(FULL_ATTACK_LOG, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)

    except Exception as e:
        log_both(f"Failed to record attack: {e}", "error")


# ================= ALERT UTILITIES =================
def popup_alert(title, message):
    """Show a Windows popup alert in a daemon thread with a 10s auto-close timeout.
    Running in a thread means Ctrl+C and stop_monitoring() are never blocked by the dialog.
    MessageBoxTimeoutW auto-closes after timeout milliseconds.
    """
    if not ENABLE_POPUP:
        return

    if ctypes is None:
        log_both("⚠️ ctypes not available - popup disabled", "warning")
        return

    def _show():
        try:
            if not MONITORING_ACTIVE:
                return  # monitoring was stopped before thread even ran
            # Use MessageBoxTimeoutW so the popup auto-closes after 10 seconds
            # even if the user ignores it or Ctrl+C is pressed.
            MessageBoxTimeout = ctypes.windll.user32.MessageBoxTimeoutW
            MessageBoxTimeout.restype = ctypes.c_int
            TIMEOUT_MS = 30_000  # 10 seconds
            MessageBoxTimeout(0, message, title, 0x40, 0, TIMEOUT_MS)
        except AttributeError:
            # MessageBoxTimeoutW not available (very rare) — fall back to standard popup
            try:
                if MONITORING_ACTIVE:
                    ctypes.windll.user32.MessageBoxW(0, message, title, 0x40)
            except Exception as e:
                log_both(f"Popup fallback failed: {e}", "error")
        except Exception as e:
            log_both(f"Popup failed: {e}", "error")

    threading.Thread(target=_show, daemon=True).start()


def beep_alert(severity="low"):
    """Play beeps with different patterns based on severity."""
    if winsound is None:
        log_both("⚠️ winsound not available - audio alerts disabled", "info")
        return
    
    def _beep():
        try:
            duration = 5  # seconds for high/medium
            end_time = time.time() + duration

            if severity == "high":
                # 🔴 High-risk alert: fast escalating tones
                while time.time() < end_time:
                    for freq in [800, 1000, 1200, 1400, 1600, 1800]:
                        winsound.Beep(freq, 120)
                        time.sleep(0.03)

            elif severity == "medium":
                # 🟠 Medium-risk alert: rhythmic pulses
                while time.time() < end_time:
                    winsound.Beep(1000, 250)
                    time.sleep(0.2)

            else:
                # 🟢 Low-risk: single notification tone
                winsound.Beep(750, 500)

        except Exception as e:
            log_both(f"Beep failed: {e}", "error")

    threading.Thread(target=_beep, daemon=True).start()


def send_email(subject, body):
    """Send alert email. Requires env vars HONEYPOT_SMTP_USER, HONEYPOT_SMTP_PASS, HONEYPOT_EMAIL_TO."""
    if not ENABLE_EMAIL or not SMTP_USER or not SMTP_PASS or not EMAIL_TO:
        return
    try:
        msg = MIMEMultipart()
        msg["From"] = SMTP_USER
        msg["To"] = EMAIL_TO
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as s:
            s.starttls()
            s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
        log_both("📧 Email sent successfully.", "info")
    except Exception as e:
        log_both(f"❌ Email sending failed: {e}", "error")


def get_related_processes(folder):
    """Identify processes accessing the honeypot folder."""
    if psutil is None:
        return []
    
    procs = []
    try:
        for p in psutil.process_iter(attrs=["pid", "name"]):
            try:
                for f in p.open_files():
                    if f.path and os.path.exists(folder):
                        try:
                            if os.path.commonpath([folder, f.path]) == os.path.commonpath([folder]):
                                procs.append(f"{p.info['name']} (PID {p.pid})")
                        except ValueError:
                            continue
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
            except Exception:
                continue
    except Exception as e:
        log_both(f"Failed to get related processes: {e}", "warning")
    
    return procs


# ================= MAIN ALERT FUNCTION =================
def respond_to_attack(reason, evidence=None, severity="medium"):
    """Main centralized handler for honeypot alerts."""
    if not MONITORING_ACTIVE:
        return  # Monitoring stopped — suppress all alerts

    try:
        import risk_scoring
        from detection import calculate_entropy
    except ImportError as e:
        log_both(f"Failed to import modules: {e}", "error")
        record_attack(reason, evidence, severity, 0.0)
        return

    title = f"HONEYPOT ALERT – {severity.upper()} SEVERITY"
    lines = [f"Reason: {reason}"]
    if evidence:
        lines.append(f"File: {evidence}")
    
    procs = get_related_processes(HONEYPOT_FOLDER)
    if procs:
        lines.append("Processes:")
        lines.extend(procs[:5])
    
    body = "\n".join(lines)

    # --- Compute risk-based features ---
    try:
        entropy = 0.0
        old_size = new_size = 0

        if evidence and os.path.exists(evidence):
            try:
                with open(evidence, "rb") as f:
                    data = f.read(8192)
                entropy = calculate_entropy(data)
                st = os.stat(evidence)
                new_size = st.st_size
            except Exception as e:
                log_both(f"Entropy read failed: {e}", "error")

        access_count = len(procs)
        processes = len(procs)

        features = risk_scoring.extract_features(entropy, old_size, new_size, processes, access_count)
        result = risk_scoring.classify_event(features)

        score = result.get("score", 0.0)
        level = result.get("label", severity.title())

        # Never downgrade severity set by detection logic.
        # Risk scorer can upgrade (e.g. low → high) but not downgrade (e.g. high → low).
        

        log_both(f"{title}\n{body}\nRisk Score: {score:.2f} ({level})\n", "critical")

        title = f"HONEYPOT ALERT – {level.upper()} RISK"
        body += f"\n\n🧮 Risk Score: {score:.2f}\nSeverity: {level}"
        severity = level.lower()

        # Write score + label to live_stats.json so banner matches alert
        try:
            import json as _json
            stats_path = "live_stats.json"
            try:
                with open(stats_path, "r") as _f:
                    _stats = _json.load(_f)
            except Exception:
                _stats = {}
            _stats["score"] = round(score, 2)
            _stats["label"] = level
            with open(stats_path, "w") as _f:
                _json.dump(_stats, _f)
        except Exception:
            pass

        # Record for dashboard "attack happened" display
        record_attack(reason, evidence, severity, score)

        record_attack(reason, evidence, severity, score)

    except Exception as e:
        log_both(f"⚠️ Risk scoring failed: {e}", "error")
        record_attack(reason, evidence, severity, 0.0)

    # --- Notify based on severity ---
    global _alerted_reasons, _last_alert_time
    now = time.time()
    reason_key = reason.split(":")[0].strip().lower()  # e.g. "ransomware"
    already_alerted = (
        reason_key in _alerted_reasons or
        (now - _last_alert_time) < ALERT_COOLDOWN_S
    )

    if severity == "high":
        beep_alert("high")
        if not already_alerted:
            popup_alert(title, body)
            send_email(title, body)
            _alerted_reasons.add(reason_key)
            _last_alert_time = now

    elif severity == "medium":
        beep_alert("medium")
        if not already_alerted:
            popup_alert(title, body)
            send_email(title, body)
            _alerted_reasons.add(reason_key)
            _last_alert_time = now

    else:
        beep_alert("low")
        if not already_alerted:
            popup_alert(title, body)
            _alerted_reasons.add(reason_key)
            _last_alert_time = now
        log_both("Low risk detected – minimal alert triggered.", "info")

    # --- Optional system actions (DISABLED BY DEFAULT) ---
    if severity == "high":
        if ENABLE_KILL and psutil:
            log_both("⚠️ KILL mode enabled - terminating suspicious processes", "critical")
            for p in psutil.process_iter():
                try:
                    if p.pid in [int(s.split("PID ")[1].rstrip(")")) for s in procs if "PID" in s]:
                        p.terminate()
                except Exception:
                    pass
        
        if ENABLE_SHUTDOWN:
            log_both("⚠️ SHUTDOWN mode enabled - shutting down system", "critical")
            os.system("shutdown /s /t 10")