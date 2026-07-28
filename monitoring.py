import threading
import detection
import alerting
import logging

# ================= CONFIG =================
LOG_FILE = "honeypot_alerts.log"

logging.basicConfig(
    filename=LOG_FILE,
    filemode="a",
    format="%(asctime)s - %(levelname)s - %(message)s",
    level=logging.INFO
)

# ================= MONITORING CONTROL =================
_monitor_thread = None
_stop_flag = threading.Event()


def _run_loop():
    """Internal thread loop that runs the honeypot detection logic."""
    try:
        logging.info("Honeypot monitoring thread started.")
        detection.run_honeypot(lambda: _stop_flag.is_set())
    except Exception as e:
        logging.error(f"Monitoring loop error: {e}")
    finally:
        logging.info("Honeypot monitoring thread exited.")


def start_monitoring():
    """Starts the honeypot monitoring thread if not already running."""
    global _monitor_thread, _stop_flag

    if _monitor_thread and _monitor_thread.is_alive():
        logging.warning("Monitoring already running.")
        return _monitor_thread

    alerting.MONITORING_ACTIVE = True
    alerting._alerted_reasons.clear()   # reset dedup for fresh session
    alerting._last_alert_time = 0.0
    _stop_flag.clear()
    _monitor_thread = threading.Thread(target=_run_loop, daemon=True)
    _monitor_thread.start()
    logging.info("Monitoring started.")
    return _monitor_thread


def stop_monitoring():
    """Stops the honeypot monitoring thread safely and completely."""
    global _monitor_thread, _stop_flag

    alerting.MONITORING_ACTIVE = False# suppress alerts immediately

    alerting._alerted_reasons.clear()   # reset dedup
    alerting._last_alert_time = 0.0  
    if not _monitor_thread or not _monitor_thread.is_alive():
        logging.info("Monitoring not active or already stopped.")
        return

    _stop_flag.set()
    logging.info("Stop signal sent to monitoring thread...")

    _monitor_thread.join(timeout=5)
    if _monitor_thread.is_alive():
        logging.warning("⚠️ Monitoring thread did not exit cleanly!")
    else:
        logging.info("✅ Monitoring stopped completely and safely.")

    _monitor_thread = None