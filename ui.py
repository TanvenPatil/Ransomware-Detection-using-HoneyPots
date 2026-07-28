"""
Tkinter-based Dashboard UI for Ransomware Honeypot
Run with: python ui.py
"""

import threading
import queue
import tkinter as tk
import ttkbootstrap as ttk
from ttkbootstrap.constants import *
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
import time
import os
import json
import alerting
import monitoring
import ransomware_fake
import risk_scoring
import report_generator

LOG_FILE   = "honeypot_alerts.log"
STATS_FILE = "live_stats.json"
_log_queue = queue.Queue()


def _safe_read_log(n=20):
    try:
        with open(LOG_FILE, "r", errors="ignore") as f:
            return f.readlines()[-n:]
    except Exception:
        return []


def _safe_read_stats():
    try:
        with open(STATS_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}


class HoneypotDashboard(ttk.Window):
    def __init__(self):
        super().__init__(
            title="Ransomware Honeypot Dashboard",
            themename="cyborg",
            size=(1150, 780),
            resizable=(True, True),
        )
        self.monitoring      = False
        self.entropy_data    = []
        self.access_data     = []
        self.timestamps      = []
        self.theme_dark      = "dark" in self.style.theme_use().lower()
        self.update_task     = None
        self._last_log_size  = 0

        self.create_ui()

    # ================================================================
    # UI LAYOUT
    # ================================================================
    def create_ui(self):
        bg  = "#0e0e0e" if self.theme_dark else "#f8f8f8"
        cfg = "#00ffff" if self.theme_dark else "#004080"

        # ── Title ────────────────────────────────────────────────────
        ttk.Label(
            self,
            text="🛡  Ransomware Honeypot Dashboard",
            font=("Segoe UI", 18, "bold"),
        ).pack(pady=(10, 4))

        # ── Alert Banner ─────────────────────────────────────────────
        '''#self.alert_banner = ttk.Label(
            self,
            text="System Secure",
            font=("Segoe UI", 12, "bold"),
            anchor="center",
            bootstyle=SUCCESS,
        )
        #self.alert_banner.pack(fill=X, padx=14, pady=(0, 4))'''

        # ── Controls ─────────────────────────────────────────────────
        ctrl = ttk.Frame(self)
        ctrl.pack(pady=6)

        self.start_btn = ttk.Button(
            ctrl, text="▶  Start Monitoring",
            bootstyle=SUCCESS, width=18, command=self.toggle_monitor
        )
        self.start_btn.grid(row=0, column=0, padx=6)

        # Attack type dropdown
        self.attack_type_var = tk.StringVar(value="Ransomware")
        attack_type_menu = ttk.Combobox(
            ctrl,
            textvariable=self.attack_type_var,
            values=[
                "Ransomware",
                "File Tampering",
                "File Drop (Normal)",
                "File Drop (Malicious)",
                "Data Exfiltration",
            ],
            state="readonly",
            width=20,
        )
        attack_type_menu.grid(row=0, column=1, padx=4)

        self.attack_btn = ttk.Button(
            ctrl, text="⚡Simulate",
            bootstyle=DANGER, width=12, command=self.simulate_attack
        )
        self.attack_btn.grid(row=0, column=2, padx=4)

        self.restore_btn = ttk.Button(
            ctrl, text="🔄Restore Files",
            bootstyle=INFO, width=15, command=self.restore_files
        )
        self.restore_btn.grid(row=0, column=3, padx=6)

        self.report_btn = ttk.Button(
            ctrl, text="📋Generate Report",
            bootstyle="secondary", width=17, command=self.generate_report
        )
        self.report_btn.grid(row=0, column=4, padx=6)

        ttk.Separator(ctrl, orient=VERTICAL).grid(
            row=0, column=5, padx=10, sticky="ns"
        )

        self.email_var    = tk.BooleanVar(value=alerting.ENABLE_EMAIL)
        self.popup_var    = tk.BooleanVar(value=alerting.ENABLE_POPUP)
        self.kill_var     = tk.BooleanVar(value=alerting.ENABLE_KILL)
        self.shutdown_var = tk.BooleanVar(value=alerting.ENABLE_SHUTDOWN)

        for col, (txt, var, style) in enumerate([
            ("Email",     self.email_var,    "info"),
            ("Popup",     self.popup_var,    "info"),
            ("Kill Proc", self.kill_var,     "warning"),
            ("Shutdown",  self.shutdown_var, "danger"),
        ], start=6):
            ttk.Checkbutton(
                ctrl, text=txt, variable=var, bootstyle=style
            ).grid(row=0, column=col, padx=5)

        # ── Status label ─────────────────────────────────────────────
        '''self.status_lbl = ttk.Label(
            self, text="Status: Idle",
            font=("Segoe UI", 10), bootstyle=SECONDARY
        )
        self.status_lbl.pack(pady=(2, 6))'''

        # ── PanedWindow: log on top, charts on bottom ─────────────────
        pane = tk.PanedWindow(
            self,
            orient=tk.VERTICAL,
            sashrelief=tk.FLAT,
            sashwidth=6,
            bg="#2a2a2a" if self.theme_dark else "#cccccc",
        )
        pane.pack(fill=BOTH, expand=True, padx=14, pady=(0, 10))

        # ── Top pane: Recent Alerts ───────────────────────────────────
        log_outer = ttk.LabelFrame(pane, text="Recent Alerts", padding=8)
        self.log_box = tk.Text(
            log_outer,
            wrap="word",
            font=("Consolas", 9),
            bg="#0a0a0a" if self.theme_dark else "#f4f4f4",
            fg="#00ff88" if self.theme_dark else "#1a1a1a",
            insertbackground="white",
            relief="flat",
            borderwidth=0,
            state="disabled",
        )
        sb = ttk.Scrollbar(log_outer, command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=sb.set)
        sb.pack(side=RIGHT, fill=Y)
        self.log_box.pack(fill=BOTH, expand=True)
        pane.add(log_outer, minsize=160, height=220)

        # ── Bottom pane: Charts ───────────────────────────────────────
        chart_outer = ttk.LabelFrame(
            pane, text="Activity Graphs  (updates every 3 s)", padding=8
        )
        self._build_charts(chart_outer, bg, cfg)
        pane.add(chart_outer, minsize=220, height=300)

    # ── Chart construction ────────────────────────────────────────────
    def _build_charts(self, parent, bg, cfg):
        grid_col = "#2a2a2a" if self.theme_dark else "#e0e0e0"

        self.fig = Figure(dpi=95)
        self.fig.patch.set_facecolor(bg)

        self.ax_entropy = self.fig.add_subplot(1, 2, 1)
        self.ax_access  = self.fig.add_subplot(1, 2, 2)

        for ax, title in (
            (self.ax_entropy, "File Entropy (Shannon 0–8)"),
            (self.ax_access,  "Access Frequency (10 s window)"),
        ):
            ax.set_facecolor(bg)
            ax.set_title(title, color=cfg, fontsize=8, pad=6)
            ax.tick_params(colors=cfg, labelsize=7)
            ax.spines[:].set_color(grid_col)
            ax.grid(True, color=grid_col, linewidth=0.6, linestyle="--", alpha=0.7)
            for spine in ax.spines.values():
                spine.set_linewidth(0.5)

        self.ax_entropy.axhline(
            7.5, color="#ff4444", linewidth=0.8,
            linestyle=":", label="Threshold (7.5)"
        )
        self.ax_entropy.set_ylim(0, 8.2)
        self.ax_access.set_ylim(bottom=0)

        (self.entropy_line,) = self.ax_entropy.plot(
            [], [], color="#00cfcf", linewidth=1.8,
            marker="o", markersize=3, label="Entropy"
        )
        (self.access_line,) = self.ax_access.plot(
            [], [], color="#ffaa00", linewidth=1.8,
            marker="o", markersize=3, label="Accesses"
        )

        self.ax_entropy.legend(facecolor=bg, labelcolor=cfg, fontsize=7, framealpha=0.5)
        self.ax_access.legend(facecolor=bg,  labelcolor=cfg, fontsize=7, framealpha=0.5)
        self.fig.tight_layout(pad=2.0, w_pad=3.0)

        self.canvas = FigureCanvasTkAgg(self.fig, master=parent)
        self.canvas.get_tk_widget().pack(fill=BOTH, expand=True)

    # ================================================================
    # LOG HELPERS
    # ================================================================
    def _append_log(self, msg):
        self.log_box.config(state="normal")
        self.log_box.insert(tk.END, msg if msg.endswith("\n") else msg + "\n")
        self.log_box.see(tk.END)
        self.log_box.config(state="disabled")

    def _set_log_lines(self, lines):
        self.log_box.config(state="normal")
        self.log_box.delete(1.0, tk.END)
        self.log_box.insert(tk.END, "".join(lines))
        self.log_box.see(tk.END)
        self.log_box.config(state="disabled")

    # ================================================================
    # MONITORING
    # ================================================================
    def toggle_monitor(self):
        if not self.monitoring:
            self._start_monitoring()
        else:
            self._stop_monitoring()

    def _start_monitoring(self):
        alerting.ENABLE_EMAIL    = self.email_var.get()
        alerting.ENABLE_POPUP    = self.popup_var.get()
        alerting.ENABLE_KILL     = self.kill_var.get()
        alerting.ENABLE_SHUTDOWN = self.shutdown_var.get()
        try:
            monitoring.start_monitoring()
            self.monitoring = True
            self.start_btn.config(text="⏹  Stop Monitoring", bootstyle=DANGER)
            ##self.status_lbl.config(text="Status: Monitoring...", bootstyle=SUCCESS)
            ##self.alert_banner.config(text="Monitoring Active", bootstyle=SUCCESS)
            self.entropy_data.clear()
            self.access_data.clear()
            self.timestamps.clear()
            self._last_log_size = 0
            self._append_log("Honeypot monitoring started.\n")
            self.update_task = self.after(3000, self._update_dashboard)
        except Exception as e:
            self._append_log(f"Failed to start: {e}\n")
            #self.status_lbl.config(text="Error", bootstyle=DANGER)

    def _stop_monitoring(self):
        if self.update_task:
            self.after_cancel(self.update_task)
            self.update_task = None
        try:
            monitoring.stop_monitoring()
        except Exception as e:
            self._append_log(f"Stop error: {e}\n")
        self.monitoring = False
        self.start_btn.config(text="▶  Start Monitoring", bootstyle=SUCCESS)
        ##self.status_lbl.config(text="Status: Stopped", bootstyle=SECONDARY)
        ##self.alert_banner.config(text="Monitoring Stopped", bootstyle=SECONDARY)
        self._append_log("Monitoring stopped.\n")

    # ================================================================
    # ATTACK / RESTORE / REPORT
    # ================================================================
    def simulate_attack(self):
        attack_type = self.attack_type_var.get()
        self._append_log(f"Simulating: {attack_type}...\n")
        #self.status_lbl.config(text=f"Simulating {attack_type}...", bootstyle=WARNING)
        fn_map = {
            "Ransomware":            ransomware_fake.attack_ransomware,
            "File Tampering":        ransomware_fake.attack_file_tampering,
            "File Drop (Normal)":    ransomware_fake.attack_file_drop_normal,
            "File Drop (Malicious)": ransomware_fake.attack_file_drop_malicious,
            "Data Exfiltration":     ransomware_fake.attack_data_exfiltration,
        }
        fn = fn_map.get(attack_type, ransomware_fake.attack_ransomware)
        threading.Thread(target=fn, daemon=True).start()

    def restore_files(self):
        self._append_log("Restoring files...\n")
        #self.status_lbl.config(text="Restoring...", bootstyle=INFO)
        self.attack_btn.config(state="disabled")
        self.restore_btn.config(state="disabled")

        def _task():
            try:
                ransomware_fake.restore_files()
                self.after(0, lambda: self._restore_done(True))
            except Exception as e:
                self.after(0, lambda: self._restore_done(False, str(e)))

        threading.Thread(target=_task, daemon=True).start()

    def generate_report(self):
        self._append_log("Generating report for last 1 hour...\n")
        self.report_btn.config(state="disabled")

        def _task():
            try:
                path, summary = report_generator.generate_report(hours=1, open_browser=True)
                msg = (f"Report saved: {os.path.basename(path)}  |  "
                       f"{summary['total']} events  "
                       f"(H:{summary['high']} M:{summary['medium']} L:{summary['low']})\n")
                self.after(0, lambda: self._on_report_done(msg, True))
            except Exception as e:
                self.after(0, lambda: self._on_report_done(f"Report failed: {e}\n", False))

        threading.Thread(target=_task, daemon=True).start()

    def _on_report_done(self, msg, ok):
        self._append_log(msg)
        self.report_btn.config(state="normal")

    def _restore_done(self, ok, err=""):
        if ok:
            self._append_log("All files restored successfully.\n")
            #self.status_lbl.config(text="Files Restored", bootstyle=SUCCESS)
            #self.alert_banner.config(text="System Secure", bootstyle=SUCCESS)
        else:
            self._append_log(f"Restore failed: {err}\n")
            #self.status_lbl.config(text="Restore Error", bootstyle=DANGER)
        self.attack_btn.config(state="normal")
        self.restore_btn.config(state="normal")

    # ================================================================
    # DASHBOARD UPDATE LOOP
    # ================================================================
    def _update_dashboard(self):
        if not self.monitoring:
            return

        try:
            size = os.path.getsize(LOG_FILE)
            if size != self._last_log_size:
                self._last_log_size = size
                lines = _safe_read_log(25)
                if lines:
                    self._set_log_lines(lines)
        except Exception:
            pass

        stats = _safe_read_stats()
        if stats:
            try:
                entropy   = float(stats.get("entropy", 0))
                accesses  = int(stats.get("access_count", 0))
                timestamp = stats.get("timestamp", time.strftime("%H:%M:%S"))

                # Use score/label written directly by alerting.py if available
                # so banner always matches the actual alert — not a recalculation
                '''score = float(stats.get("score", -1))
                label = stats.get("label", "")

                if score < 0 or not label:
                    # No attack yet — calculate from current idle stats
                    features = risk_scoring.extract_features(entropy, 0, 0, 0, accesses)
                    result   = risk_scoring.classify_event(features)
                    label, score = result["label"], result["score"]

                if label == "High":
                    #self.alert_banner.config(
                        text=f"🚨  HIGH SEVERITY  |  Score: {score}", bootstyle=DANGER)
                    #self.status_lbl.config(text="High Severity Alert", bootstyle=DANGER)
                elif label == "Medium":
                    #self.alert_banner.config(
                        text=f"⚠   Medium Severity  |  Score: {score}", bootstyle=WARNING)
                    #self.status_lbl.config(text="Medium Severity", bootstyle=WARNING)
                else:
                    #self.alert_banner.config(
                        text=f"✅  System Stable  |  Score: {score}", bootstyle=SUCCESS)
                    #self.status_lbl.config(text="Status: Monitoring...", bootstyle=SUCCESS)
'''
                self.entropy_data.append(entropy)
                self.access_data.append(accesses)
                self.timestamps.append(timestamp)
                self._update_charts()
            except Exception:
                pass

        self.update_task = self.after(3000, self._update_dashboard)

    # ================================================================
    # CHART UPDATE
    # ================================================================
    def _update_charts(self):
        MAX = 20
        self.entropy_data = self.entropy_data[-MAX:]
        self.access_data  = self.access_data[-MAX:]
        self.timestamps   = self.timestamps[-MAX:]

        xs = list(range(len(self.entropy_data)))
        ecolor = "#ff3333" if (
            self.entropy_data and self.entropy_data[-1] >= 7.5
        ) else "#00cfcf"
        self.entropy_line.set_data(xs, self.entropy_data)
        self.entropy_line.set_color(ecolor)
        self.access_line.set_data(list(range(len(self.access_data))), self.access_data)

        self.ax_entropy.set_ylim(0, 8.2)
        self.ax_access.set_ylim(
            bottom=0, top=max(5, max(self.access_data, default=0) + 1)
        )

        n      = len(self.timestamps)
        ticks  = list(range(n))
        labels = [self.timestamps[i] if i % 4 == 0 else "" for i in range(n)]
        for ax in (self.ax_entropy, self.ax_access):
            ax.relim()
            ax.autoscale_view(scaley=False)
            ax.set_xticks(ticks)
            ax.set_xticklabels(labels, rotation=25, fontsize=6.5, ha="right")

        self.fig.tight_layout(pad=2.0, w_pad=3.0)
        self.canvas.draw_idle()


if __name__ == "__main__":
    app = HoneypotDashboard()
    app.mainloop()