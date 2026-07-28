"""
report_generator.py
Generates a self-contained HTML report of all honeypot attacks
in the last N hours (default 1 hour).

Usage:
    python report_generator.py             # last 1 hour
    python report_generator.py 3           # last 3 hours
    python report_generator.py 24          # last 24 hours
Or call generate_report() from ui.py.
"""

import os
import json
import time
from datetime import datetime
import webbrowser
import config

FULL_ATTACK_LOG = os.path.join(config.PROJECT_ROOT, "attack_history.json")
REPORT_OUT      = os.path.join(config.PROJECT_ROOT, "honeypot_report.html")


# ================================================================
# DATA LOADING
# ================================================================
def load_attacks(hours=1):
    """Return attacks from the last `hours` hours, newest first."""
    if not os.path.exists(FULL_ATTACK_LOG):
        return []
    try:
        with open(FULL_ATTACK_LOG, "r", encoding="utf-8") as f:
            history = json.load(f)
    except Exception:
        return []

    cutoff = time.time() - hours * 3600
    recent = [a for a in history if a.get("timestamp", 0) >= cutoff]
    return list(reversed(recent))  # newest first


# ================================================================
# STATS HELPERS
# ================================================================
def build_summary(attacks):
    if not attacks:
        return {
            "total": 0, "high": 0, "medium": 0, "low": 0,
            "max_score": 0.0, "avg_score": 0.0,
            "files_affected": 0, "unique_files": [],
            "attack_types": {}, "timeline": [],
        }

    high   = sum(1 for a in attacks if a.get("severity","").lower() == "high")
    medium = sum(1 for a in attacks if a.get("severity","").lower() == "medium")
    low    = sum(1 for a in attacks if a.get("severity","").lower() == "low")
    scores = [float(a.get("score", 0)) for a in attacks]

    unique_files = list({a.get("file","") for a in attacks if a.get("file","")})

    attack_types = {}
    for a in attacks:
        reason = a.get("reason", "Unknown")
        attack_types[reason] = attack_types.get(reason, 0) + 1

    # Timeline bucketed by minute
    timeline = {}
    for a in attacks:
        bucket = a.get("time","")[:16]  # "YYYY-MM-DD HH:MM"
        timeline[bucket] = timeline.get(bucket, 0) + 1
    timeline_sorted = sorted(timeline.items())

    return {
        "total":          len(attacks),
        "high":           high,
        "medium":         medium,
        "low":            low,
        "max_score":      round(max(scores), 2),
        "avg_score":      round(sum(scores) / len(scores), 2),
        "files_affected": len(unique_files),
        "unique_files":   unique_files,
        "attack_types":   attack_types,
        "timeline":       timeline_sorted,
    }


# ================================================================
# HTML GENERATION
# ================================================================
SEV_COLOR = {"high": "#ff4444", "medium": "#ffaa00", "low": "#44cc88"}
SEV_BG    = {"high": "#2d0808", "medium": "#2d1f00", "low": "#0a2d1a"}


def _badge(sev):
    c = SEV_COLOR.get(sev.lower(), "#888")
    return (f'<span style="background:{c};color:#fff;padding:2px 8px;'
            f'border-radius:4px;font-size:11px;font-weight:bold;">'
            f'{sev.upper()}</span>')


def _score_bar(score):
    pct   = min(int(score), 100)
    color = "#ff4444" if score >= 70 else "#ffaa00" if score >= 40 else "#44cc88"
    return (
        f'<div style="background:#222;border-radius:4px;height:8px;'
        f'width:100px;display:inline-block;vertical-align:middle;">'
        f'<div style="background:{color};width:{pct}px;height:8px;'
        f'border-radius:4px;"></div></div>'
        f'<span style="margin-left:6px;font-size:12px;">{score}</span>'
    )


def generate_html(attacks, summary, hours, generated_at):

    # ── Timeline sparkline ────────────────────────────────────────
    tl_labels = [t for t, _ in summary["timeline"]]
    tl_vals   = [v for _, v in summary["timeline"]]
    tl_max    = max(tl_vals) if tl_vals else 1

    sparkline_bars = ""
    for label, val in zip(tl_labels, tl_vals):
        h = max(4, int(val / tl_max * 60))
        sparkline_bars += (
            f'<div title="{label}: {val} event(s)" '
            f'style="display:inline-block;width:14px;height:{h}px;'
            f'background:#00cfcf;margin:1px;border-radius:2px 2px 0 0;'
            f'vertical-align:bottom;"></div>'
        )

    # ── Attack type rows ──────────────────────────────────────────
    type_rows = ""
    for reason, count in sorted(summary["attack_types"].items(), key=lambda x: -x[1]):
        pct = round(count / summary["total"] * 100) if summary["total"] else 0
        bar_w = min(pct * 2, 200)
        type_rows += f"""
        <tr>
          <td style="padding:6px 10px;">{reason}</td>
          <td style="padding:6px 10px;text-align:center;">{count}</td>
          <td style="padding:6px 10px;">
            <div style="background:#333;border-radius:3px;height:10px;width:200px;display:inline-block;">
              <div style="background:#00cfcf;width:{bar_w}px;height:10px;border-radius:3px;"></div>
            </div>
            <span style="margin-left:6px;font-size:11px;">{pct}%</span>
          </td>
        </tr>"""

    # ── Files affected rows ───────────────────────────────────────
    file_rows = ""
    for fp in summary["unique_files"]:
        fname = os.path.basename(fp) if fp else "—"
        file_rows += f"""
        <tr>
          <td style="padding:5px 10px;font-family:monospace;font-size:12px;">{fname}</td>
          <td style="padding:5px 10px;font-size:11px;color:#888;">{fp}</td>
        </tr>"""

    # ── Event rows ────────────────────────────────────────────────
    event_rows = ""
    for a in attacks:
        sev   = a.get("severity", "low").lower()
        bg    = SEV_BG.get(sev, "#111")
        fname = a.get("file_name","") or os.path.basename(a.get("file","")) or "—"
        fpath = a.get("file","") or "—"
        score = float(a.get("score", 0))
        event_rows += f"""
        <tr style="background:{bg};border-bottom:1px solid #222;">
          <td style="padding:7px 10px;font-size:12px;white-space:nowrap;">{a.get("time","—")}</td>
          <td style="padding:7px 10px;">{_badge(sev)}</td>
          <td style="padding:7px 10px;font-size:12px;">{a.get("reason","—")}</td>
          <td style="padding:7px 10px;font-family:monospace;font-size:12px;">{fname}</td>
          <td style="padding:7px 10px;font-size:11px;color:#777;max-width:260px;
                     overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"
              title="{fpath}">{fpath}</td>
          <td style="padding:7px 10px;">{_score_bar(score)}</td>
        </tr>"""

    # ── Verdict ───────────────────────────────────────────────────
    if summary["total"] == 0:
        vc, vi = "#44cc88", "✅"
        vt = "No attacks detected in this period. System was clean."
    elif summary["high"] > 0:
        vc, vi = "#ff4444", "🚨"
        vt = (f"{summary['high']} HIGH severity event(s) detected. "
              f"Immediate review recommended.")
    elif summary["medium"] > 0:
        vc, vi = "#ffaa00", "⚠️"
        vt = (f"{summary['medium']} MEDIUM severity event(s) detected. "
              f"Review advised.")
    else:
        vc, vi = "#44cc88", "ℹ️"
        vt = f"Only LOW severity events detected ({summary['low']} total)."

    no_events_msg = "<p style='color:#555;font-size:12px;'>No events in this period.</p>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Honeypot Security Report</title>
<style>
  *      {{ box-sizing:border-box; margin:0; padding:0; }}
  body   {{ background:#0d0d0d; color:#e0e0e0;
           font-family:"Segoe UI",Arial,sans-serif; font-size:14px; padding:30px; }}
  h1     {{ font-size:24px; color:#00cfcf; margin-bottom:4px; }}
  h2     {{ font-size:15px; color:#aaa; font-weight:normal; margin-bottom:24px; }}
  h3     {{ font-size:13px; color:#00cfcf; text-transform:uppercase;
           letter-spacing:1px; margin-bottom:10px; }}
  .section {{ background:#161616; border:1px solid #2a2a2a;
             border-radius:8px; padding:20px; margin-bottom:20px; }}
  .grid4   {{ display:grid; grid-template-columns:repeat(4,1fr);
             gap:14px; margin-bottom:16px; }}
  .box     {{ background:#1e1e1e; border:1px solid #2a2a2a;
             border-radius:8px; padding:16px; text-align:center; }}
  .val     {{ font-size:32px; font-weight:bold; }}
  .lbl     {{ font-size:11px; color:#888; margin-top:4px; text-transform:uppercase; }}
  .verdict {{ border-left:4px solid {vc}; padding:14px 18px;
             background:#1a1a1a; border-radius:4px; margin-bottom:20px; }}
  table    {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th       {{ text-align:left; padding:8px 10px; background:#1e1e1e; color:#888;
             font-size:11px; text-transform:uppercase; letter-spacing:0.5px;
             border-bottom:1px solid #333; }}
  tr:hover {{ background:#1c1c1c !important; }}
  .spark   {{ min-height:68px; display:flex; align-items:flex-end;
             padding:4px 0; flex-wrap:wrap; }}
  .footer  {{ color:#444; font-size:11px; text-align:center; margin-top:30px; }}
</style>
</head>
<body>

<h1>🛡 Ransomware Honeypot — Security Report</h1>
<h2>Period: Last {hours} hour{'s' if hours != 1 else ''}&nbsp;|&nbsp;Generated: {generated_at}</h2>

<div class="verdict">{vi} &nbsp;<strong>Overall Assessment:</strong> {vt}</div>

<div class="grid4">
  <div class="box"><div class="val" style="color:#e0e0e0;">{summary["total"]}</div><div class="lbl">Total Events</div></div>
  <div class="box"><div class="val" style="color:#ff4444;">{summary["high"]}</div><div class="lbl">High Severity</div></div>
  <div class="box"><div class="val" style="color:#ffaa00;">{summary["medium"]}</div><div class="lbl">Medium Severity</div></div>
  <div class="box"><div class="val" style="color:#44cc88;">{summary["low"]}</div><div class="lbl">Low Severity</div></div>
</div>
<div class="grid4">
  <div class="box"><div class="val" style="color:#00cfcf;">{summary["max_score"]}</div><div class="lbl">Peak Risk Score</div></div>
  <div class="box"><div class="val" style="color:#00cfcf;">{summary["avg_score"]}</div><div class="lbl">Avg Risk Score</div></div>
  <div class="box"><div class="val" style="color:#e0e0e0;">{summary["files_affected"]}</div><div class="lbl">Files Affected</div></div>
  <div class="box"><div class="val" style="color:#e0e0e0;">{len(summary["attack_types"])}</div><div class="lbl">Attack Types</div></div>
</div>

<div class="section">
  <h3>Event Timeline</h3>
  {"" if not tl_vals else
   f'<div class="spark">{sparkline_bars}</div>'
   f'<div style="font-size:11px;color:#555;margin-top:6px;">'
   f'{tl_labels[0] if tl_labels else ""} &rarr; {tl_labels[-1] if tl_labels else ""}'
   f' &nbsp;({len(tl_labels)} minute bucket(s))</div>'}
  {no_events_msg if not tl_vals else ""}
</div>

<div class="section">
  <h3>Attack Type Breakdown</h3>
  {no_events_msg if not type_rows else
   f"<table><thead><tr><th>Attack Type</th><th>Count</th><th>Share</th></tr></thead>"
   f"<tbody>{type_rows}</tbody></table>"}
</div>

<div class="section">
  <h3>Files Affected ({summary["files_affected"]})</h3>
  {no_events_msg if not file_rows else
   f"<table><thead><tr><th>File Name</th><th>Full Path</th></tr></thead>"
   f"<tbody>{file_rows}</tbody></table>"}
</div>

<div class="section">
  <h3>All Events ({summary["total"]})</h3>
  {no_events_msg if not event_rows else
   f'''<table>
     <thead><tr>
       <th>Time</th><th>Severity</th><th>Reason</th>
       <th>File</th><th>Full Path</th><th>Risk Score</th>
     </tr></thead>
     <tbody>{event_rows}</tbody>
   </table>'''}
</div>

<div class="footer">
  Ransomware Honeypot Detection System &nbsp;|&nbsp;
  Report covers {hours}h window ending {generated_at}
</div>
</body>
</html>"""
    return html


# ================================================================
# MAIN ENTRY POINT
# ================================================================
def generate_report(hours=1, open_browser=True):
    """
    Generate HTML report for the last `hours` hours.
    Saves to honeypot_report.html and optionally opens in browser.
    Returns (output_path, summary_dict).
    """
    attacks      = load_attacks(hours)
    summary      = build_summary(attacks)
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    html         = generate_html(attacks, summary, hours, generated_at)

    with open(REPORT_OUT, "w", encoding="utf-8") as f:
        f.write(html)

    if open_browser:
        webbrowser.open(f"file:///{REPORT_OUT.replace(os.sep, '/')}")

    return REPORT_OUT, summary


if __name__ == "__main__":
    import sys
    hours = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    path, summary = generate_report(hours)
    print(f"Report saved: {path}")
    print(f"Events in last {hours}h: {summary['total']}  "
          f"(H:{summary['high']} M:{summary['medium']} L:{summary['low']})")