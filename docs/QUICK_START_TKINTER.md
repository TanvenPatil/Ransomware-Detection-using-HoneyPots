# 🚀 Quick Start Guide - Ransomware Honeypot (Tkinter UI)

## ⚡ 30-Second Setup

```bash
# 1. Extract ZIP
unzip ransomware_honeypot_tkinter.zip
cd ransomware_honeypot_tkinter

# 2. Install dependencies
pip install -r requirements.txt

# 3. Setup honeypot
python setup_honeypot.py

# 4. Launch dashboard
python ui.py
```

**Done!** A beautiful desktop window opens.

---

## 🎮 First-Time Usage

### 1. Start Monitoring
- Click **"▶ Start Monitoring"** button
- Status changes to "Monitoring..."
- Charts begin updating every 2 seconds

### 2. Test Detection
- Click **"⚠ Simulate Attack"**
- Watch entropy chart turn RED
- See alerts in "Recent attacks" panel
- Log box fills with detection messages

### 3. Restore Files
- Click **"🧩 Restore Files"**
- Wait for completion message
- Files return to normal state

### 4. Stop Monitoring
- Click **"⏹ Stop Monitoring"**
- Charts stop updating
- Status shows "Stopped"

---

## 📊 What You'll See

### Alert Banner (Top)
- 🟢 Green = "System Secure" (Low risk)
- 🟠 Yellow = "Medium Severity" (Score 40-69)
- 🔴 Red = "HIGH SEVERITY" (Score 70+)

### Control Panel
- **Start/Stop** - Toggle monitoring
- **Simulate Attack** - Test ransomware detection
- **Restore Files** - Recover encrypted files
- **Checkboxes** - Enable/disable alerts

### Recent Attacks Panel
Shows last 5 attacks with:
- Timestamp
- Severity (HIGH/MEDIUM/LOW)
- Attack type
- Affected file
- Risk score

### Activity Graphs (Bottom)
**Left Chart - File Entropy:**
- Cyan line = Normal (< 7.5)
- Red line = Encrypted (≥ 7.5)
- Y-axis: 0-8 bits per byte

**Right Chart - Access Frequency:**
- Orange line = File accesses
- Spikes indicate rapid reads
- Y-axis: Number of accesses

---

## 🔬 Evaluation

Test the entire system:

```bash
python evaluate_project.py
```

This runs 25+ tests covering:
- ✅ Setup verification
- ✅ Detection accuracy
- ✅ Alert system
- ✅ Risk scoring
- ✅ Performance benchmarks
- ✅ Integration tests
- ✅ Security checks

Results saved to `evaluation_results.json`.

---

## 📝 Essential Commands

### Setup
```bash
pip install -r requirements.txt    # Install dependencies
python setup_honeypot.py           # Create honeypot folder
```

### Run
```bash
python ui.py                       # Launch desktop GUI
```

### Test
```bash
python test_attack_detection.py 1  # Data exfiltration
python test_attack_detection.py 2  # File tampering
python test_attack_detection.py 3  # Suspicious drop
python test_attack_detection.py 4  # .exe detection
python test_attack_detection.py all # All tests
```

### Evaluate
```bash
python evaluate_project.py         # Comprehensive testing
```

---

## ⚙️ Quick Configuration

### Change Honeypot Location
```bash
# Windows
set HONEYPOT_FOLDER=C:\custom\path

# Linux/Mac
export HONEYPOT_FOLDER=/custom/path
```

### Enable Email Alerts
```bash
set HONEYPOT_SMTP_USER=your-email@gmail.com
set HONEYPOT_SMTP_PASS=your-app-password
set HONEYPOT_EMAIL_TO=alerts@example.com
```

### Adjust Sensitivity
Edit `detection.py`:
```python
ENTROPY_SUSPECT = 7.5    # Higher = fewer alerts
ACCESS_THRESHOLD = 5     # Higher = fewer alerts
```

---

## 🐛 Common Issues

| Problem | Solution |
|---------|----------|
| "No module named 'ttkbootstrap'" | `pip install ttkbootstrap matplotlib` |
| Charts not updating | Click "Start Monitoring" first |
| Window too small | Edit `ui.py` line 29: `size=(1200,800)` |
| Permission denied | Run as admin or change honeypot location |

---

## 📁 Project Files

| File | Purpose |
|------|---------|
| `ui.py` | 🖥️ Desktop GUI dashboard |
| `config.py` | Configuration |
| `detection.py` | Detection engine |
| `alerting.py` | Alert system |
| `monitoring.py` | Thread control |
| `risk_scoring.py` | AI scoring |
| `setup_honeypot.py` | Creates honeypot |
| `ransomware_fake.py` | Attack simulator |
| `test_attack_detection.py` | Test suite |
| `evaluate_project.py` | 🔬 Evaluation script |

---

## 🎯 Attack Detection

| Type | Trigger | Chart Indicator |
|------|---------|----------------|
| Ransomware | Entropy > 7.5 | Entropy line turns RED |
| Data Exfiltration | ≥5 reads in 10s | Access line spikes |
| File Tampering | Hash changed | Alert in logs |
| Suspicious Drop | New .exe file | HIGH severity alert |

---

## ✅ Quick Checklist

**Setup:**
- [ ] Python 3.7+ installed
- [ ] Dependencies installed (`pip install -r requirements.txt`)
- [ ] Honeypot created (`python setup_honeypot.py`)

**First Use:**
- [ ] UI launched (`python ui.py`)
- [ ] Monitoring started (click "▶ Start")
- [ ] Test run (click "⚠ Simulate")
- [ ] Alerts visible in Recent Attacks
- [ ] Charts updating in real-time

**Evaluation:**
- [ ] Run `python evaluate_project.py`
- [ ] All tests passed
- [ ] Results saved to `evaluation_results.json`

---

## 🎓 Tips

1. **Keep UI visible** - Charts update automatically
2. **Watch entropy chart** - Red = immediate attention
3. **Test weekly** - Click "Simulate Attack"
4. **Restore after testing** - Clean slate for real monitoring
5. **Disable dangerous options** - Leave Kill/Shutdown OFF
6. **Run evaluation** - Verify everything works

---

## 📞 Need Help?

1. Check `README.md` for detailed documentation
2. Run `python evaluate_project.py` to test system
3. Review `honeypot_alerts.log` for errors
4. Verify all dependencies: `pip list`

---

**🎉 You're ready to go!**

Just run `python ui.py` and click "Start Monitoring"!

---

## 📊 Example Workflow

```bash
# Day 1: Setup
pip install -r requirements.txt
python setup_honeypot.py
python evaluate_project.py    # Verify everything works

# Day 2: Start monitoring
python ui.py
# Click "Start Monitoring"
# Leave window open

# Week 1: Test detection
# Click "Simulate Attack"
# Watch alerts appear
# Click "Restore Files"

# Monthly: Re-evaluate
python evaluate_project.py
# Check all tests still pass
```

---

**Ready to protect your system with beautiful real-time monitoring!** 🛡️
