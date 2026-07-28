"""
Test script to verify that each attack type is detected.

Prerequisites:
  1. Start the dashboard: python ui.py (if you have it)
  2. OR start monitoring: python run_monitoring.py
  3. Run this script: python test_attack_detection.py

Then run ONE test at a time and check logs/popups for the expected message.
"""
import os
import sys
import time

# Add project root so we can import config
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config

HONEYPOT = config.HONEYPOT_FOLDER


def test_data_exfiltration():
    """
    Data Exfiltration: rapid file reads.
    Detection needs >= 5 file accesses within 10 seconds (access time changes).
    """
    print("=" * 60)
    print("Testing DATA EXFILTRATION (rapid reads)...")
    print("=" * 60)
    print("  -> Opening/reading 6 honeypot files quickly...")
    if not os.path.exists(HONEYPOT):
        print("  ❌ ERROR: Honeypot folder not found.")
        print("  Run: python setup_honeypot.py")
        return
    files = []
    for root, _, names in os.walk(HONEYPOT):
        for f in names:
            if "_backup" in root or f.startswith("_"):
                continue
            path = os.path.join(root, f)
            base, ext = os.path.splitext(path)
            if ext.lower() in (".fake", ".encrypted", ".locked"):
                continue
            files.append(path)
    if len(files) < 5:
        print("  ❌ ERROR: Need at least 5 files in honeypot. Run setup_honeypot.py")
        return
    for path in files[:6]:
        try:
            with open(path, "rb") as f:
                f.read(1024)
        except Exception as e:
            print(f"  Skip {path}: {e}")
    print("  ✅ Done. Check logs/popups for: 'Data Exfiltration: Rapid file reads'")
    print("  Expected: High severity alert")
    print()


def test_file_tampering():
    """
    File Tampering: modify file content without encryption (hash change, normal entropy).
    """
    print("=" * 60)
    print("Testing FILE TAMPERING (modify content, no encryption)...")
    print("=" * 60)
    sample = os.path.join(HONEYPOT, "sample.txt")
    if not os.path.exists(sample):
        sample = None
        for root, _, names in os.walk(HONEYPOT):
            for f in names:
                if f.endswith(".txt") and "_backup" not in root and ".fake" not in f:
                    sample = os.path.join(root, f)
                    break
            if sample:
                break
    if not sample or not os.path.exists(sample):
        print("  ❌ ERROR: No .txt file found in honeypot.")
        return
    try:
        with open(sample, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        with open(sample, "w", encoding="utf-8") as f:
            f.write(content + "\n[TEST] File tampering check - added this line.")
    except Exception as e:
        print(f"  ❌ ERROR: {e}")
        return
    print("  ✅ Modified sample.txt (added a line).")
    print("  ✅ Check logs/popups for: 'File Tampering: Content modified without encryption'")
    print("  Expected: Medium severity alert")
    print("  Note: To restore, remove the added line or use Restore Files.")
    print()


def test_suspicious_file_drop_new():
    """
    Suspicious File Drop: new file created in honeypot.
    """
    print("=" * 60)
    print("Testing SUSPICIOUS FILE DROP (new file)...")
    print("=" * 60)
    if not os.path.exists(HONEYPOT):
        print("  ❌ ERROR: Honeypot folder not found.")
        return
    test_file = os.path.join(HONEYPOT, "test_dropped_file.txt")
    try:
        with open(test_file, "w", encoding="utf-8") as f:
            f.write("Test file for Suspicious File Drop detection.")
    except Exception as e:
        print(f"  ❌ ERROR: {e}")
        return
    print("  ✅ Created new file: honeypot/test_dropped_file.txt")
    print("  ✅ Check logs/popups for: 'Suspicious File Drop: New file created in honeypot'")
    print("  Expected: Medium severity alert")
    print("  Note: You can delete the file manually after testing.")
    print()


def test_suspicious_file_drop_extension():
    """
    Suspicious File Drop: file with suspicious extension (e.g. .exe).
    """
    print("=" * 60)
    print("Testing SUSPICIOUS FILE DROP (suspicious extension)...")
    print("=" * 60)
    if not os.path.exists(HONEYPOT):
        print("  ❌ ERROR: Honeypot folder not found.")
        return
    test_file = os.path.join(HONEYPOT, "fake_dropped.exe")
    try:
        with open(test_file, "wb") as f:
            f.write(b"not really an exe - test only")
    except Exception as e:
        print(f"  ❌ ERROR: {e}")
        return
    print("  ✅ Created new file: honeypot/fake_dropped.exe")
    print("  ✅ Check logs/popups for: 'Suspicious File Drop' (new file + suspicious ext)")
    print("  Expected: High severity alert")
    print("  Note: You can delete honeypot/fake_dropped.exe after testing.")
    print()


def test_ransomware_simulation():
    """
    Ransomware: encrypt files with high entropy.
    """
    print("=" * 60)
    print("Testing RANSOMWARE (full attack simulation)...")
    print("=" * 60)
    print("  ⚠️ This will encrypt all honeypot files!")
    confirm = input("  Type 'yes' to continue: ").strip().lower()
    if confirm != "yes":
        print("  Cancelled.")
        return
    
    try:
        from ransomware_fake import attack_honeypot
        attack_honeypot()
        print("  ✅ Ransomware attack simulated!")
        print("  ✅ Check logs/popups for: 'Ransomware: High-entropy modification (encryption)'")
        print("  Expected: High severity alerts for each file")
        print("  Note: Run restore with: python -c \"from ransomware_fake import restore_files; restore_files()\"")
    except Exception as e:
        print(f"  ❌ ERROR: {e}")
    print()


def main():
    print()
    print("=" * 60)
    print("RANSOMWARE HONEYPOT - ATTACK DETECTION TEST")
    print("=" * 60)
    print("Make sure monitoring is running before testing!")
    print("  Option 1: python ui.py (then click 'Start Monitoring')")
    print("  Option 2: python run_monitoring.py")
    print("=" * 60)
    print()

    tests = {
        "1": ("Data Exfiltration (rapid reads)", test_data_exfiltration),
        "2": ("File Tampering (modify content)", test_file_tampering),
        "3": ("Suspicious File Drop (new file)", test_suspicious_file_drop_new),
        "4": ("Suspicious File Drop (.exe extension)", test_suspicious_file_drop_extension),
        "5": ("Ransomware Simulation (encrypt all files)", test_ransomware_simulation),
    }

    if len(sys.argv) > 1:
        choice = sys.argv[1].strip().lower()
        if choice in tests:
            name, fn = tests[choice]
            fn()
            return
        if choice == "all":
            print("Running all non-destructive tests (skipping ransomware simulation)...")
            print()
            for i in range(1, 5):
                name, fn = tests[str(i)]
                fn()
                time.sleep(3)
            return

    print("Available tests:")
    print("  1. Data Exfiltration (rapid file reads)")
    print("  2. File Tampering (modify content)")
    print("  3. Suspicious File Drop (new file)")
    print("  4. Suspicious File Drop (.exe extension)")
    print("  5. Ransomware Simulation (⚠️ encrypts files)")
    print("  all. Run tests 1-4 (safe tests only)")
    print()
    choice = input("Enter test number (1-5) or 'all' [default: 1]: ").strip() or "1"
    
    if choice in tests:
        name, fn = tests[choice]
        fn()
    elif choice == "all":
        print("Running all non-destructive tests...")
        print()
        for i in range(1, 5):
            name, fn = tests[str(i)]
            fn()
            time.sleep(3)
    else:
        print("❌ Unknown option. Running test 1 by default.")
        test_data_exfiltration()


if __name__ == "__main__":
    main()
