"""
Ransomware Honeypot - Comprehensive Evaluation & Testing Script

This script evaluates the entire honeypot system including:
1. Setup verification
2. Detection accuracy tests
3. Alert system tests
4. Risk scoring validation
5. Performance benchmarks
6. Integration tests

Run with: python evaluate_project.py
"""

import os
import sys
import time
import json
import hashlib
import threading
from datetime import datetime

# Import project modules
import config
import detection
import alerting
import monitoring
import risk_scoring
from ransomware_fake import attack_honeypot, restore_files

# Test configuration
HONEYPOT = config.HONEYPOT_FOLDER
RESULTS_FILE = "evaluation_results.json"

class Colors:
    """ANSI color codes for terminal output"""
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

def print_header(text):
    """Print formatted header"""
    print(f"\n{Colors.HEADER}{Colors.BOLD}{'='*70}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{text.center(70)}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{'='*70}{Colors.ENDC}\n")

def print_test(name, status, details=""):
    """Print test result"""
    if status == "PASS":
        symbol = "✅"
        color = Colors.OKGREEN
    elif status == "FAIL":
        symbol = "❌"
        color = Colors.FAIL
    elif status == "WARN":
        symbol = "⚠️"
        color = Colors.WARNING
    else:
        symbol = "ℹ️"
        color = Colors.OKBLUE
    
    print(f"{symbol} {color}{name}: {status}{Colors.ENDC}")
    if details:
        print(f"   {details}")

def print_section(text):
    """Print section header"""
    print(f"\n{Colors.OKCYAN}{Colors.BOLD}>>> {text}{Colors.ENDC}")

# ================= TEST RESULTS STORAGE =================

class TestResults:
    def __init__(self):
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "tests": [],
            "summary": {
                "total": 0,
                "passed": 0,
                "failed": 0,
                "warnings": 0
            }
        }
    
    def add_test(self, category, name, status, details="", data=None):
        """Add test result"""
        self.results["tests"].append({
            "category": category,
            "name": name,
            "status": status,
            "details": details,
            "data": data
        })
        self.results["summary"]["total"] += 1
        if status == "PASS":
            self.results["summary"]["passed"] += 1
        elif status == "FAIL":
            self.results["summary"]["failed"] += 1
        elif status == "WARN":
            self.results["summary"]["warnings"] += 1
    
    def save(self):
        """Save results to JSON file"""
        with open(RESULTS_FILE, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2)
        print(f"\n{Colors.OKGREEN}Results saved to: {RESULTS_FILE}{Colors.ENDC}")
    
    def print_summary(self):
        """Print test summary"""
        print_header("EVALUATION SUMMARY")
        total = self.results["summary"]["total"]
        passed = self.results["summary"]["passed"]
        failed = self.results["summary"]["failed"]
        warnings = self.results["summary"]["warnings"]
        
        print(f"Total Tests:    {total}")
        print(f"{Colors.OKGREEN}Passed:         {passed}{Colors.ENDC}")
        print(f"{Colors.FAIL}Failed:         {failed}{Colors.ENDC}")
        print(f"{Colors.WARNING}Warnings:       {warnings}{Colors.ENDC}")
        
        if failed == 0:
            print(f"\n{Colors.OKGREEN}{Colors.BOLD}🎉 ALL TESTS PASSED!{Colors.ENDC}")
        else:
            print(f"\n{Colors.FAIL}{Colors.BOLD}⚠️ SOME TESTS FAILED{Colors.ENDC}")

results = TestResults()

# ================= 1. SETUP VERIFICATION =================

def test_setup():
    """Verify project setup and dependencies"""
    print_header("1. SETUP VERIFICATION")
    
    # Test Python version
    print_section("Python Version")
    py_version = sys.version_info
    if py_version >= (3, 7):
        print_test("Python Version", "PASS", f"Python {py_version.major}.{py_version.minor}.{py_version.micro}")
        results.add_test("Setup", "Python Version", "PASS", data=f"{py_version.major}.{py_version.minor}")
    else:
        print_test("Python Version", "FAIL", f"Python {py_version.major}.{py_version.minor} - Requires 3.7+")
        results.add_test("Setup", "Python Version", "FAIL")
    
    # Test dependencies
    print_section("Dependencies")
    dependencies = {
        "psutil": False,
        "ttkbootstrap": False,
        "matplotlib": False
    }
    
    for dep in dependencies:
        try:
            __import__(dep)
            dependencies[dep] = True
            print_test(f"Module: {dep}", "PASS")
            results.add_test("Setup", f"Dependency: {dep}", "PASS")
        except ImportError:
            print_test(f"Module: {dep}", "WARN", "Optional module not installed")
            results.add_test("Setup", f"Dependency: {dep}", "WARN")
    
    # Test honeypot folder
    print_section("Honeypot Folder")
    if os.path.exists(HONEYPOT):
        file_count = len([f for f in os.listdir(HONEYPOT) if os.path.isfile(os.path.join(HONEYPOT, f))])
        print_test("Honeypot Folder", "PASS", f"Found at: {HONEYPOT} ({file_count} files)")
        results.add_test("Setup", "Honeypot Folder", "PASS", data={"path": HONEYPOT, "files": file_count})
    else:
        print_test("Honeypot Folder", "FAIL", f"Not found at: {HONEYPOT}")
        results.add_test("Setup", "Honeypot Folder", "FAIL")
    
    # Test configuration
    print_section("Configuration")
    print_test("Config Module", "PASS", f"Project root: {config.PROJECT_ROOT}")
    results.add_test("Setup", "Config Module", "PASS")

# ================= 2. DETECTION ACCURACY =================

def test_detection():
    """Test detection engine accuracy"""
    print_header("2. DETECTION ACCURACY TESTS")
    
    # Test entropy calculation
    print_section("Entropy Calculation")
    
    # Test case 1: Low entropy (plain text)
    plain_text = b"Hello World! " * 100
    entropy_plain = detection.calculate_entropy(plain_text)
    if 3.0 <= entropy_plain <= 5.0:
        print_test("Plain Text Entropy", "PASS", f"Entropy: {entropy_plain:.2f} (expected 3-5)")
        results.add_test("Detection", "Plain Text Entropy", "PASS", data={"entropy": entropy_plain})
    else:
        print_test("Plain Text Entropy", "FAIL", f"Entropy: {entropy_plain:.2f} (expected 3-5)")
        results.add_test("Detection", "Plain Text Entropy", "FAIL", data={"entropy": entropy_plain})
    
    # Test case 2: High entropy (encrypted-like)
    import random
    random_bytes = bytes([random.randint(0, 255) for _ in range(1000)])
    entropy_random = detection.calculate_entropy(random_bytes)
    if entropy_random >= 7.5:
        print_test("Encrypted Data Entropy", "PASS", f"Entropy: {entropy_random:.2f} (expected >=7.5)")
        results.add_test("Detection", "Encrypted Data Entropy", "PASS", data={"entropy": entropy_random})
    else:
        print_test("Encrypted Data Entropy", "WARN", f"Entropy: {entropy_random:.2f} (expected >=7.5)")
        results.add_test("Detection", "Encrypted Data Entropy", "WARN", data={"entropy": entropy_random})
    
    # Test file state tracking
    print_section("File State Tracking")
    if os.path.exists(HONEYPOT):
        states = detection.load_file_states()
        if states:
            print_test("Load File States", "PASS", f"Loaded {len(states)} file states")
            results.add_test("Detection", "Load File States", "PASS", data={"count": len(states)})
            
            # Verify state structure
            sample = list(states.values())[0]
            required_keys = {"hash", "entropy", "access", "modified", "size"}
            if required_keys.issubset(sample.keys()):
                print_test("State Structure", "PASS", "All required keys present")
                results.add_test("Detection", "State Structure", "PASS")
            else:
                print_test("State Structure", "FAIL", f"Missing keys: {required_keys - sample.keys()}")
                results.add_test("Detection", "State Structure", "FAIL")
        else:
            print_test("Load File States", "WARN", "No files in honeypot")
            results.add_test("Detection", "Load File States", "WARN")
    else:
        print_test("Load File States", "FAIL", "Honeypot folder not found")
        results.add_test("Detection", "Load File States", "FAIL")

# ================= 3. ALERT SYSTEM =================

def test_alerts():
    """Test alert system functionality"""
    print_header("3. ALERT SYSTEM TESTS")
    
    print_section("Alert Configuration")
    
    # Test alert settings
    settings = {
        "ENABLE_POPUP": alerting.ENABLE_POPUP,
        "ENABLE_EMAIL": alerting.ENABLE_EMAIL,
        "ENABLE_KILL": alerting.ENABLE_KILL,
        "ENABLE_SHUTDOWN": alerting.ENABLE_SHUTDOWN
    }
    
    for setting, value in settings.items():
        status = "INFO"
        if setting in ["ENABLE_KILL", "ENABLE_SHUTDOWN"] and value:
            status = "WARN"
            details = "DANGEROUS - Should be False by default"
        else:
            details = f"Current: {value}"
        print_test(setting, status, details)
        results.add_test("Alerts", setting, status, data={"value": value})
    
    # Test log file
    print_section("Log File")
    if os.path.exists(alerting.LOG_FILE):
        print_test("Log File Exists", "PASS", f"Location: {alerting.LOG_FILE}")
        results.add_test("Alerts", "Log File", "PASS")
    else:
        print_test("Log File Exists", "INFO", "Will be created on first alert")
        results.add_test("Alerts", "Log File", "INFO")
    
    # Test attack recording
    print_section("Attack Recording")
    try:
        alerting.record_attack("Test Attack", "test_file.txt", "medium", 50.0)
        if os.path.exists(alerting.RECENT_ATTACKS_FILE):
            with open(alerting.RECENT_ATTACKS_FILE, "r") as f:
                data = json.load(f)
                attacks = data.get("attacks", [])
                if attacks:
                    print_test("Record Attack", "PASS", f"Recorded {len(attacks)} attacks")
                    results.add_test("Alerts", "Record Attack", "PASS", data={"count": len(attacks)})
                else:
                    print_test("Record Attack", "FAIL", "No attacks recorded")
                    results.add_test("Alerts", "Record Attack", "FAIL")
        else:
            print_test("Record Attack", "FAIL", "Attack file not created")
            results.add_test("Alerts", "Record Attack", "FAIL")
    except Exception as e:
        print_test("Record Attack", "FAIL", f"Error: {e}")
        results.add_test("Alerts", "Record Attack", "FAIL", details=str(e))

# ================= 4. RISK SCORING =================

def test_risk_scoring():
    """Test AI risk scoring system"""
    print_header("4. RISK SCORING VALIDATION")
    
    print_section("Risk Scoring Algorithm")
    
    # Test case 1: Low risk
    features_low = risk_scoring.extract_features(
        entropy=3.0,
        old_size=500,
        new_size=510,
        processes=1,
        access_freq=1
    )
    result_low = risk_scoring.classify_event(features_low)
    
    if result_low["label"] == "Low" and result_low["score"] < 40:
        print_test("Low Risk Classification", "PASS", f"Score: {result_low['score']}, Label: {result_low['label']}")
        results.add_test("Risk Scoring", "Low Risk", "PASS", data=result_low)
    else:
        print_test("Low Risk Classification", "FAIL", f"Score: {result_low['score']}, Label: {result_low['label']}")
        results.add_test("Risk Scoring", "Low Risk", "FAIL", data=result_low)
    
    # Test case 2: High risk
    features_high = risk_scoring.extract_features(
        entropy=7.8,
        old_size=100,
        new_size=500,
        processes=5,
        access_freq=8
    )
    result_high = risk_scoring.classify_event(features_high)
    
    if result_high["label"] == "High" and result_high["score"] >= 70:
        print_test("High Risk Classification", "PASS", f"Score: {result_high['score']}, Label: {result_high['label']}")
        results.add_test("Risk Scoring", "High Risk", "PASS", data=result_high)
    else:
        print_test("High Risk Classification", "FAIL", f"Score: {result_high['score']}, Label: {result_high['label']}")
        results.add_test("Risk Scoring", "High Risk", "FAIL", data=result_high)
    
    # Test case 3: Medium risk
    features_med = risk_scoring.extract_features(
        entropy=5.5,
        old_size=200,
        new_size=220,
        processes=2,
        access_freq=3
    )
    result_med = risk_scoring.classify_event(features_med)
    
    if result_med["label"] == "Medium" and 40 <= result_med["score"] < 70:
        print_test("Medium Risk Classification", "PASS", f"Score: {result_med['score']}, Label: {result_med['label']}")
        results.add_test("Risk Scoring", "Medium Risk", "PASS", data=result_med)
    else:
        print_test("Medium Risk Classification", "FAIL", f"Score: {result_med['score']}, Label: {result_med['label']}")
        results.add_test("Risk Scoring", "Medium Risk", "FAIL", data=result_med)

# ================= 5. PERFORMANCE BENCHMARKS =================

def test_performance():
    """Test system performance"""
    print_header("5. PERFORMANCE BENCHMARKS")
    
    print_section("Entropy Calculation Speed")
    
    # Benchmark entropy calculation
    data_sizes = [1024, 8192, 65536]
    for size in data_sizes:
        test_data = b"x" * size
        start = time.time()
        for _ in range(100):
            detection.calculate_entropy(test_data)
        elapsed = time.time() - start
        avg_time = elapsed / 100 * 1000  # ms
        
        if avg_time < 10:
            status = "PASS"
        elif avg_time < 50:
            status = "WARN"
        else:
            status = "FAIL"
        
        print_test(f"Entropy {size}B x100", status, f"Avg: {avg_time:.2f}ms")
        results.add_test("Performance", f"Entropy {size}B", status, data={"avg_ms": avg_time})
    
    print_section("File State Loading Speed")
    
    if os.path.exists(HONEYPOT):
        start = time.time()
        states = detection.load_file_states()
        elapsed = time.time() - start
        
        if elapsed < 1.0:
            status = "PASS"
        elif elapsed < 3.0:
            status = "WARN"
        else:
            status = "FAIL"
        
        print_test("Load File States", status, f"Time: {elapsed:.3f}s ({len(states)} files)")
        results.add_test("Performance", "Load File States", status, data={"time_s": elapsed, "files": len(states)})

# ================= 6. INTEGRATION TESTS =================

def test_integration():
    """Test full system integration"""
    print_header("6. INTEGRATION TESTS")
    
    print_section("Monitoring Control")
    
    # Test monitoring start
    try:
        monitoring.start_monitoring()
        time.sleep(1)
        
        if monitoring._monitor_thread and monitoring._monitor_thread.is_alive():
            print_test("Start Monitoring", "PASS", "Thread started successfully")
            results.add_test("Integration", "Start Monitoring", "PASS")
            
            # Test monitoring stop
            monitoring.stop_monitoring()
            time.sleep(1)
            
            if not monitoring._monitor_thread or not monitoring._monitor_thread.is_alive():
                print_test("Stop Monitoring", "PASS", "Thread stopped successfully")
                results.add_test("Integration", "Stop Monitoring", "PASS")
            else:
                print_test("Stop Monitoring", "FAIL", "Thread still running")
                results.add_test("Integration", "Stop Monitoring", "FAIL")
        else:
            print_test("Start Monitoring", "FAIL", "Thread failed to start")
            results.add_test("Integration", "Start Monitoring", "FAIL")
    except Exception as e:
        print_test("Monitoring Control", "FAIL", f"Error: {e}")
        results.add_test("Integration", "Monitoring Control", "FAIL", details=str(e))
    
    print_section("Stats Export")
    
    # Test stats export
    try:
        detection.export_stats(entropy=5.5, access_count=3, risk="Medium")
        if os.path.exists("live_stats.json"):
            with open("live_stats.json", "r") as f:
                stats = json.load(f)
                required = {"entropy", "access_count", "risk", "timestamp"}
                if required.issubset(stats.keys()):
                    print_test("Export Stats", "PASS", "All fields present")
                    results.add_test("Integration", "Export Stats", "PASS")
                else:
                    print_test("Export Stats", "FAIL", f"Missing: {required - stats.keys()}")
                    results.add_test("Integration", "Export Stats", "FAIL")
        else:
            print_test("Export Stats", "FAIL", "Stats file not created")
            results.add_test("Integration", "Export Stats", "FAIL")
    except Exception as e:
        print_test("Export Stats", "FAIL", f"Error: {e}")
        results.add_test("Integration", "Export Stats", "FAIL", details=str(e))

# ================= 7. SECURITY CHECKS =================

def test_security():
    """Test security settings"""
    print_header("7. SECURITY CHECKS")
    
    print_section("Dangerous Settings")
    
    # Check dangerous settings are disabled
    if not alerting.ENABLE_KILL:
        print_test("ENABLE_KILL Disabled", "PASS", "Safe default")
        results.add_test("Security", "ENABLE_KILL", "PASS")
    else:
        print_test("ENABLE_KILL Enabled", "WARN", "DANGEROUS - Can terminate processes")
        results.add_test("Security", "ENABLE_KILL", "WARN")
    
    if not alerting.ENABLE_SHUTDOWN:
        print_test("ENABLE_SHUTDOWN Disabled", "PASS", "Safe default")
        results.add_test("Security", "ENABLE_SHUTDOWN", "PASS")
    else:
        print_test("ENABLE_SHUTDOWN Enabled", "WARN", "DANGEROUS - Can shutdown system")
        results.add_test("Security", "ENABLE_SHUTDOWN", "WARN")
    
    print_section("File Permissions")
    
    # Check honeypot folder permissions
    if os.path.exists(HONEYPOT):
        try:
            # Try to write test file
            test_file = os.path.join(HONEYPOT, "_test_write.tmp")
            with open(test_file, "w") as f:
                f.write("test")
            os.remove(test_file)
            print_test("Honeypot Writable", "PASS", "Can write to honeypot folder")
            results.add_test("Security", "Honeypot Writable", "PASS")
        except Exception as e:
            print_test("Honeypot Writable", "FAIL", f"Cannot write: {e}")
            results.add_test("Security", "Honeypot Writable", "FAIL")

# ================= MAIN EVALUATION =================

def main():
    """Run all evaluation tests"""
    print(f"{Colors.BOLD}{Colors.HEADER}")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║                                                                  ║")
    print("║       🛡️  RANSOMWARE HONEYPOT - PROJECT EVALUATION  🛡️          ║")
    print("║                                                                  ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print(f"{Colors.ENDC}")
    
    print(f"\n{Colors.OKCYAN}Evaluation started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.ENDC}")
    print(f"{Colors.OKCYAN}Honeypot location: {HONEYPOT}{Colors.ENDC}\n")
    
    try:
        # Run all tests
        test_setup()
        test_detection()
        test_alerts()
        test_risk_scoring()
        test_performance()
        test_integration()
        test_security()
        
        # Print summary
        results.print_summary()
        
        # Save results
        results.save()
        
        # Exit code based on results
        if results.results["summary"]["failed"] > 0:
            sys.exit(1)
        else:
            sys.exit(0)
            
    except KeyboardInterrupt:
        print(f"\n\n{Colors.WARNING}Evaluation interrupted by user{Colors.ENDC}")
        results.save()
        sys.exit(2)
    except Exception as e:
        print(f"\n{Colors.FAIL}Fatal error during evaluation: {e}{Colors.ENDC}")
        results.save()
        sys.exit(3)

if __name__ == "__main__":
    main()
