"""
AI-Assisted Heuristic Risk Scoring for Ransomware Honeypot Events.

This module assigns a numeric risk score (0–100) and a severity label (Low/Medium/High)
based on entropy, file size change, access frequency, and process activity.
"""
import math


def extract_features(entropy, old_size, new_size, processes, access_freq):
    """Normalize and prepare features for scoring."""
    try:
        entropy = float(entropy or 0.0)
    except Exception:
        entropy = 0.0

    # Safe numeric conversion
    old_size = float(old_size or 1.0)
    new_size = float(new_size or 1.0)
    processes = int(processes or 0)
    access_freq = int(access_freq or 0)

    # File size change ratio (scale 0–1)
    size_change = abs(new_size - old_size) / max(old_size, 1.0)
    if size_change > 1:
        size_change = 1

    return {
        "entropy": entropy,
        "size_change": size_change,
        "processes": processes,
        "access_freq": access_freq,
    }


def classify_event(features):
    """
    Compute a risk score and classify severity.

    Returns:
        dict: { "score": float, "label": "Low"/"Medium"/"High" }
    """
    entropy = features.get("entropy", 0)
    size_change = features.get("size_change", 0)
    processes = features.get("processes", 0)
    access_freq = features.get("access_freq", 0)

    # Weighted scoring logic (0–100)
    score = (
        (entropy / 8.0) * 45 +             # entropy (most weight)
        min(size_change, 1.0) * 25 +       # file size variation
        min(processes / 10, 1.0) * 15 +    # number of processes
        min(access_freq / 10, 1.0) * 15    # access frequency bursts
    )

    # Clip score range
    score = max(0.0, min(score, 100.0))

    # Severity classification
    if score >= 65:
        label = "High"
    elif score >= 40:
        label = "Medium"
    else:
        label = "Low"

    return {"score": round(score, 2), "label": label}


# ====== Optional: Quick self-test ======
if __name__ == "__main__":
    test_cases = [
        {"entropy": 3.0, "old_size": 500, "new_size": 510, "processes": 1, "access_freq": 1},
        {"entropy": 7.8, "old_size": 100, "new_size": 500, "processes": 5, "access_freq": 8},
        {"entropy": 5.5, "old_size": 200, "new_size": 220, "processes": 2, "access_freq": 3},
    ]

    for i, case in enumerate(test_cases, 1):
        features = extract_features(**case)
        result = classify_event(features)
        print(f"Case {i}: {case} => {result}")
