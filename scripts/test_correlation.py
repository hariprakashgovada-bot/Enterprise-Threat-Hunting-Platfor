import importlib.util
from pathlib import Path

engine_path = (
    Path(__file__).resolve().parent.parent
    / "detection-engine"
    / "correlation"
    / "correlation_engine.py"
)

spec = importlib.util.spec_from_file_location(
    "correlation_engine",
    engine_path
)

module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

AttackChainCorrelator = module.AttackChainCorrelator


correlator = AttackChainCorrelator(
    correlation_window_minutes=30
)

alert1 = {
    "alert_id": "ALERT-001",
    "hostname": "WIN-CLIENT-01",
    "username": "student",
    "rule_name": "Suspicious PowerShell Execution",
    "severity": "high",
    "timestamp": "2026-11-23T09:00:00+00:00"
}

alert2 = {
    "alert_id": "ALERT-002",
    "hostname": "WIN-CLIENT-01",
    "username": "student",
    "rule_name": "Suspicious Network Activity",
    "severity": "medium",
    "timestamp": "2026-11-23T09:10:00+00:00"
}

print("\n===== TEST 1: FIRST ALERT =====")
result1 = correlator.add_alert(alert1)
print(result1)

print("\n===== TEST 2: RELATED ALERT =====")
result2 = correlator.add_alert(alert2)
print(result2)

print("\n===== TEST SUMMARY =====")

if result2["correlation_detected"]:
    print("PASS: Related alerts successfully correlated.")
    print("Correlated alerts:", result2["correlated_alert_count"])
else:
    print("FAIL: Correlation was not detected.")