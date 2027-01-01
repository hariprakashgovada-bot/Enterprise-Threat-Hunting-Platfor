
from pathlib import Path
import importlib.util

# Load the detection engine from its file path
engine_path = Path("detection-engine/engine/rule_engine.py")
rules_path = Path("detection-engine/rules/custom")

spec = importlib.util.spec_from_file_location("rule_engine", engine_path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

DetectionEngine = module.DetectionEngine
engine = DetectionEngine(rules_path)

# Test 1: Normal PowerShell activity
normal_event = {
    "event_id": "TEST-001",
    "event_type": "process_creation",
    "hostname": "WIN-CLIENT-01",
    "username": "student",
    "process_name": "powershell.exe",
    "command_line": "powershell.exe -NoProfile -Command Get-Process",
    "timestamp": "2026-11-23T10:00:00Z",
}

# Test 2: Suspicious PowerShell activity (simulated)
suspicious_event = {
    "event_id": "TEST-002",
    "event_type": "process_creation",
    "hostname": "WIN-CLIENT-01",
    "username": "student",
    "process_name": "powershell.exe",
    "command_line": "powershell.exe -EncodedCommand SIMULATED_TEST_VALUE",
    "timestamp": "2026-11-23T10:01:00Z",
}

print("\n========== TEST 1: NORMAL EVENT ==========")
normal_alerts = engine.evaluate_event(normal_event)
print("Alerts generated:", len(normal_alerts))
print("Expected: 0")

print("\n========== TEST 2: SUSPICIOUS EVENT ==========")
suspicious_alerts = engine.evaluate_event(suspicious_event)
print("Alerts generated:", len(suspicious_alerts))
print("Expected: 1")

if suspicious_alerts:
    print("\nGenerated alert:")
    print(suspicious_alerts[0])

print("\n========== TEST SUMMARY ==========")
if len(normal_alerts) == 0 and len(suspicious_alerts) == 1:
    print("PASS: Detection engine behaved as expected.")
else:
    print("FAIL: Detection results did not match expectations.")
