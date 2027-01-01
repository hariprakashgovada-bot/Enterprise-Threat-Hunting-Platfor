
import importlib.util
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

ENGINE_FILE = (
    PROJECT_ROOT
    / "detection-engine"
    / "threat_hunting"
    / "hunting_engine.py"
)

spec = importlib.util.spec_from_file_location(
    "threat_hunting_engine",
    ENGINE_FILE
)

if spec is None or spec.loader is None:
    raise ImportError("Could not load Threat Hunting Engine.")

module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

ThreatHuntingEngine = module.ThreatHuntingEngine

engine = ThreatHuntingEngine()

normal_dataset = (
    PROJECT_ROOT
    / "data"
    / "sample-events"
    / "normal_process_events.json"
)

suspicious_dataset = (
    PROJECT_ROOT
    / "data"
    / "simulated-events"
    / "suspicious_activity_events.json"
)


print("\n========== NORMAL EVENT HUNTING ==========")

normal_result = engine.hunt_dataset(normal_dataset)

print(normal_result)

assert normal_result["total_events_analyzed"] == 2
assert normal_result["total_findings"] == 0

print("\n[PASS] Normal events produced no suspicious findings.")


print("\n========== SUSPICIOUS EVENT HUNTING ==========")

suspicious_result = engine.hunt_dataset(suspicious_dataset)

print(suspicious_result)

assert suspicious_result["total_events_analyzed"] == 3
assert suspicious_result["total_findings"] == 3

# Verify that -EncodedCommand does not also match -enc
encoded_finding = next(
    finding for finding in suspicious_result["findings"]
    if finding["event_id"] == "SIM-001"
)

assert encoded_finding["matched_indicators"] == [
    "-encodedcommand"
]

print("\n[PASS] EncodedCommand matched only its exact indicator.")


print("\n========== SHORT INDICATOR TEST ==========")

short_indicator_event = {
    "event_id": "ENC-TEST-001",
    "hostname": "TEST-PC",
    "username": "analyst",
    "process_name": "powershell.exe",
    "command_line": "powershell.exe -enc SAFE_SIMULATION"
}

short_result = engine.hunt_event(short_indicator_event)

assert len(short_result) == 1
assert short_result[0]["rule_id"] == "HUNT-001"
assert short_result[0]["matched_indicators"] == ["-enc"]

print("[PASS] Short -enc indicator detected correctly.")


print("\n========== FALSE PARTIAL MATCH TEST ==========")

partial_match_event = {
    "event_id": "PARTIAL-TEST-001",
    "hostname": "TEST-PC",
    "username": "analyst",
    "process_name": "powershell.exe",
    "command_line": "powershell.exe -encoding SAFE_SIMULATION"
}

partial_result = engine.hunt_event(partial_match_event)

assert not any(
    finding["rule_id"] == "HUNT-001"
    for finding in partial_result
)

print("[PASS] Partial -enc substring was not incorrectly detected.")


print("\n============================================")
print("[PASS] ALL THREAT HUNTING TESTS SUCCESSFUL.")
print("============================================")
