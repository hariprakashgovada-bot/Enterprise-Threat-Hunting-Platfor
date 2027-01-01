
import importlib.util
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

MAPPER_FILE = (
    PROJECT_ROOT
    / "detection-engine"
    / "mitre"
    / "mitre_mapper.py"
)

spec = importlib.util.spec_from_file_location(
    "mitre_mapper",
    MAPPER_FILE
)

mitre_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mitre_module)

MITREMapper = mitre_module.MITREMapper

mapper = MITREMapper()

test_alert = {
    "alert_id": "ALERT-MITRE-001",
    "rule_id": "TH-001",
    "rule_name": "Suspicious PowerShell Execution",
    "severity": "high",
    "hostname": "WIN-CLIENT-02",
    "username": "analyst"
}

result = mapper.map_alert(test_alert)

print("\n========== MITRE MAPPING TEST ==========")
print(result)

assert result["technique_id"] == "T1059.001"
assert result["technique_name"] == "PowerShell"
assert result["tactic"] == "Execution"

print("\n[PASS] MITRE ATT&CK mapping test successful.")
