
import importlib.util
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[3]


def load_module(module_name: str, file_path: Path):

    if not file_path.exists():
        raise FileNotFoundError(
            f"Module file not found: {file_path}"
        )

    spec = importlib.util.spec_from_file_location(
        module_name,
        file_path
    )

    if spec is None or spec.loader is None:
        raise ImportError(
            f"Could not load module: {file_path}"
        )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


# ---------------- DETECTION ENGINE ----------------

ENGINE_FILE = (
    PROJECT_ROOT
    / "detection-engine"
    / "engine"
    / "rule_engine.py"
)

RULES_DIR = (
    PROJECT_ROOT
    / "detection-engine"
    / "rules"
    / "custom"
)

detection_module = load_module(
    "threat_rule_engine",
    ENGINE_FILE
)

DetectionEngine = detection_module.DetectionEngine
detection_engine = DetectionEngine(RULES_DIR)


# ---------------- CORRELATION ENGINE ----------------

CORRELATION_FILE = (
    PROJECT_ROOT
    / "detection-engine"
    / "correlation"
    / "correlation_engine.py"
)

correlation_module = load_module(
    "threat_correlation_engine",
    CORRELATION_FILE
)

AttackChainCorrelator = correlation_module.AttackChainCorrelator

correlation_engine = AttackChainCorrelator(
    correlation_window_minutes=30
)


# ---------------- MITRE ATT&CK MAPPER ----------------

MITRE_FILE = (
    PROJECT_ROOT
    / "detection-engine"
    / "mitre"
    / "mitre_mapper.py"
)

mitre_module = load_module(
    "threat_mitre_mapper",
    MITRE_FILE
)

MITREMapper = mitre_module.MITREMapper
mitre_mapper = MITREMapper()


# ---------------- THREAT HUNTING ENGINE ----------------

HUNTING_FILE = (
    PROJECT_ROOT
    / "detection-engine"
    / "threat_hunting"
    / "hunting_engine.py"
)

hunting_module = load_module(
    "threat_hunting_engine",
    HUNTING_FILE
)

ThreatHuntingEngine = hunting_module.ThreatHuntingEngine
threat_hunting_engine = ThreatHuntingEngine()


# ---------------- INITIALIZATION LOGS ----------------

print("[INFO] Detection Engine initialized.")
print("[INFO] Correlation Engine initialized.")
print("[INFO] Correlation window: 30 minutes.")
print("[INFO] MITRE ATT&CK Mapper initialized.")
print("[INFO] Threat Hunting Engine initialized.")
