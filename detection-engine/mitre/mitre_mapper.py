
import json
from pathlib import Path
from typing import Any


class MITREMapper:
    """Maps security alerts to MITRE ATT&CK techniques."""

    def __init__(self, database_path=None):
        if database_path is None:
            database_path = (
                Path(__file__).resolve().parent
                / "attack_techniques.json"
            )

        self.database_path = Path(database_path)
        self.techniques = []
        self.techniques_by_id = {}

        self.load_database()

    def load_database(self):
        """Load MITRE ATT&CK technique information."""

        if not self.database_path.exists():
            raise FileNotFoundError(
                f"MITRE database not found: {self.database_path}"
            )

        with open(
            self.database_path,
            "r",
            encoding="utf-8-sig"
        ) as file:
            database = json.load(file)

        self.techniques = database.get("techniques", [])

        self.techniques_by_id = {
            technique["technique_id"]: technique
            for technique in self.techniques
        }

        print(
            f"[MITRE] Loaded {len(self.techniques)} techniques."
        )

    def get_technique(self, technique_id):
        return self.techniques_by_id.get(technique_id)

    def map_alert(self, alert):
        """Map an alert using single or multiple associated rules."""

        rule_id = alert.get("rule_id")

        for technique in self.techniques:

            # Support the existing single-rule format
            associated_rule = technique.get("associated_rule")

            # Support the new multiple-rule format
            associated_rules = technique.get("associated_rules", [])

            matched_rules = set(associated_rules)

            if associated_rule:
                matched_rules.add(associated_rule)

            if rule_id in matched_rules:
                return {
                    "alert_id": alert.get("alert_id"),
                    "rule_id": rule_id,
                    "technique_id": technique.get("technique_id"),
                    "technique_name": technique.get("technique_name"),
                    "tactic": technique.get("tactic"),
                    "platforms": technique.get("platforms", []),
                    "description": technique.get("description"),
                    "data_sources": technique.get("data_sources", []),
                    "detection_indicators": technique.get(
                        "detection_indicators", []
                    )
                }

        return {
            "alert_id": alert.get("alert_id"),
            "rule_id": rule_id,
            "mapping_found": False,
            "message": "No MITRE technique mapping found for this rule."
        }

    def map_alerts(self, alerts):
        return [
            self.map_alert(alert)
            for alert in alerts
        ]
