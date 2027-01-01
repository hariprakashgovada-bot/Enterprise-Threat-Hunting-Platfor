
import json
from pathlib import Path
from typing import Any


class DetectionEngine:
    """Rule-based security detection engine with parent-process analysis."""

    def __init__(self, rules_directory: str | Path):
        self.rules_directory = Path(rules_directory)
        self.rules: list[dict[str, Any]] = []
        self.load_rules()

    def load_rules(self) -> None:
        """Load JSON detection rules from the rules directory."""
        self.rules.clear()

        if not self.rules_directory.exists():
            print(f"[WARNING] Rules directory not found: {self.rules_directory}")
            return

        for rule_file in sorted(self.rules_directory.glob("*.json")):
            try:
                with rule_file.open("r", encoding="utf-8-sig") as file:
                    rule = json.load(file)

                self.rules.append(rule)
                print(f"[LOADED] {rule.get('rule_id', 'UNKNOWN')} - {rule_file.name}")

            except (json.JSONDecodeError, OSError) as error:
                print(f"[ERROR] Failed to load {rule_file.name}: {error}")

        print(f"[INFO] Total rules loaded: {len(self.rules)}")

    def evaluate_event(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        """Evaluate one security event against all loaded rules."""
        alerts = []

        for rule in self.rules:
            if self._matches_rule(event, rule):
                alerts.append(self._create_alert(event, rule))

        return alerts

    def _matches_rule(
        self,
        event: dict[str, Any],
        rule: dict[str, Any]
    ) -> bool:
        """Check event type, process, parent process and command patterns."""

        conditions = rule.get("conditions", {})

        # Match event type
        expected_event_type = rule.get("event_type")

        if expected_event_type:
            if event.get("event_type") != expected_event_type:
                return False

        # Match process name
        expected_processes = conditions.get("process_name", [])
        process_name = (event.get("process_name") or "").lower()

        if expected_processes:
            expected_processes = [
                name.lower() for name in expected_processes
            ]

            if process_name not in expected_processes:
                return False

        # Match parent process name when configured
        expected_parents = conditions.get("parent_process_name", [])
        parent_process_name = (
            event.get("parent_process_name") or ""
        ).lower()

        if expected_parents:
            expected_parents = [
                name.lower() for name in expected_parents
            ]

            if parent_process_name not in expected_parents:
                return False

        # Match suspicious command-line patterns
        suspicious_patterns = conditions.get("command_line_contains", [])
        command_line = (event.get("command_line") or "").lower()

        if suspicious_patterns:
            if not any(
                pattern.lower() in command_line
                for pattern in suspicious_patterns
            ):
                return False

        return True

    def _create_alert(
        self,
        event: dict[str, Any],
        rule: dict[str, Any],
    ) -> dict[str, Any]:
        """Create a structured alert from a matched event."""

        mitre = rule.get("mitre", {})

        return {
            "alert_id": (
                f"ALERT-{event.get('event_id', 'UNKNOWN')}-"
                f"{rule.get('rule_id', 'UNKNOWN')}"
            ),
            "rule_id": rule.get("rule_id"),
            "rule_name": rule.get("rule_name"),
            "severity": rule.get("severity", "medium"),
            "description": rule.get("description"),
            "event_id": event.get("event_id"),
            "hostname": event.get("hostname"),
            "username": event.get("username"),
            "process_name": event.get("process_name"),
            "parent_process_name": event.get("parent_process_name"),
            "command_line": event.get("command_line"),
            "timestamp": event.get("timestamp"),
            "mitre_tactic": mitre.get("tactic"),
            "mitre_technique_id": mitre.get("technique_id"),
            "mitre_technique_name": mitre.get("technique_name"),
            "status": "new",
        }
