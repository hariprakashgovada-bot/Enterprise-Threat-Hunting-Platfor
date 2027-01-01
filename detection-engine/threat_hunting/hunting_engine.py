
import json
import re
from pathlib import Path


class ThreatHuntingEngine:

    def __init__(self):
        self.hunting_rules = [
            {
                "rule_id": "HUNT-001",
                "rule_name": "Encoded PowerShell Detection",
                "description": "Identifies encoded PowerShell commands.",
                "severity": "high",
                "indicators": ["-encodedcommand", "-enc"],
                "mitre_technique": "T1059.001"
            },
            {
                "rule_id": "HUNT-002",
                "rule_name": "PowerShell Execution Policy Bypass",
                "description": "Identifies PowerShell execution policy bypass.",
                "severity": "high",
                "indicators": ["-executionpolicy bypass"],
                "mitre_technique": "T1059.001"
            },
            {
                "rule_id": "HUNT-003",
                "rule_name": "Command-Line Identity Discovery",
                "description": "Identifies possible identity discovery commands.",
                "severity": "medium",
                "indicators": ["whoami"],
                "mitre_technique": "T1033"
            }
        ]

        print(
            f"[HUNTING] Loaded {len(self.hunting_rules)} hunting rules."
        )

    def load_events(self, file_path):

        file_path = Path(file_path)

        if not file_path.exists():
            raise FileNotFoundError(
                f"Event dataset not found: {file_path}"
            )

        with open(file_path, "r", encoding="utf-8") as file:
            data = json.load(file)

        events = data.get("events", [])

        if not isinstance(events, list):
            raise ValueError(
                "Dataset must contain an events list."
            )

        return events

    def indicator_matches(self, command_line, indicator):

        # Match complete indicators, not partial substrings.
        pattern = (
            r"(?<![A-Za-z0-9_-])"
            + re.escape(indicator)
            + r"(?![A-Za-z0-9_-])"
        )

        return re.search(
            pattern,
            command_line,
            flags=re.IGNORECASE
        ) is not None

    def hunt_event(self, event):

        findings = []

        command_line = str(
            event.get("command_line", "")
        )

        for rule in self.hunting_rules:

            matched_indicators = [
                indicator
                for indicator in rule["indicators"]
                if self.indicator_matches(command_line, indicator)
            ]

            if matched_indicators:

                findings.append({
                    "finding_id": (
                        f"{event.get('event_id')}-{rule['rule_id']}"
                    ),
                    "event_id": event.get("event_id"),
                    "hostname": event.get("hostname"),
                    "username": event.get("username"),
                    "process_name": event.get("process_name"),
                    "command_line": event.get("command_line"),
                    "rule_id": rule["rule_id"],
                    "rule_name": rule["rule_name"],
                    "description": rule["description"],
                    "severity": rule["severity"],
                    "matched_indicators": matched_indicators,
                    "mitre_technique": rule["mitre_technique"]
                })

        return findings

    def hunt_events(self, events):

        all_findings = []

        for event in events:
            findings = self.hunt_event(event)
            all_findings.extend(findings)

        return {
            "total_events_analyzed": len(events),
            "total_findings": len(all_findings),
            "findings": all_findings
        }

    def hunt_dataset(self, file_path):

        events = self.load_events(file_path)

        return self.hunt_events(events)
