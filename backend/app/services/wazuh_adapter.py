
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from backend.app.models.security_event import SecurityEvent


def normalize_severity(level: Any) -> str:
    """Convert Wazuh rule level into platform severity."""

    try:
        level = int(level)
    except (TypeError, ValueError):
        return "low"

    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"

    return "low"


def extract_mitre(alert: dict):
    """Extract MITRE information from a Wazuh alert."""

    rule = alert.get("rule", {})
    mitre = rule.get("mitre", {}) if isinstance(rule, dict) else {}

    if not isinstance(mitre, dict):
        return None, None, None

    techniques = mitre.get("technique", [])
    technique_ids = mitre.get("id", [])
    tactics = mitre.get("tactic", [])

    if isinstance(techniques, str):
        techniques = [techniques]

    if isinstance(technique_ids, str):
        technique_ids = [technique_ids]

    if isinstance(tactics, str):
        tactics = [tactics]

    return (
        tactics[0] if tactics else None,
        technique_ids[0] if technique_ids else None,
        techniques[0] if techniques else None,
    )


def normalize_event_type(event_code, channel=None, groups=None):
    """Normalize known Windows Sysmon event types."""

    code = str(event_code or "").strip()

    if code == "1":
        return "process_creation"

    if code == "3":
        return "network_connection"

    if code == "11":
        return "file_creation"

    if code == "22":
        return "dns_query"

    if channel:
        return str(channel).lower()

    if groups:
        if isinstance(groups, list) and groups:
            return str(groups[0]).lower()

    return "security_alert"


def validate_wazuh_alert(alert: dict) -> None:
    """
    Validate the structure of an incoming Wazuh alert.

    Raises ValueError when the payload is invalid.
    """

    # Validate top-level alert
    if not isinstance(alert, dict) or not alert:
        raise ValueError(
            "Wazuh alert must be a non-empty JSON object."
        )

    # Validate rule information
    rule = alert.get("rule")

    if not isinstance(rule, dict):
        raise ValueError(
            "Wazuh alert must contain a valid rule object."
        )

    # Validate rule level
    level = rule.get("level")

    if isinstance(level, bool):
        raise ValueError(
            "Wazuh rule level must be an integer."
        )

    try:
        level = int(level)
    except (TypeError, ValueError):
        raise ValueError(
            "Wazuh rule level must be a valid integer."
        )

    if not 0 <= level <= 16:
        raise ValueError(
            "Wazuh rule level must be between 0 and 16."
        )

    # Validate optional agent
    agent = alert.get("agent", {})

    if not isinstance(agent, dict):
        raise ValueError(
            "Wazuh agent must be a JSON object."
        )

    # Validate optional data
    data = alert.get("data", {})

    if not isinstance(data, dict):
        raise ValueError(
            "Wazuh data must be a JSON object."
        )

    # Validate Windows event information
    windows = data.get("win", {})

    if not isinstance(windows, dict):
        raise ValueError(
            "Windows event data must be a JSON object."
        )

    for field in ("system", "eventdata"):
        if field in windows and not isinstance(
            windows[field], dict
        ):
            raise ValueError(
                f"Windows {field} must be a JSON object."
            )

    # Validate MITRE structure when provided
    mitre = rule.get("mitre")

    if mitre is not None and not isinstance(mitre, dict):
        raise ValueError(
            "Wazuh MITRE information must be a JSON object."
        )

    # Validate timestamp when provided
    timestamp_value = alert.get("timestamp")

    if timestamp_value is not None:
        if not isinstance(timestamp_value, str):
            raise ValueError(
                "Wazuh timestamp must be a valid ISO 8601 string."
            )

        try:
            datetime.fromisoformat(
                timestamp_value.replace("Z", "+00:00")
            )
        except ValueError:
            raise ValueError(
                "Invalid Wazuh timestamp format."
            )


def normalize_wazuh_alert(alert: dict) -> SecurityEvent:
    """
    Convert a validated Wazuh alert into the platform
    SecurityEvent model.

    Preserve the original alert for investigation.
    """

    # Validate before normalization
    validate_wazuh_alert(alert)

    rule = alert["rule"]
    agent = alert.get("agent", {})
    data = alert.get("data", {})

    # Windows event information
    windows = data.get("win", {})

    system = windows.get("system", {})
    eventdata = windows.get("eventdata", {})

    # Event timestamp
    timestamp_value = alert.get("timestamp")

    if timestamp_value:
        timestamp = datetime.fromisoformat(
            timestamp_value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(
                tzinfo=timezone.utc
            )
    else:
        timestamp = datetime.now(timezone.utc)

    # Unique event identity
    wazuh_alert_id = alert.get("id")

    if wazuh_alert_id:
        alert_id = str(wazuh_alert_id)

        event_id = (
            alert_id
            if alert_id.startswith("WAZUH-")
            else f"WAZUH-{alert_id}"
        )
    else:
        event_id = f"WAZUH-{uuid4()}"

    # Process information
    process_path = (
        eventdata.get("image")
        or eventdata.get("processPath")
    )

    process_name = None

    if process_path:
        process_name = (
            str(process_path)
            .replace("\\", "/")
            .split("/")[-1]
        )

    parent_path = (
        eventdata.get("parentImage")
        or eventdata.get("parentProcessPath")
    )

    parent_process_name = None

    if parent_path:
        parent_process_name = (
            str(parent_path)
            .replace("\\", "/")
            .split("/")[-1]
        )

    # MITRE ATT&CK information
    tactic, technique_id, technique_name = extract_mitre(
        alert
    )

    # Event metadata
    event_code = (
        system.get("eventID")
        or rule.get("id")
    )

    event_type = normalize_event_type(
        event_code=event_code,
        channel=system.get("channel"),
        groups=rule.get("groups"),
    )

    # Network information
    source_ip = (
        data.get("srcip")
        or eventdata.get("sourceIp")
    )

    destination_ip = (
        data.get("dstip")
        or eventdata.get("destinationIp")
    )

    destination_port = (
        data.get("dstport")
        or eventdata.get("destinationPort")
    )

    try:
        destination_port = (
            int(destination_port)
            if destination_port is not None
            else None
        )
    except (TypeError, ValueError):
        destination_port = None

    protocol = (
        data.get("protocol")
        or eventdata.get("protocol")
    )

    # Username
    username = (
        eventdata.get("user")
        or eventdata.get("targetUserName")
        or eventdata.get("subjectUserName")
        or data.get("srcuser")
    )

    # Return normalized security event
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        source="Wazuh",
        event_code=(
            str(event_code)
            if event_code is not None
            else None
        ),
        event_type=event_type,
        hostname=agent.get("name"),
        username=username,
        process_name=process_name,
        process_path=process_path,
        command_line=(
            eventdata.get("commandLine")
            or eventdata.get("command")
        ),
        parent_process_name=parent_process_name,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol=protocol,
        severity=normalize_severity(rule.get("level")),
        mitre_tactic=tactic,
        mitre_technique_id=technique_id,
        mitre_technique_name=technique_name,
        description=rule.get("description"),
        raw_event=alert,
    )
