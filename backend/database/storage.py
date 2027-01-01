
from datetime import datetime, timezone

from sqlalchemy import select

from backend.database.database import SessionLocal
from backend.database.models import (
    SecurityEventDB,
    SecurityAlertDB,
    AttackCorrelationDB,
    MitreMappingDB,
    ThreatHuntingFindingDB,
)


def parse_timestamp(value):
    """Convert ISO timestamp strings into timezone-aware datetime objects."""
    if not value:
        return datetime.now(timezone.utc)

    if isinstance(value, datetime):
        return value

    parsed = datetime.fromisoformat(
        str(value).replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed


def save_event(event):
    """Save or update a security event."""
    with SessionLocal() as db:
        record = db.scalar(
            select(SecurityEventDB).where(
                SecurityEventDB.event_id == event["event_id"]
            )
        )

        if record is None:
            record = SecurityEventDB(
                event_id=event["event_id"],
                event_data=event,
            )
            db.add(record)

        record.event_data = event
        record.timestamp = parse_timestamp(event.get("timestamp"))
        record.source = event.get("source")
        record.event_type = event.get("event_type")
        record.hostname = event.get("hostname")
        record.username = event.get("username")
        record.severity = event.get("severity")

        db.commit()


def save_alert(alert):
    """Save or update a detection alert."""
    with SessionLocal() as db:
        record = db.scalar(
            select(SecurityAlertDB).where(
                SecurityAlertDB.alert_id == alert["alert_id"]
            )
        )

        if record is None:
            record = SecurityAlertDB(
                alert_id=alert["alert_id"],
                alert_data=alert,
            )
            db.add(record)

        record.alert_data = alert
        record.event_id = alert.get("event_id")
        record.severity = alert.get("severity")

        db.commit()


def save_mitre_mapping(mapping):
    """Save a valid MITRE ATT&CK mapping without duplicates."""
    technique_id = mapping.get("technique_id")
    alert_id = mapping.get("alert_id")

    if not technique_id:
        return

    with SessionLocal() as db:
        existing = db.scalar(
            select(MitreMappingDB).where(
                MitreMappingDB.technique_id == technique_id,
                MitreMappingDB.mapping_data["alert_id"].as_string()
                == str(alert_id),
            )
        )

        if existing is None:
            db.add(
                MitreMappingDB(
                    technique_id=technique_id,
                    mapping_data=mapping,
                )
            )
        else:
            existing.mapping_data = mapping

        db.commit()


def save_correlation(correlation):
    """Save or update a detected attack-chain correlation."""
    if not correlation.get("correlation_detected"):
        return

    current_alert = correlation.get("current_alert", {})
    correlation_key = current_alert.get("alert_id")

    if not correlation_key:
        raise ValueError(
            "Correlation is missing its current alert ID"
        )

    with SessionLocal() as db:
        record = db.scalar(
            select(AttackCorrelationDB).where(
                AttackCorrelationDB.correlation_key == correlation_key
            )
        )

        if record is None:
            record = AttackCorrelationDB(
                correlation_key=correlation_key,
                correlation_data=correlation,
            )
            db.add(record)
        else:
            record.correlation_data = correlation

        db.commit()


def save_hunting_findings(findings):
    """Save or update threat-hunting findings."""
    with SessionLocal() as db:
        for finding in findings:
            finding_id = finding.get("finding_id")

            if not finding_id:
                continue

            record = db.scalar(
                select(ThreatHuntingFindingDB).where(
                    ThreatHuntingFindingDB.finding_id == finding_id
                )
            )

            if record is None:
                record = ThreatHuntingFindingDB(
                    finding_id=finding_id,
                    finding_data=finding,
                )
                db.add(record)
            else:
                record.finding_data = finding

        db.commit()
