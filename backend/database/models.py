
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Integer, String, JSON
from backend.database.database import Base


class SecurityEventDB(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String, unique=True, index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    source = Column(String)
    event_type = Column(String)
    hostname = Column(String)
    username = Column(String)
    severity = Column(String)
    event_data = Column(JSON, nullable=False)


class SecurityAlertDB(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String, unique=True, index=True, nullable=False)
    event_id = Column(String, index=True)
    severity = Column(String)
    alert_data = Column(JSON, nullable=False)


class AttackCorrelationDB(Base):
    __tablename__ = "attack_correlations"

    id = Column(Integer, primary_key=True, index=True)
    correlation_key = Column(String, unique=True, index=True)
    correlation_data = Column(JSON, nullable=False)


class MitreMappingDB(Base):
    __tablename__ = "mitre_mappings"

    id = Column(Integer, primary_key=True, index=True)
    technique_id = Column(String, index=True)
    mapping_data = Column(JSON, nullable=False)


class ThreatHuntingFindingDB(Base):
    __tablename__ = "threat_hunting_findings"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String, unique=True, index=True)
    finding_data = Column(JSON, nullable=False)
