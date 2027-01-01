
import os
import secrets

from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv

from fastapi import (
    FastAPI,
    status,
    Header,
    HTTPException,
)

from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import delete, select

from backend.app.models.security_event import SecurityEvent

from backend.app.services.wazuh_adapter import normalize_wazuh_alert

from backend.app.services.detection_service import (
    detection_engine,
    correlation_engine,
    mitre_mapper,
    threat_hunting_engine,
)

from backend.database.database import SessionLocal
from backend.database.models import (
    SecurityEventDB,
    SecurityAlertDB,
    AttackCorrelationDB,
    MitreMappingDB,
    ThreatHuntingFindingDB,
)

from backend.database.storage import (
    save_event,
    save_alert,
    save_mitre_mapping,
    save_correlation,
    save_hunting_findings,
)


# Load environment variables
load_dotenv()

WAZUH_API_KEY = os.getenv("WAZUH_API_KEY")


# Project directory
PROJECT_ROOT = Path(__file__).resolve().parents[2]


# Initialize FastAPI
app = FastAPI(
    title="Enterprise Threat Hunting Platform",
    description=(
        "Enterprise security monitoring, threat hunting, "
        "and attack-chain detection API."
    ),
    version="0.1.0",
)


# Enable communication with React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Threat hunting request model
class ThreatHuntingRequest(BaseModel):
    dataset: Literal["normal", "suspicious"]


# Database retrieval helper
def get_database_records(model, data_field):
    with SessionLocal() as db:
        records = db.scalars(
            select(model).order_by(model.id.asc())
        ).all()

        return [getattr(record, data_field) for record in records]


# Database count helper
def get_database_count(model):
    with SessionLocal() as db:
        return len(
            db.scalars(select(model.id)).all()
        )


@app.get("/")
def root():
    return {
        "project": "Enterprise Threat Hunting and Attack-Chain Detection Platform",
        "status": "running",
        "version": "0.1.0",
        "message": "Threat hunting backend is operational.",
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "threat-hunting-backend",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/project")
def project_info():
    return {
        "name": "Enterprise Threat Hunting and Attack-Chain Detection Platform",
        "purpose": (
            "Security event detection, threat hunting, "
            "and attack-chain correlation"
        ),
        "technologies": [
            "Python",
            "Sysmon",
            "Wazuh",
            "Sigma",
            "MITRE ATT&CK",
            "FastAPI",
            "React",
            "PostgreSQL",
        ],
        "development_status": (
            "Detection, correlation, MITRE mapping, "
            "and threat hunting integration"
        ),
    }


# Common security event processing pipeline
def process_security_event(event: SecurityEvent):

    event_data = event.model_dump(mode="json")

    # Save event in PostgreSQL
    save_event(event_data)

    # Run detection engine
    generated_alerts = detection_engine.evaluate_event(event_data)

    # Save generated alerts
    for alert in generated_alerts:
        save_alert(alert)

    # MITRE ATT&CK mapping
    event_mitre_mappings = []

    for alert in generated_alerts:
        mapping_result = mitre_mapper.map_alert(alert)

        if mapping_result.get("technique_id"):
            save_mitre_mapping(mapping_result)

        event_mitre_mappings.append(mapping_result)

    # Attack correlation
    event_correlations = []

    for alert in generated_alerts:
        correlation_result = correlation_engine.add_alert(alert)

        if correlation_result.get("correlation_detected"):
            save_correlation(correlation_result)
            event_correlations.append(correlation_result)

    return {
        "message": "Security event ingested successfully",
        "event": event_data,
        "alerts_generated": len(generated_alerts),
        "alerts": generated_alerts,
        "mitre_mappings_found": len([
            mapping
            for mapping in event_mitre_mappings
            if mapping.get("technique_id")
        ]),
        "mitre_mappings": event_mitre_mappings,
        "correlations_detected": len(event_correlations),
        "correlations": event_correlations,
        "total_events_received": get_database_count(SecurityEventDB),
        "total_alerts": get_database_count(SecurityAlertDB),
        "total_mitre_mappings": get_database_count(MitreMappingDB),
        "total_correlations": get_database_count(AttackCorrelationDB),
    }


# Security event ingestion API
@app.post("/api/events", status_code=status.HTTP_201_CREATED)
def ingest_event(event: SecurityEvent):
    return process_security_event(event)


# Secure Wazuh alert ingestion API
@app.post("/api/wazuh/alerts", status_code=status.HTTP_201_CREATED)
def ingest_wazuh_alert(
    alert: dict,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):

    # Check API-key configuration
    if not WAZUH_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Wazuh API authentication is not configured",
        )

    # Validate API key
    if not x_api_key or not secrets.compare_digest(
        x_api_key,
        WAZUH_API_KEY,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )

    # Reject empty alert payloads
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Wazuh alert payload cannot be empty",
        )

    # Validate and normalize Wazuh alert
    try:
        event = normalize_wazuh_alert(alert)

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    # Process through the existing detection pipeline
    result = process_security_event(event)

    return {
        "message": "Wazuh alert processed successfully",
        "source": "Wazuh",
        "normalized_event": result["event"],
        "alerts_generated": result["alerts_generated"],
        "alerts": result["alerts"],
        "mitre_mappings_found": result["mitre_mappings_found"],
        "mitre_mappings": result["mitre_mappings"],
        "correlations_detected": result["correlations_detected"],
        "correlations": result["correlations"],
        "total_events_received": result["total_events_received"],
        "total_alerts": result["total_alerts"],
        "total_mitre_mappings": result["total_mitre_mappings"],
        "total_correlations": result["total_correlations"],
    }


# Retrieve security events
@app.get("/api/events")
def get_events():
    events = get_database_records(SecurityEventDB, "event_data")

    return {
        "total_events": len(events),
        "events": events,
    }


# Retrieve threat alerts
@app.get("/api/alerts")
def get_alerts():
    alerts = get_database_records(SecurityAlertDB, "alert_data")

    return {
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


# Retrieve attack correlations
@app.get("/api/correlations")
def get_correlations():
    correlations = get_database_records(
        AttackCorrelationDB,
        "correlation_data",
    )

    return {
        "total_correlations": len(correlations),
        "correlations": correlations,
    }


# Retrieve MITRE ATT&CK mappings
@app.get("/api/mitre-mappings")
def get_mitre_mappings():
    mappings = get_database_records(
        MitreMappingDB,
        "mapping_data",
    )

    return {
        "total_mitre_mappings": len(mappings),
        "mitre_mappings": mappings,
    }


# Threat Hunting API
@app.post("/api/threat-hunting")
def run_threat_hunt(request: ThreatHuntingRequest):

    if request.dataset == "normal":
        dataset_path = (
            PROJECT_ROOT
            / "data"
            / "sample-events"
            / "normal_process_events.json"
        )
    else:
        dataset_path = (
            PROJECT_ROOT
            / "data"
            / "simulated-events"
            / "suspicious_activity_events.json"
        )

    result = threat_hunting_engine.hunt_dataset(dataset_path)

    # Replace previous findings with the latest hunting results
    with SessionLocal() as db:
        db.execute(delete(ThreatHuntingFindingDB))
        db.commit()

    # Save latest findings in PostgreSQL
    save_hunting_findings(result["findings"])

    return {
        "message": "Threat hunting analysis completed successfully",
        "dataset": request.dataset,
        "total_events_analyzed": result["total_events_analyzed"],
        "total_findings": result["total_findings"],
        "findings": result["findings"],
    }


# Retrieve threat hunting findings
@app.get("/api/threat-hunting/findings")
def get_threat_hunting_findings():
    findings = get_database_records(
        ThreatHuntingFindingDB,
        "finding_data",
    )

    return {
        "total_findings": len(findings),
        "findings": findings,
    }
