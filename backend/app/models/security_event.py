from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field


class SecurityEvent(BaseModel):
    """
    Normalized security event model for the
    Enterprise Threat Hunting Platform.
    """

    # Unique event identity
    event_id: str = Field(
        description="Unique identifier for this security event"
    )

    # Event metadata
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when the event occurred"
    )

    source: str = Field(
        description="Event source, such as Sysmon, Wazuh, or Simulator"
    )

    event_code: Optional[str] = Field(
        default=None,
        description="Source-specific event ID"
    )

    event_type: str = Field(
        description="Normalized event category"
    )

    hostname: Optional[str] = None

    # User information
    username: Optional[str] = None

    # Process information
    process_name: Optional[str] = None
    process_path: Optional[str] = None
    command_line: Optional[str] = None
    parent_process_name: Optional[str] = None

    # Network information
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

    # Detection information
    severity: str = Field(
        default="low",
        description="Event severity: low, medium, high, or critical"
    )

    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None

    # Additional event data
    description: Optional[str] = None

    raw_event: Optional[dict[str, Any]] = Field(
        default=None,
        description="Original raw event data for investigation"
    )