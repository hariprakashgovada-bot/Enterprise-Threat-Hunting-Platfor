from datetime import datetime, timezone, timedelta


class AttackChainCorrelator:

    def __init__(self, correlation_window_minutes=30):
        self.correlation_window = timedelta(
            minutes=correlation_window_minutes
        )
        self.alert_history = []
        self.processed_alert_ids = set()

    def add_alert(self, alert):
        alert_data = dict(alert)

        alert_id = alert_data.get("alert_id")

        # Prevent duplicate alerts from being stored
        if alert_id and alert_id in self.processed_alert_ids:
            return {
                "correlation_detected": False,
                "duplicate_alert": True,
                "alert_id": alert_id,
                "message": "Duplicate alert ignored."
            }

        # Ensure timestamp exists
        alert_data.setdefault(
            "timestamp",
            datetime.now(timezone.utc).isoformat()
        )

        # Store unique alert
        self.alert_history.append(alert_data)

        if alert_id:
            self.processed_alert_ids.add(alert_id)

        # Perform correlation
        return self.correlate(alert_data)

    def correlate(self, current_alert):

        correlated_alerts = []

        current_time = self._parse_time(
            current_alert.get("timestamp")
        )

        hostname = current_alert.get("hostname")
        username = current_alert.get("username")
        current_alert_id = current_alert.get("alert_id")

        for previous_alert in self.alert_history:

            previous_alert_id = previous_alert.get("alert_id")

            # Never correlate an alert with itself
            if previous_alert_id == current_alert_id:
                continue

            previous_time = self._parse_time(
                previous_alert.get("timestamp")
            )

            time_difference = abs(
                current_time - previous_time
            )

            same_host = (
                previous_alert.get("hostname") == hostname
            )

            same_user = (
                previous_alert.get("username") == username
            )

            within_window = (
                time_difference <= self.correlation_window
            )

            if same_host and same_user and within_window:
                correlated_alerts.append(previous_alert)

        # Correlation result
        if correlated_alerts:

            return {
                "correlation_detected": True,
                "hostname": hostname,
                "username": username,
                "correlated_alert_count": len(correlated_alerts),
                "current_alert": current_alert,
                "related_alerts": correlated_alerts,
                "correlation_window_minutes": (
                    self.correlation_window.total_seconds() / 60
                ),
                "description": (
                    "Multiple security alerts detected on the same "
                    "host and user within the correlation window."
                ),
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat()
            }

        return {
            "correlation_detected": False,
            "hostname": hostname,
            "username": username,
            "message": "No related alerts found."
        }

    @staticmethod
    def _parse_time(timestamp):

        if isinstance(timestamp, datetime):
            return timestamp

        if not timestamp:
            return datetime.now(timezone.utc)

        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=timezone.utc
            )

        return parsed