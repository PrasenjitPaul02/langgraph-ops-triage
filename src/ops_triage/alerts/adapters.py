from typing import Any

from ops_triage.schemas import AlertSource, StandardizedAlert


def normalize_alert_payload(source: AlertSource, payload: dict[str, Any]) -> StandardizedAlert:
    if source == "datadog":
        raw_tags = payload.get("tags") or []
        if not isinstance(raw_tags, list):
            raise ValueError("Datadog 'tags' field must be a list.")
        tags = dict(
            item.split(":", 1) for item in raw_tags if isinstance(item, str) and ":" in item
        )
        alert_id = str(payload.get("id") or "").strip()
        title = str(payload.get("title") or "").strip()
        details = str(payload.get("body") or "").strip()
        alert_meta = payload.get("alert") if isinstance(payload.get("alert"), dict) else {}
        severity = str(alert_meta.get("priority") or "UNKNOWN")
        service = tags.get("service", "unknown-service")
        environment = tags.get("env", "prod")
    elif source == "splunk":
        result = payload.get("result")
        if not isinstance(result, dict):
            raise ValueError("Splunk 'result' field must be an object.")
        alert_id = str(payload.get("sid") or "").strip()
        title = str(payload.get("search_name") or "").strip()
        details = str(result.get("raw_log_sample") or "").strip()
        severity = "UNKNOWN"
        service = str(result.get("service") or "unknown-service")
        environment = str(result.get("environment") or "prod")
    else:
        raise ValueError(f"Unsupported alert source: {source}")

    if not alert_id or not title or not details:
        raise ValueError(
            f"Invalid {source} payload: alert_id, title, and raw details are required."
        )

    return StandardizedAlert(
        source=source,
        alert_id=alert_id,
        service=service,
        environment=environment,
        title=title,
        raw_details=details,
        severity=severity,
    )
