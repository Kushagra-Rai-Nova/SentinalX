import json

from app.engines.evaluator import evaluate


def process_event(event, rules: list[dict]) -> list[dict]:
    if not rules:
        return []

    event_dict = _event_to_dict(event)
    alerts = []

    for rule in rules:
        try:
            if evaluate(event_dict, rule):
                alerts.append(_build_alert(event, rule))
        except Exception:
            continue

    return alerts


def _event_to_dict(event) -> dict:
    d = {
        "id": str(event.id),
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
        "event_type": event.event_type,
        "source": event.source,
        "hostname": event.hostname,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "source_port": event.source_port,
        "destination_port": event.destination_port,
        "username": event.username,
        "process_name": event.process_name,
        "process_command_line": event.process_command_line,
        "parent_process": event.parent_process,
        "file_hash": event.file_hash,
        "domain": event.domain,
        "url": event.url,
        "action": event.action,
        "status": event.status,
        "severity": event.severity,
        "is_simulated": event.is_simulated,
        "raw_event": event.raw_event,
        "normalized_event": event.normalized_event,
        "event_metadata": event.event_metadata,
    }

    if event.raw_event:
        try:
            raw = json.loads(event.raw_event)
            if isinstance(raw, dict):
                d.update(raw)
        except (json.JSONDecodeError, TypeError):
            pass

    if event.normalized_event and isinstance(event.normalized_event, dict):
        d.update(event.normalized_event)

    return d


def _build_alert(event, rule: dict) -> dict:
    mitre = rule.get("mitre", {})
    title = rule.get("title", rule.get("id", "Unknown Rule"))
    description = rule.get("description", "")
    if isinstance(description, list):
        description = " ".join(description)

    risk_map = {"info": 10, "low": 25, "medium": 50, "high": 75, "critical": 100}
    severity = rule.get("severity", "medium")
    risk_score = rule.get("risk_score", risk_map.get(severity, 50))

    return {
        "rule_id": rule.get("id", ""),
        "event_id": event.id,
        "title": title,
        "description": description,
        "severity": severity,
        "risk_score": risk_score,
        "status": "new",
        "source": event.source,
        "hostname": event.hostname,
        "username": event.username,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "confidence": _calculate_confidence(rule, event),
        "mitre_tactic": mitre.get("tactic", ""),
        "mitre_technique": ", ".join(mitre.get("technique", [])) if isinstance(mitre.get("technique"), list) else mitre.get("technique", ""),
    }


def _calculate_confidence(rule: dict, event) -> float:
    base = 0.5
    if event.is_simulated:
        return 0.3
    severity_map = {"info": 0.3, "low": 0.4, "medium": 0.6, "high": 0.8, "critical": 0.95}
    return severity_map.get(rule.get("severity", "medium"), base)
