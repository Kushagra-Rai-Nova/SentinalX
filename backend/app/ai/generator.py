"""AI prompt construction, strict output parsing, and deterministic fallback.

The deterministic generator is the safety net AND the default: it builds a
strict-schema analysis ONLY from the supplied context (incident, alerts,
events, IOCs, MITRE). It never invents entities — every value it prints is
read from context, and every evidence item carries the id of the alert/event/
IOC it came from.
"""

import json
import re
from datetime import datetime

import structlog
from pydantic import ValidationError

from app.schemas.ai import (
    AiAnalysisResult,
    AiAttackPathStep,
    AiEvidence,
    AiMitreFinding,
    AiRecommendedAction,
    AiTimelineEntry,
)
from app.services.mitre_service import load_tactics, load_techniques, technique_tactic_map

logger = structlog.get_logger()

AI_SYSTEM_INSTRUCTION = (
    "You are a SOC investigation assistant.\n\n"
    "Only use evidence supplied to you.\n\n"
    "Do not invent security evidence.\n\n"
    "Clearly distinguish observed evidence, inference, and recommendation.\n\n"
    "If evidence is insufficient, state that evidence is insufficient.\n\n"
    "Never execute actions.\n\n"
    "Never modify infrastructure."
)

OUTPUT_SCHEMA_INSTRUCTION = """
You MUST reply with a single JSON object, no markdown, matching exactly:
{
  "summary": "string",
  "severity_assessment": "string",
  "timeline": [{"ts": "ISO8601 or null", "kind": "event|alert", "title": "string",
                 "event_id": "uuid|null", "alert_id": "uuid|null", "description": "string"}],
  "evidence": [{"type": "event|alert|ioc|incident", "id": "uuid|null", "label": "string",
                 "classification": "OBSERVED|INFERRED|RECOMMENDED", "description": "string"}],
  "mitre_analysis": [{"tactic": "TAxxxx", "technique": "Txxxx", "name": "string",
                       "classification": "OBSERVED|INFERRED"}],
  "possible_attack_path": [{"step": 1, "description": "string",
                             "classification": "OBSERVED|INFERRED"}],
  "recommended_actions": [{"action": "string", "classification": "RECOMMENDED"}],
  "confidence": 0.0
}
Do not add fields outside this schema.
"""

_TECH_NAMES = {t["id"]: t["name"] for t in load_techniques()}
_TACTIC_NAMES = {t["id"]: t["name"] for t in load_tactics()}
_TACTIC_ORDER = {t["id"]: i for i, t in enumerate(load_tactics())}
_TECH_TACTIC = technique_tactic_map()


class AiParseError(Exception):
    """Raised when a provider reply cannot be parsed into the strict schema."""


def build_prompt(context: dict) -> str:
    intro = (
        "Analyze the following incident evidence (JSON). Every value comes from "
        "monitored telemetry; where possible reference alert/event/IOC IDs. Do not "
        "invent IP addresses, users, hosts, commands, timestamps, malware, "
        "techniques, or events that are not present here.\n"
    )
    return intro + json.dumps(context, default=str, indent=2)


def parse_ai_output(raw: str) -> AiAnalysisResult:
    """Extract and validate a JSON analysis from a model reply.

    Accepts plain JSON or a ```json ... ``` block. Raises AiParseError when the
    reply cannot be parsed into the strict schema (callers fall back).
    """
    text = raw.strip()
    match = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if match:
        text = match.group(1).strip()
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError) as e:
        raise AiParseError(f"output is not valid JSON: {e}")
    try:
        return AiAnalysisResult.model_validate(data)
    except ValidationError as e:
        raise AiParseError(f"output failed schema validation: {e}")


def _iso(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _event_description(e: dict) -> str:
    parts = [e.get("source"), e.get("action"), e.get("status"), e.get("process_name")]
    return " | ".join(str(p) for p in parts if p) or "event"


def _timeline(alerts: list, events: list) -> list[AiTimelineEntry]:
    entries: list[AiTimelineEntry] = []
    for e in events:
        entries.append(AiTimelineEntry(
            ts=_iso(e.get("timestamp")),
            kind="event",
            title=e.get("event_type") or "event",
            event_id=str(e.get("id")) if e.get("id") else None,
            description=_event_description(e),
        ))
    for a in alerts:
        entries.append(AiTimelineEntry(
            ts=_iso(a.get("created_at")),
            kind="alert",
            title=a.get("title") or "alert",
            event_id=str(a.get("event_id")) if a.get("event_id") else None,
            alert_id=str(a.get("id")) if a.get("id") else None,
            description=(
                f"{a.get('rule_id')} | {a.get('severity')} | risk {a.get('risk_score')}"
            ),
        ))
    entries.sort(key=lambda t: t.ts or "")
    return entries


def _inference(alerts: list, events: list) -> list[AiEvidence]:
    items: list[AiEvidence] = []
    failures = [
        e for e in events
        if e.get("event_type") == "AUTHENTICATION" and e.get("status") == "failure"
    ]
    if failures:
        srcs = sorted({e.get("source_ip") for e in failures if e.get("source_ip")})
        items.append(AiEvidence(
            type="event",
            label="Authentication failures",
            classification="INFERRED",
            description=(
                f"{len(failures)} failed authentication event(s) observed from "
                f"{len(srcs)} source(s): {', '.join(srcs[:3])}"
            ),
        ))
    if len(alerts) >= 2:
        items.append(AiEvidence(
            type="alert",
            label="Correlated alert cluster",
            classification="INFERRED",
            description=(
                f"{len(alerts)} alerts share this incident, suggesting "
                "multi-step or repeated activity."
            ),
        ))
    return items


def _evidence(alerts: list, events: list, iocs: list, inference: list) -> list[AiEvidence]:
    items: list[AiEvidence] = []
    for a in alerts[:20]:
        items.append(AiEvidence(
            type="alert",
            id=str(a.get("id")) if a.get("id") else None,
            label=a.get("title") or "alert",
            classification="OBSERVED",
            description=(
                f"Detection {a.get('rule_id')} — {a.get('severity')}, "
                f"risk {a.get('risk_score')}"
            ),
        ))
    for e in events[:20]:
        items.append(AiEvidence(
            type="event",
            id=str(e.get("id")) if e.get("id") else None,
            label=f"{e.get('event_type')} on {e.get('hostname')}",
            classification="OBSERVED",
            description=_event_description(e),
        ))
    for i in iocs[:10]:
        verdict = "confirmed malicious" if i.get("is_malicious") else "observed"
        items.append(AiEvidence(
            type="ioc",
            id=str(i.get("id")) if i.get("id") else None,
            label=f"{i.get('type')} {i.get('value')}",
            classification="OBSERVED",
            description=f"{verdict} — source {i.get('source')}",
        ))
    items.extend(inference)
    return items


def _mitre_analysis(mitre: list) -> list[AiMitreFinding]:
    return [
        AiMitreFinding(
            tactic=_TECH_TACTIC.get(m.get("technique_id"), ""),
            technique=m.get("technique_id") or "",
            name=m.get("name") or "",
            classification="OBSERVED",
        )
        for m in mitre
    ]


def _attack_path(mitre: list) -> list[AiAttackPathStep]:
    seen = []
    for m in mitre:
        t = m.get("technique_id")
        if t and t not in seen:
            seen.append(t)
    if not seen:
        return [AiAttackPathStep(
            step=1,
            description="Insufficient evidence to reconstruct an attack path.",
            classification="INFERRED",
        )]
    seen.sort(key=lambda t: (_TACTIC_ORDER.get(_TECH_TACTIC.get(t, ""), 999), t))
    return [
        AiAttackPathStep(
            step=i + 1,
            description=f"Technique {t} ({_TECH_NAMES.get(t, '')}) observed",
            classification="OBSERVED",
        )
        for i, t in enumerate(seen)
    ]


def _summary(incident: dict, alerts: list, events: list, iocs: list, mitre: list) -> str:
    n_alerts, n_events, n_iocs = len(alerts), len(events), len(iocs)
    malicious = sum(1 for i in iocs if i.get("is_malicious"))
    if alerts:
        top = max(alerts, key=lambda a: a.get("risk_score") or 0)
        line = (
            f"{n_alerts} alert(s) fired for INC-{incident.get('incident_number')}, "
            f"highest risk '{top.get('title')}' ({top.get('severity')}, "
            f"risk {top.get('risk_score')})."
        )
    else:
        line = f"No alerts are linked to this incident ({n_events} event(s) reviewed)."
    line += f" {n_iocs} IOC(s) linked, {malicious} confirmed malicious."
    techs = [m["technique_id"] for m in mitre]
    if techs:
        line += f" MITRE techniques observed: {', '.join(techs)}."
    return line


def _severity_assessment(incident: dict, iocs: list, alerts: list) -> str:
    if not alerts and not iocs:
        return "Not assessable — no evidence linked."
    malicious = sum(1 for i in iocs if i.get("is_malicious"))
    if malicious:
        base = f"Confirmed-malicious IOC(s) ({malicious}) raise the assessment."
    else:
        base = "No confirmed-malicious IOC is linked; assessment follows alert severity."
    return (
        f"Incident is {incident.get('severity') or 'medium'} with risk score "
        f"{incident.get('risk_score') or 0}. {base} Recommend analyst review "
        "before any containment decision."
    )


def _recommendations(alerts: list, events: list, hosts: list, mitre: list) -> list:
    recs: list[AiRecommendedAction] = []
    for a in alerts[:3]:
        if a.get("hostname"):
            recs.append(AiRecommendedAction(
                action=(
                    f"Investigate processes and logons on host {a['hostname']} "
                    f"(alert {a.get('id')})."
                ),
            ))
        if a.get("source_ip"):
            recs.append(AiRecommendedAction(
                action=(
                    f"Review activity from source IP {a['source_ip']} "
                    f"(alert {a.get('id')})."
                ),
            ))
    if mitre:
        t = mitre[0]["technique_id"]
        recs.append(AiRecommendedAction(
            action=f"Hunt for additional coverage of MITRE {t} (see mitre_analysis).",
        ))
    if not recs:
        recs.append(AiRecommendedAction(
            action="No actionable recommendation until alerts or events are linked.",
        ))
    recs.append(AiRecommendedAction(
        action=(
            "These are analyst recommendations only; this system never executes "
            "actions or modifies infrastructure."
        ),
    ))
    return recs


def _confidence(alerts: list, events: list, iocs: list) -> float:
    if not alerts and not events:
        return 0.1
    c = 0.5 + min(0.4, 0.1 * len(alerts)) + min(0.2, 0.05 * len(iocs))
    if not alerts:
        c -= 0.2
    return round(min(0.95, c), 2)


def generate_deterministic_analysis(context: dict) -> AiAnalysisResult:
    """Evidence-grounded analysis from the supplied context, always valid."""
    incident = context.get("incident") or {}
    alerts = context.get("alerts") or []
    events = context.get("events") or []
    iocs = context.get("iocs") or []
    mitre = context.get("mitre") or []

    if not alerts and not events:
        return AiAnalysisResult(
            summary=(
                "Evidence is insufficient to conduct an AI-assisted investigation: "
                "no alerts or events are linked to this incident."
            ),
            severity_assessment="Not assessable — no evidence linked.",
            timeline=[],
            evidence=[],
            mitre_analysis=[],
            possible_attack_path=[AiAttackPathStep(
                step=1,
                description="Insufficient evidence to reconstruct an attack path.",
                classification="INFERRED",
            )],
            recommended_actions=[AiRecommendedAction(
                action="Link alerts or events to this incident, then re-run the analysis.",
            )],
            confidence=0.1,
        )

    return AiAnalysisResult(
        summary=_summary(incident, alerts, events, iocs, mitre),
        severity_assessment=_severity_assessment(incident, iocs, alerts),
        timeline=_timeline(alerts, events),
        evidence=_evidence(alerts, events, iocs, _inference(alerts, events)),
        mitre_analysis=_mitre_analysis(mitre),
        possible_attack_path=_attack_path(mitre),
        recommended_actions=_recommendations(
            alerts, events, context.get("hosts") or [], mitre
        ),
        confidence=_confidence(alerts, events, iocs),
    )


def generate_hunt_suggestions(context: dict) -> AiAnalysisResult:
    """Deterministic hunt suggestions derived from recent alerts + history."""
    alerts = context.get("alerts") or []
    history = context.get("hunt_history") or []

    if not alerts:
        return AiAnalysisResult(
            summary="No recent alerts to mine; re-run after detections fire.",
            severity_assessment="Not assessable — no alert evidence.",
            timeline=[],
            evidence=[],
            mitre_analysis=[],
            possible_attack_path=[AiAttackPathStep(
                step=1,
                description="No evidence to construct an attack path.",
                classification="INFERRED",
            )],
            recommended_actions=[AiRecommendedAction(
                action='event_type = "AUTHENTICATION" AND status = "failure"',
            )],
            confidence=0.3,
        )

    def top(field: str, items: list, limit: int) -> list:
        counts: dict = {}
        for item in items:
            v = item.get(field)
            if v:
                counts[v] = counts.get(v, 0) + 1
        return sorted(counts, key=counts.get, reverse=True)[:limit]

    events = context.get("events") or []
    suggestions: list[str] = []
    for et in top("event_type", events, 3):
        suggestions.append(f'event_type = "{et}"')
    for p in top("process_name", events, 3):
        suggestions.append(f'process_name contains "{p}"')
    for h in top("hostname", alerts, 3):
        suggestions.append(f'hostname = "{h}"')
    for ip in top("source_ip", alerts, 3):
        suggestions.append(f'source_ip = "{ip}"')
    suggestions = suggestions[:6]

    history_evidence = [
        AiEvidence(
            type="event",
            label=h.get("query") or "hunt",
            classification="OBSERVED",
            description=(
                f"ran {h.get('created_at')} — {h.get('result_count')} result(s)"
            ),
        )
        for h in history[:10]
    ]

    return AiAnalysisResult(
        summary=(
            f"Suggested {len(suggestions)} hunt query(ies) derived from the "
            f"{len(alerts)} most recent alert(s)."
        ),
        severity_assessment="Not applicable — hunt suggestions are exploratory.",
        timeline=[],
        evidence=history_evidence,
        mitre_analysis=[],
        possible_attack_path=[],
        recommended_actions=[AiRecommendedAction(action=q) for q in suggestions],
        confidence=round(min(0.7, 0.4 + 0.05 * len(suggestions)), 2),
    )
