"""Incident risk scoring.

Score = Base Severity + Asset Criticality + User Privilege + IOC Reputation
        + Behavioral Anomaly + Correlation Bonus, clamped to 0-100.

Every calculation exposes its individual factors so analysts can see *why*
a score landed where it did.
"""

SEVERITY_MAP = {"info": 10, "low": 25, "medium": 50, "high": 75, "critical": 100}

RISK_CLASSES = [
    ("CRITICAL", 80),
    ("HIGH", 60),
    ("MEDIUM", 30),
    ("LOW", 0),
]

CRITICAL_ASSET_HINTS = ("dc", "domain-controller", "domaincontroller", "exchange", "backup")
PRIVILEGED_USER_HINTS = ("admin", "root", "administrator", "svc", "service", "backup")
IOC_HINTS = ("ioc", "malicious", "c2", "command-and-control", "exfil")


def risk_class(score: int) -> str:
    for name, floor in RISK_CLASSES:
        if score >= floor:
            return name
    return "LOW"


def _has_hint(text: str, hints: tuple[str, ...]) -> bool:
    text = (text or "").lower()
    return any(h in text for h in hints)


def score_incident(alerts: list, ioc_reputation: int = 0) -> dict:
    """Score an incident from its constituent alerts.

    Returns {"risk_score": int, "risk_class": str, "factors": {...}}.
    `alerts` items need severity, hostname, username, mitre_tactic, and
    searchable title/rule_id/description text.

    `ioc_reputation` (0-20) is an evidence-driven contribution supplied by the
    caller when a linked alert is tied to a confirmed-malicious IOC.
    """
    factors = {
        "base_severity": 0,
        "asset_criticality": 0,
        "user_privilege": 0,
        "ioc_reputation": 0,
        "behavioral_anomaly": 0,
        "correlation_bonus": 0,
    }

    if not alerts:
        return {"risk_score": 0, "risk_class": risk_class(0), "factors": factors}

    severities = [a.severity for a in alerts if a.severity]
    max_sev = max(severities, key=lambda s: SEVERITY_MAP.get(s, 0)) if severities else "info"
    factors["base_severity"] = SEVERITY_MAP.get(max_sev, 0)

    hostnames = {a.hostname for a in alerts if a.hostname}
    if any(_has_hint(h, CRITICAL_ASSET_HINTS) for h in hostnames):
        factors["asset_criticality"] = 15

    usernames = {a.username for a in alerts if a.username}
    if any(_has_hint(u, PRIVILEGED_USER_HINTS) for u in usernames):
        factors["user_privilege"] = 15

    texts = [
        " ".join(x for x in (a.title, a.rule_id, a.description) if x)
        for a in alerts
    ]
    hint = 20 if any(_has_hint(t, IOC_HINTS) for t in texts) else 0
    factors["ioc_reputation"] = max(0, min(20, max(hint, ioc_reputation)))

    tactics = {a.mitre_tactic for a in alerts if a.mitre_tactic}
    if len(tactics) >= 4:
        factors["behavioral_anomaly"] = 20
    elif len(tactics) == 3:
        factors["behavioral_anomaly"] = 15
    elif len(tactics) == 2:
        factors["behavioral_anomaly"] = 10
    elif len(tactics) == 1:
        factors["behavioral_anomaly"] = 5

    n = len(alerts)
    if n >= 8:
        factors["correlation_bonus"] = 20
    elif n >= 4:
        factors["correlation_bonus"] = 15
    elif n >= 2:
        factors["correlation_bonus"] = 10

    score = max(0, min(100, sum(factors.values())))
    return {"risk_score": score, "risk_class": risk_class(score), "factors": factors}


if __name__ == "__main__":
    from types import SimpleNamespace

    a = SimpleNamespace(severity="high", hostname="SRV-DC01", username="jdoe",
                        mitre_tactic="TA0006", title="Brute Force Detection",
                        rule_id="SX-AUTH-001", description="")
    b = SimpleNamespace(severity="high", hostname="SRV-DC01", username="jdoe",
                        mitre_tactic="TA0002", title="Suspicious PowerShell Download",
                        rule_id="SX-EXEC-002", description="")
    r = score_incident([a, b])
    assert r["risk_score"] >= 80, r
    assert r["risk_class"] in ("HIGH", "CRITICAL")
    assert set(r["factors"]) == {
        "base_severity", "asset_criticality", "user_privilege", "ioc_reputation",
        "behavioral_anomaly", "correlation_bonus",
    }
    print("risk_scorer self-check OK", r)
