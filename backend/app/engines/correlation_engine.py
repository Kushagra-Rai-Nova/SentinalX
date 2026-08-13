"""Correlation engine.

Groups alerts into incidents when they share an entity (username, hostname,
or source_ip) within a rolling time window AND match one of the known attack
scenarios. Multiple correlated alerts collapse into ONE incident.

Pure functions only - no DB access. See services/incident_service.py for the
DB orchestration that drives this.
"""

from datetime import datetime, timezone

WINDOW_SECONDS = 300

# Entity keys, in priority order, used for correlation grouping.
ENTITY_KEYS = ("username", "hostname", "source_ip")

SCENARIO_BRUTE_FORCE = "brute_force_then_success"
SCENARIO_AUTH_EXEC_EXTERNAL = "success_auth_execution_external"
SCENARIO_CRED_PRIV_ESC = "credential_access_privilege_escalation"
SCENARIO_MULTI_HOST = "same_user_multiple_hosts"
SCENARIO_SUSPICIOUS_IOC = "suspicious_process_plus_ioc"

SCENARIOS = [
    SCENARIO_BRUTE_FORCE,
    SCENARIO_AUTH_EXEC_EXTERNAL,
    SCENARIO_CRED_PRIV_ESC,
    SCENARIO_MULTI_HOST,
    SCENARIO_SUSPICIOUS_IOC,
]


def entity_values(alert) -> list[str]:
    """Non-empty entity values of an alert, deduplicated."""
    seen = []
    for attr in ENTITY_KEYS:
        value = getattr(alert, attr, None)
        if value and value not in seen:
            seen.append(value)
    return seen


def _ts(alert) -> datetime | None:
    ts = getattr(alert, "created_at", None)
    if ts is None:
        ts = getattr(alert, "timestamp", None)
    if ts is not None and ts.tzinfo is None:
        # SQLite returns naive datetimes; treat them as UTC so naive/aware
        # comparisons (in-memory vs DB-loaded) stay consistent.
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


def within_window(a, b, window: int = WINDOW_SECONDS) -> bool:
    ta, tb = _ts(a), _ts(b)
    if ta is None or tb is None:
        return True
    return abs((ta - tb).total_seconds()) <= window


def _shared_entity(a, b) -> bool:
    return bool(set(entity_values(a)) & set(entity_values(b)))


def _text(a) -> str:
    parts = [getattr(a, "title", ""), getattr(a, "rule_id", ""), getattr(a, "description", "")]
    return " ".join(str(p) for p in parts if p)


def _auth_fail(a) -> bool:
    t = _text(a).lower()
    return any(k in t for k in ("brute", "spray", "fail"))


def _auth_success(a) -> bool:
    t = _text(a).lower()
    return any(k in t for k in ("success", "unusual"))


def _suspicious_process(a) -> bool:
    t = _text(a).lower()
    keywords = ("powershell", "encoded", "scripting", "shell", "wscript", "cscript", "mshta")
    return any(k in t for k in keywords)


def _external_conn(a) -> bool:
    t = _text(a).lower()
    return any(k in t for k in ("ioc", "dns", "exfil", "connection", "remote", "external"))


def _ioc(a) -> bool:
    return _has_tactic(a, "TA0011") or any(k in _text(a).lower() for k in ("ioc", "malicious"))


def _has_tactic(a, tactic: str) -> bool:
    return (getattr(a, "mitre_tactic", "") or "") == tactic


def detect_scenarios(group: list) -> list[str]:
    """Return the names of all attack scenarios a correlated alert group matches."""
    matched = []
    if any(_auth_fail(a) for a in group) and any(_auth_success(a) for a in group):
        matched.append(SCENARIO_BRUTE_FORCE)
    if (
        any(_auth_success(a) for a in group)
        and any(_suspicious_process(a) for a in group)
        and any(_external_conn(a) for a in group)
    ):
        matched.append(SCENARIO_AUTH_EXEC_EXTERNAL)
    if any(_has_tactic(a, "TA0006") for a in group) and any(
        _has_tactic(a, "TA0004") for a in group
    ):
        matched.append(SCENARIO_CRED_PRIV_ESC)
    usernames = {getattr(a, "username", None) for a in group if getattr(a, "username", None)}
    hostnames = {getattr(a, "hostname", None) for a in group if getattr(a, "hostname", None)}
    if len(usernames) == 1 and len(hostnames) >= 2:
        matched.append(SCENARIO_MULTI_HOST)
    if any(_suspicious_process(a) for a in group) and any(_ioc(a) for a in group):
        matched.append(SCENARIO_SUSPICIOUS_IOC)
    return matched


def correlate(alerts: list, window: int = WINDOW_SECONDS) -> list[tuple[list, list[str]]]:
    """Group correlated alerts into (group, matched_scenarios) tuples.

    Alerts are connected when they share an entity value AND fall within the
    correlation window. Each resulting group is kept only if it matches at
    least one attack scenario.
    """
    # ponytail: O(n^2) pairwise connectivity; fine for the alert volume a 5-min
    # window holds. Upgrade to a union-find over keyed buckets if throughput matters.
    alerts = list(alerts)
    parents = {id(a): id(a) for a in alerts}

    def find(x):
        while parents[x] != x:
            parents[x] = parents[parents[x]]
            x = parents[x]
        return x

    def union(x, y):
        parents[find(x)] = find(y)

    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            if _shared_entity(alerts[i], alerts[j]) and within_window(alerts[i], alerts[j], window):
                union(id(alerts[i]), id(alerts[j]))

    buckets: dict[int, list] = {}
    for a in alerts:
        buckets.setdefault(find(id(a)), []).append(a)

    results = []
    for group in buckets.values():
        if len(group) < 2:
            # a single alert can never be a correlation; also stops a lone
            # alert whose title spans two roles (e.g. "success ... failures")
            # from self-matching a scenario
            continue
        scenarios = detect_scenarios(group)
        if scenarios:
            results.append((group, scenarios))
    return results
