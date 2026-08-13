from pathlib import Path

from app.engines.rule_parser import parse_rule_file

DETECTION_DIRS = [
    "authentication",
    "execution",
    "persistence",
    "credential_access",
    "lateral_movement",
    "defense_evasion",
    "exfiltration",
]


def discover_rule_files(detections_root: str | Path) -> list[Path]:
    root = Path(detections_root)
    files = []
    for subdir in DETECTION_DIRS:
        d = root / subdir
        if d.is_dir():
            files.extend(sorted(d.glob("*.yaml")) + sorted(d.glob("*.yml")))
    return files


def load_all_rules(detections_root: str | Path) -> list[dict]:
    rules = []
    errors = []
    for path in discover_rule_files(detections_root):
        try:
            rule = parse_rule_file(path)
            rules.append(rule)
        except Exception as e:
            errors.append({"file": str(path), "error": str(e)})
    return rules, errors


def rule_to_db(parsed: dict) -> dict:
    tags = parsed.get("tags", [])
    mitre = parsed.get("mitre", {})

    return {
        "rule_id": parsed["id"],
        "name": parsed.get("title", parsed["id"]),
        "description": ", ".join(parsed.get("description", [])) if isinstance(parsed.get("description"), list) else parsed.get("description", ""),
        "severity": parsed.get("severity", "medium"),
        "status": parsed.get("status", "stable"),
        "author": parsed.get("author"),
        "version": parsed.get("version", 1),
        "category": parsed.get("logsource", {}).get("category"),
        "yaml_content": parsed.get("_raw", ""),
        "mitre_techniques": ",".join(mitre.get("technique", [])) if isinstance(mitre.get("technique"), list) else mitre.get("technique", ""),
        "tags": ",".join(tags) if isinstance(tags, list) else str(tags or ""),
        "risk_score": parsed.get("risk_score"),
        "false_positives": ", ".join(parsed.get("false_positives", [])) if isinstance(parsed.get("false_positives"), list) else parsed.get("false_positives", ""),
        "enabled": True,
    }
