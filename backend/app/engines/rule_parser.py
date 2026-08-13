import re
from pathlib import Path

import yaml


class RuleValidationError(Exception):
    def __init__(self, rule_id: str, message: str):
        self.rule_id = rule_id
        self.message = message
        super().__init__(f"[{rule_id}] {message}")


REQUIRED_FIELDS = ["id", "title", "status", "severity", "detection"]
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
VALID_STATUSES = {"stable", "testing", "experimental", "deprecated"}


def parse_rule_file(path: str | Path) -> dict:
    path = Path(path)
    with open(path) as f:
        raw = f.read()
    parsed = yaml.safe_load(raw)
    if not isinstance(parsed, dict):
        raise RuleValidationError("unknown", "YAML did not parse to a dictionary")
    parsed["_file"] = str(path)
    parsed["_raw"] = raw
    validate_rule(parsed)
    return parsed


def validate_rule(rule: dict) -> None:
    rid = rule.get("id", "unknown")

    for field in REQUIRED_FIELDS:
        if field not in rule:
            raise RuleValidationError(rid, f"Missing required field: {field}")

    if rule.get("severity") not in VALID_SEVERITIES:
        raise RuleValidationError(
            rid,
            f"Invalid severity '{rule.get('severity')}'. Must be one of {VALID_SEVERITIES}",
        )

    if rule.get("status") not in VALID_STATUSES:
        raise RuleValidationError(
            rid,
            f"Invalid status '{rule.get('status')}'. Must be one of {VALID_STATUSES}",
        )

    logsource = rule.get("logsource")
    if logsource is None:
        raise RuleValidationError(rid, "Missing required field: logsource")

    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise RuleValidationError(rid, "detection must be a dictionary")

    if "condition" not in detection:
        raise RuleValidationError(rid, "detection must contain a 'condition' field")

    selections = [k for k in detection if k != "condition" and not k.startswith("_")]
    if not selections:
        raise RuleValidationError(rid, "detection must contain at least one selection")

    mitre = rule.get("mitre")
    if mitre is None:
        raise RuleValidationError(rid, "Missing required field: mitre")

    if "tactic" not in mitre:
        raise RuleValidationError(rid, "mitre must contain 'tactic' field")

    if "technique" not in mitre:
        raise RuleValidationError(rid, "mitre must contain 'technique' field")


def parse_condition(condition_str: str) -> tuple[str, list[str], str | None]:
    condition_str = condition_str.strip()

    or_match = re.match(r"1 of ([\w*]+)", condition_str)
    if or_match:
        return ("or", [], or_match.group(1))

    all_match = re.match(r"all of ([\w*]+)", condition_str)
    if all_match:
        return ("and", [], all_match.group(1))

    if " or " in condition_str:
        parts = [p.strip() for p in condition_str.split(" or ")]
        return ("or", parts, None)

    if " and not " in condition_str:
        parts = condition_str.split(" and not ")
        return ("and_not", [p.strip() for p in parts], None)

    return ("single", [condition_str], None)


def get_selection_names(detection: dict) -> list[str]:
    return [k for k in detection if k != "condition" and not k.startswith("_")]
