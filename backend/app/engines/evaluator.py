import re
from fnmatch import fnmatch


def evaluate(event_dict: dict, rule: dict) -> bool:
    detection = rule.get("detection", {})
    condition_str = detection.get("condition", "selection")

    selections = {
        k: v for k, v in detection.items() if k != "condition" and not k.startswith("_")
    }

    from app.engines.rule_parser import parse_condition

    ctype, parts, pattern = parse_condition(condition_str)

    if ctype == "single":
        name = parts[0]
        sel = selections.get(name, {})
        return evaluate_selection(event_dict, sel)

    if ctype == "or":
        if pattern:
            matches = [
                name
                for name, sel in selections.items()
                if fnmatch(name, pattern) and evaluate_selection(event_dict, sel)
            ]
            return len(matches) >= 1
        selected = [s for p in parts if (s := selections.get(p)) is not None]
        return any(evaluate_selection(event_dict, s) for s in selected)

    if ctype == "and_not":
        pos_name, neg_name = parts[0], parts[1] if len(parts) > 1 else None
        pos_sel = selections.get(pos_name, {})
        neg_sel = selections.get(neg_name, {}) if neg_name else {}
        pos_match = evaluate_selection(event_dict, pos_sel)
        neg_match = evaluate_selection(event_dict, neg_sel) if neg_sel else False
        return pos_match and not neg_match

    if all(  # ponytail: covers 'all of pattern*'; upgrade when more condition syntax needed
        name
        for name, sel in selections.items()
        if fnmatch(name, pattern or "*") and evaluate_selection(event_dict, sel)
    ):
        return True

    return False


def evaluate_selection(event: dict, selection: dict) -> bool:
    for field, expected in selection.items():
        modifier = None
        field_name = field

        if isinstance(field, str) and "|" in field:
            field_name, modifier = field.split("|", 1)

        actual = resolve_field(event, field_name)

        if not match_value(actual, expected, modifier):
            return False

    return True


def resolve_field(event: dict, field: str):
    parts = field.split(".")
    value = event
    for part in parts:
        if isinstance(value, dict):
            value = value.get(part)
        else:
            return None
    return value


def match_value(actual, expected, modifier=None):
    if modifier:
        items = expected if isinstance(expected, list) else [expected]
        if modifier == "contains":
            if actual is None:
                return False
            a = str(actual).lower()
            return all(str(e).lower() in a for e in items)

        if modifier == "startswith":
            if actual is None:
                return False
            a = str(actual).lower()
            return all(a.startswith(str(e).lower()) for e in items)

        if modifier == "endswith":
            if actual is None:
                return False
            a = str(actual).lower()
            return all(a.endswith(str(e).lower()) for e in items)

        if modifier == "regex":
            if actual is None:
                return False
            return all(bool(re.search(str(e), str(actual))) for e in items)

        if modifier == "not_equals":
            if actual is None:
                return True
            return str(actual).lower() != str(expected).lower()

    if isinstance(expected, list):
        if actual is None:
            return False
        return any(str(actual).lower() == str(e).lower() for e in expected)

    if expected is None:
        return actual is None

    if isinstance(actual, str):
        return actual.lower() == expected.lower()

    return actual == expected
