"""Safe threat-hunt query parser.

Parses analyst query strings such as::

    event_type = "process_creation" AND process_name contains "powershell"
    source_ip = "10.10.10.20" OR source_ip = "192.168.1.5"
    source_port > 1024
    timestamp >= "2026-01-01T00:00:00Z"

into an AST. The AST is only ever translated into structured Elasticsearch DSL
or SQLAlchemy expressions — raw analyst input is never executed as a query
string against the datastore.
"""

from dataclasses import dataclass
from datetime import datetime

MAX_QUERY_LENGTH = 2000
MAX_CONDITIONS = 50
MAX_DEPTH = 8

# Analyst-facing field registry. Values map to SecurityEvent column names;
# FIELD_ALIASES lets analysts use shorter/nicer names for the same column.
FIELD_TYPES = {
    "timestamp": "datetime",
    "event_type": "string",
    "source": "string",
    "hostname": "string",
    "username": "string",
    "source_ip": "string",
    "destination_ip": "string",
    "source_port": "integer",
    "destination_port": "integer",
    "process_name": "string",
    "process_command_line": "string",
    "parent_process": "string",
    "file_hash": "string",
    "domain": "string",
    "url": "string",
    "action": "string",
    "status": "string",
    "severity": "string",
    "is_simulated": "boolean",
}

FIELD_ALIASES = {
    "host": "hostname",
    "user": "username",
    "process": "process_name",
    "command": "process_command_line",
    "command_line": "process_command_line",
}

_OP_SYMBOLS = {"=": "eq", "!=": "neq", ">": "gt", "<": "lt", ">=": "gte", "<=": "lte"}
_OP_WORDS = {"contains", "starts_with", "ends_with"}

_OPS_BY_TYPE = {
    "string": {"eq", "neq", "contains", "starts_with", "ends_with"},
    "integer": {"eq", "neq", "gt", "lt", "gte", "lte"},
    "datetime": {"eq", "neq", "gt", "lt", "gte", "lte"},
    "boolean": {"eq", "neq"},
}

# ES maps these as `ip` type, which cannot run wildcard queries; the
# `.keyword` sub-field (see elasticsearch.py index mapping) is used instead.
_IP_FIELDS = {"source_ip", "destination_ip"}


class HuntQueryError(ValueError):
    """Raised for any query that fails to parse or validate."""


@dataclass
class Condition:
    field: str
    op: str
    value: str
    value_typed: object = None


@dataclass
class And:
    children: list


@dataclass
class Or:
    children: list


@dataclass
class Not:
    child: object


def tokenize(query: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(query)
    while i < n:
        c = query[i]
        if c.isspace():
            i += 1
            continue
        if c in "()":
            tokens.append(("lparen" if c == "(" else "rparen", c))
            i += 1
            continue
        if c in "'\"":
            quote = c
            j, buf = i + 1, []
            while j < n and query[j] != quote:
                if query[j] == "\\" and j + 1 < n:
                    buf.append(query[j + 1])
                    j += 2
                    continue
                buf.append(query[j])
                j += 1
            if j >= n:
                raise HuntQueryError(f"unterminated string starting at position {i}")
            tokens.append(("string", "".join(buf)))
            i = j + 1
            continue
        if c == "=":
            tokens.append(("op", "="))
            i += 1
            continue
        if c == "!":
            if i + 1 < n and query[i + 1] == "=":
                tokens.append(("op", "!="))
                i += 2
                continue
            raise HuntQueryError(f"unexpected character '!' at position {i}")
        if c in "<>":
            if i + 1 < n and query[i + 1] == "=":
                tokens.append(("op", c + "="))
                i += 2
                continue
            tokens.append(("op", c))
            i += 1
            continue
        j = i
        while j < n and not query[j].isspace() and query[j] not in "()=!<>'\"":
            j += 1
        word = query[i:j]
        if not word:
            raise HuntQueryError(f"unexpected character {query[i]!r} at position {i}")
        tokens.append(("word", word))
        i = j
    return tokens


def _parse_datetime(value: str) -> datetime:
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(text)


def _type_value(field: str, value: str):
    ftype = FIELD_TYPES[field]
    if ftype == "integer":
        try:
            return int(value)
        except ValueError:
            raise HuntQueryError(f"field {field!r} expects an integer value, got {value!r}")
    if ftype == "boolean":
        low = value.lower()
        if low in ("true", "false"):
            return low == "true"
        raise HuntQueryError(f"field {field!r} expects true or false, got {value!r}")
    if ftype == "datetime":
        try:
            return _parse_datetime(value)
        except ValueError:
            raise HuntQueryError(f"field {field!r} expects an ISO datetime, got {value!r}")
    if value == "":
        raise HuntQueryError(f"empty value for field {field!r}")
    return value


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]):
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> tuple[str | None, str | None]:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return (None, None)

    def next(self) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> object:
        if not self.tokens:
            raise HuntQueryError("empty query")
        node = self.parse_or(0)
        if self.pos != len(self.tokens):
            raise HuntQueryError(f"unexpected token {self.tokens[self.pos][1]!r}")
        return node

    def parse_or(self, depth: int) -> object:
        node = self.parse_and(depth)
        while True:
            ttype, tval = self.peek()
            if ttype == "word" and tval.upper() == "OR":
                self.next()
                right = self.parse_and(depth)
                node = Or([*node.children, right]) if isinstance(node, Or) else Or([node, right])
            else:
                return node

    def parse_and(self, depth: int) -> object:
        node = self.parse_not(depth)
        while True:
            ttype, tval = self.peek()
            if ttype == "word" and tval.upper() == "AND":
                self.next()
                right = self.parse_not(depth)
                node = And([*node.children, right]) if isinstance(node, And) else And([node, right])
            else:
                return node

    def parse_not(self, depth: int) -> object:
        ttype, tval = self.peek()
        if ttype == "word" and tval.upper() == "NOT":
            self.next()
            return Not(self.parse_not(depth))
        return self.parse_primary(depth)

    def parse_primary(self, depth: int) -> object:
        if depth > MAX_DEPTH:
            raise HuntQueryError(f"query nesting exceeds depth limit of {MAX_DEPTH}")
        ttype, _ = self.peek()
        if ttype == "lparen":
            self.next()
            node = self.parse_or(depth + 1)
            if self.peek()[0] != "rparen":
                raise HuntQueryError("expected ')'")
            self.next()
            return node
        return self.parse_condition()

    def parse_condition(self) -> Condition:
        ttype, tval = self.peek()
        if ttype != "word":
            raise HuntQueryError("expected a field name")
        if tval.upper() in ("AND", "OR", "NOT"):
            raise HuntQueryError(f"expected a field name, got keyword {tval!r}")
        self.next()
        raw_field = tval.lower()
        field = FIELD_ALIASES.get(raw_field, raw_field)
        if field not in FIELD_TYPES:
            valid = ", ".join(sorted(set(FIELD_ALIASES) | set(FIELD_TYPES)))
            raise HuntQueryError(f"unknown field {tval!r}; valid fields: {valid}")

        ttype, tval = self.peek()
        if ttype == "op":
            op = _OP_SYMBOLS[tval]
            self.next()
        elif ttype == "word" and tval.lower() in _OP_WORDS:
            op = tval.lower()
            self.next()
        else:
            raise HuntQueryError(f"expected an operator after field {raw_field!r}")

        ftype = FIELD_TYPES[field]
        if op not in _OPS_BY_TYPE[ftype]:
            raise HuntQueryError(f"operator {op!r} not supported for field {raw_field!r}")

        ttype, tval = self.peek()
        if ttype not in ("word", "string"):
            raise HuntQueryError(f"expected a value for field {raw_field!r}")
        if ttype == "word" and tval.upper() in ("AND", "OR", "NOT"):
            raise HuntQueryError(f"expected a value for field {raw_field!r}")
        self.next()

        return Condition(field=field, op=op, value=tval, value_typed=_type_value(field, tval))


def _count_conditions(node: object) -> int:
    if isinstance(node, Condition):
        return 1
    if isinstance(node, (And, Or)):
        return sum(_count_conditions(c) for c in node.children)
    if isinstance(node, Not):
        return _count_conditions(node.child)
    return 0


def parse_query(query: str) -> object:
    if not isinstance(query, str):
        raise HuntQueryError("query must be a string")
    query = query.strip()
    if not query:
        raise HuntQueryError("empty query")
    if len(query) > MAX_QUERY_LENGTH:
        raise HuntQueryError(f"query exceeds maximum length of {MAX_QUERY_LENGTH} characters")
    ast = _Parser(tokenize(query)).parse()
    if _count_conditions(ast) > MAX_CONDITIONS:
        raise HuntQueryError(f"query too complex: more than {MAX_CONDITIONS} conditions")
    return ast


def _escape_wildcard(value: str) -> str:
    return value.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def _es_field(field: str, wildcard: bool = False) -> str:
    if wildcard and field in _IP_FIELDS:
        return f"{field}.keyword"
    return field


def _es_condition(cond: Condition) -> dict:
    field = _es_field(cond.field, cond.op in ("contains", "starts_with", "ends_with"))
    if FIELD_TYPES[cond.field] == "string":
        if cond.op == "eq":
            return {"term": {field: cond.value}}
        if cond.op == "neq":
            return {"bool": {"must_not": [{"term": {field: cond.value}}]}}
        value = _escape_wildcard(cond.value)
        if cond.op == "contains":
            return {"wildcard": {field: {"value": f"*{value}*"}}}
        if cond.op == "starts_with":
            return {"wildcard": {field: {"value": f"{value}*"}}}
        if cond.op == "ends_with":
            return {"wildcard": {field: {"value": f"*{value}"}}}

    v = cond.value_typed
    if isinstance(v, datetime):
        v = v.isoformat()
    if cond.op in ("gt", "lt", "gte", "lte"):
        return {"range": {field: {cond.op: v}}}
    if cond.op == "eq":
        return {"term": {field: v}}
    if cond.op == "neq":
        return {"bool": {"must_not": [{"term": {field: v}}]}}
    raise HuntQueryError(f"operator {cond.op!r} not supported for field {cond.field!r}")


def ast_to_es_dsl(node: object) -> dict:
    """Translate an AST into a structured Elasticsearch bool query.

    This is the only path from user input to Elasticsearch: a DSL body built
    from whitelisted fields and typed values, never a raw query string.
    """
    if isinstance(node, And):
        return {"bool": {"filter": [ast_to_es_dsl(c) for c in node.children]}}
    if isinstance(node, Or):
        return {
            "bool": {
                "should": [ast_to_es_dsl(c) for c in node.children],
                "minimum_should_match": 1,
            }
        }
    if isinstance(node, Not):
        return {"bool": {"must_not": [ast_to_es_dsl(node.child)]}}
    return _es_condition(node)


# --------------------------------------------------------------------------
# Query -> detection conversion (for "create detection from query").
# The detection engine's evaluator supports eq/!=/contains/startswith/endswith
# modifiers but no ranges or NOT, so those clauses are rejected explicitly.
# --------------------------------------------------------------------------

_DETECTION_MODIFIERS = {
    "neq": "not_equals",
    "contains": "contains",
    "starts_with": "startswith",
    "ends_with": "endswith",
}
_DETECTION_OPS = {"eq", "neq", "contains", "starts_with", "ends_with"}


def _selection_entry(cond: Condition) -> tuple[str, str]:
    if cond.op not in _DETECTION_OPS:
        raise HuntQueryError(
            f"cannot convert operator {cond.op!r} on field "
            f"{cond.field!r} into a detection selection"
        )
    if cond.op == "eq":
        return cond.field, cond.value
    return f"{cond.field}|{_DETECTION_MODIFIERS[cond.op]}", cond.value


def _selections_from_ast(node: object) -> tuple[dict, str]:
    if isinstance(node, Condition):
        return {"selection": dict([_selection_entry(node)])}, "selection"
    if isinstance(node, And):
        if not all(isinstance(c, Condition) for c in node.children):
            raise HuntQueryError(
                "nested AND of boolean sub-expressions is not supported "
                "for detection conversion"
            )
        merged = {}
        for c in node.children:
            key, value = _selection_entry(c)
            merged[key] = value
        return {"selection": merged}, "selection"
    if isinstance(node, Or):
        selections = {}
        for i, child in enumerate(node.children):
            if not isinstance(child, Condition):
                raise HuntQueryError(
                    "OR of boolean sub-expressions is not supported "
                    "for detection conversion"
                )
            key, value = _selection_entry(child)
            selections["sel" if i == 0 else f"sel_{i}"] = {key: value}
        return selections, "1 of sel*"
    raise HuntQueryError("NOT clauses cannot be converted into a detection selection")


def query_to_detection(
    ast: object,
    *,
    rule_id: str,
    title: str,
    severity: str = "medium",
    status: str = "experimental",
    category: str | None = None,
    mitre_tactic: str | None = None,
    mitre_techniques: list[str] | None = None,
) -> dict:
    """Build a detection rule dict (Sigma-style) from a hunt query AST."""
    selections, condition = _selections_from_ast(ast)
    rule = {
        "id": rule_id,
        "title": title,
        "status": status,
        "severity": severity,
        "author": "SentinelX Hunt",
        "logsource": {"category": category} if category else {},
        "detection": {**selections, "condition": condition},
    }
    if mitre_tactic and mitre_techniques:
        rule["mitre"] = {"tactic": mitre_tactic, "technique": mitre_techniques}
    return rule


def _self_check() -> None:
    ast = parse_query('event_type = "process_creation" AND process_name contains "powershell"')
    assert isinstance(ast, And) and len(ast.children) == 2
    assert ast.children[0].field == "event_type" and ast.children[0].op == "eq"

    ast = parse_query('process_name contains powershell OR command contains "EncodedCommand"')
    assert isinstance(ast, Or)
    assert ast.children[1].field == "process_command_line"

    ast = parse_query('host = "SRV-1" AND source_port > 1024 AND is_simulated = true')
    assert ast.children[0].field == "hostname"
    assert ast.children[1].value_typed == 1024 and ast.children[1].op == "gt"
    assert ast.children[2].value_typed is True

    ast = parse_query('NOT process_name contains "notepad"')
    assert isinstance(ast, Not)

    ast = parse_query('(event_type = "a" OR event_type = "b") AND severity = "high"')
    assert isinstance(ast, And) and isinstance(ast.children[0], Or)

    dsl = ast_to_es_dsl(parse_query('source_ip contains "10.10." AND process_name = "x"'))
    assert dsl["bool"]["filter"][0]["wildcard"]["source_ip.keyword"]
    assert dsl["bool"]["filter"][1]["term"]["process_name"] == "x"

    for bad in (
        "",
        "process_name",
        "bogus_field = 1",
        "source_port contains 5",
        "severity > 5",
        "source_port = not_a_number",
        "is_simulated = maybe",
        'process_name = "',
        "event_type = AND",
        "(process_name = \"x\"",
    ):
        try:
            parse_query(bad)
        except HuntQueryError:
            pass
        else:
            raise AssertionError(f"expected HuntQueryError for: {bad!r}")

    rule = query_to_detection(
        parse_query('process_name contains "powershell" AND command contains "EncodedCommand"'),
        rule_id="HUNT-TEST", title="Hunt", severity="high", category="execution",
        mitre_tactic="TA0002", mitre_techniques=["T1059.001"],
    )
    assert rule["detection"]["selection"]["process_name|contains"] == "powershell"
    assert rule["detection"]["condition"] == "selection"
    assert rule["mitre"]["technique"] == ["T1059.001"]

    try:
        query_to_detection(parse_query("source_port > 1024"), rule_id="x", title="x")
    except HuntQueryError:
        pass
    else:
        raise AssertionError("expected HuntQueryError converting range condition")

    print("hunt_parser self-check OK")


if __name__ == "__main__":
    _self_check()
