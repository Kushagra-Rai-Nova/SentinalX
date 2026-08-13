"""IOC extraction engine.

Pure functions - no DB access. Extracts typed indicators of compromise
(IP, DOMAIN, URL, hash, EMAIL, FILE) from raw security events and free text.
Private/internal IPs are extracted but never pre-judged malicious; that
decision belongs to the enrichment pipeline.
"""

import ipaddress
import json
import re
from dataclasses import dataclass

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+")
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE
)
EMAIL_RE = re.compile(
    r"\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", re.IGNORECASE
)
HASH_MD5_RE = re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE)
HASH_SHA1_RE = re.compile(r"\b[a-f0-9]{40}\b", re.IGNORECASE)
HASH_SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE)
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>]+")
UNIX_PATH_RE = re.compile(r"(?:/[^\s/\"'<>]+){2,}")

# ponytail: only extension-filtered files are surfaced as FILE IOCs so common
# benign processes (powershell.exe, svchost.exe, ...) don't flood the table.
# Add a process allow-list if legitimate executables must be tracked too.
SUSPICIOUS_FILE_EXTS = {
    ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py",
    ".sh", ".bin", ".dmp", ".scr", ".tmp", ".jse", ".vbe",
}


@dataclass
class IocCandidate:
    type: str
    value: str
    confidence: float


def is_private_ip(ip: str) -> bool:
    """True for loopback, link-local, multicast, and RFC1918/ULA addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast


def _valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def _strip_url(value: str) -> str:
    return value.rstrip(".,;:'\"<>)]")


def _extract_files(text: str, structured: tuple = ()) -> list[IocCandidate]:
    paths = set()
    for m in WIN_PATH_RE.findall(text):
        paths.add(m)
    for m in UNIX_PATH_RE.findall(text):
        paths.add(m)
    for value in structured:
        if "/" in value or "\\" in value:
            paths.add(value)
    results = []
    for path in paths:
        name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if any(name.endswith(ext) for ext in SUSPICIOUS_FILE_EXTS):
            results.append(IocCandidate("FILE", name, 0.5))
    return results


def extract_iocs_from_text(text: str, structured: tuple = ()) -> list[IocCandidate]:
    """Extract all IOC candidates from a text blob (URLs, domains, IPs, hashes, emails, files)."""
    seen: set[tuple[str, str]] = set()
    results: list[IocCandidate] = []

    def add(cand: IocCandidate) -> None:
        key = (cand.type, cand.value)
        if key not in seen:
            seen.add(key)
            results.append(cand)

    text = text or ""

    for m in IP_RE.findall(text):
        if _valid_ip(m):
            add(IocCandidate("IP", m, 0.5))

    for m in EMAIL_RE.findall(text):
        add(IocCandidate("EMAIL", m.lower(), 0.4))

    for m in URL_RE.findall(text):
        url = _strip_url(m)
        add(IocCandidate("URL", url, 0.6))

    for m in HASH_MD5_RE.findall(text):
        add(IocCandidate("HASH_MD5", m.lower(), 0.7))
    for m in HASH_SHA1_RE.findall(text):
        add(IocCandidate("HASH_SHA1", m.lower(), 0.7))
    for m in HASH_SHA256_RE.findall(text):
        add(IocCandidate("HASH_SHA256", m.lower(), 0.7))

    for m in DOMAIN_RE.findall(text):
        domain = m.lower()
        if not _valid_ip(domain):
            add(IocCandidate("DOMAIN", domain, 0.5))

    for cand in _extract_files(text, structured):
        add(cand)

    return results


def extract_event_iocs(event) -> list[IocCandidate]:
    """Extract IOC candidates from a SecurityEvent (structured fields + raw event JSON)."""
    texts: list[str] = []
    structured: list[str] = []
    for attr in (
        "url", "domain", "source_ip", "destination_ip", "file_hash",
        "process_name", "parent_process", "process_command_line",
    ):
        value = getattr(event, attr, None)
        if value:
            texts.append(str(value))
            structured.append(str(value))

    raw = getattr(event, "raw_event", None)
    if raw:
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            parsed = raw
        if isinstance(parsed, dict):
            for value in parsed.values():
                if isinstance(value, str) and value.strip():
                    texts.append(value)
        elif isinstance(parsed, str):
            texts.append(parsed)

    return extract_iocs_from_text("\n".join(texts), tuple(structured))
