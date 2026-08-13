"""Threat intelligence abstraction layer.

A `ThreatIntelProvider` turns an IOC into a normalized reputation verdict.
Providers are tried in order; the first provider with an opinion wins.
Enrichment results are cached (see services/cache.py) so repeat lookups never
hit a provider again.

Local and Mock providers ship by default. MISP, OpenCTI and external
reputation APIs are optional extension interfaces: they are only added to the
provider chain when configured, and calling an unconfigured one raises
NotImplementedError (which the service swallows and moves on).
"""

from abc import ABC, abstractmethod
from typing import Optional

from pydantic import BaseModel

from app.config import get_settings
from app.engines.ioc_extractor import is_private_ip
from app.services.cache import EnrichmentCache, cache_key


class ThreatIntelResult(BaseModel):
    source: str
    is_malicious: Optional[bool] = None
    confidence: Optional[float] = None
    severity: Optional[str] = None
    malware_family: Optional[str] = None
    threat_actor: Optional[str] = None
    tags: list[str] = []
    description: Optional[str] = None
    category: Optional[str] = None


class ThreatIntelReport(BaseModel):
    ioc_type: str
    value: str
    verdicts: list[ThreatIntelResult] = []
    is_malicious: bool = False
    malicious_count: int = 0
    total_count: int = 0


class ThreatIntelProvider(ABC):
    name: str = "provider"

    @abstractmethod
    async def enrich(self, ioc_type: str, value: str) -> ThreatIntelResult | None:
        """Return a normalized verdict, or None if this provider has no opinion."""


def url_host(value: str) -> str:
    value = value.strip().lower()
    if value.startswith(("http://", "https://")):
        value = value.split("://", 1)[1]
    return value.split("/")[0].split("?")[0].split(":")[0]


class LocalThreatIntelProvider(ThreatIntelProvider):
    """Deterministic local rules; no network. Prevents internal addresses
    from ever being flagged malicious."""

    name = "local"

    async def enrich(self, ioc_type: str, value: str) -> ThreatIntelResult | None:
        if ioc_type == "IP" and is_private_ip(value):
            return ThreatIntelResult(
                source=self.name,
                is_malicious=False,
                confidence=0.9,
                severity="low",
                tags=["internal"],
                description="Private/internal address; not flagged as malicious",
                category="local-rule",
            )
        return None


class MockThreatIntelProvider(ThreatIntelProvider):
    """Canned deterministic feed - stands in for an external TI service in
    demos and tests. Nothing here is random, so results are reproducible."""

    name = "mock"

    KNOWN_MALICIOUS_DOMAINS = {
        "evil.com", "malware.net", "attacker.com", "c2panel.net",
        "stealer.biz", "payloadserver.xyz", "ransomware.top",
    }
    KNOWN_MALICIOUS_IPS = {
        "185.220.101.42", "91.121.89.115", "45.33.32.156", "51.75.144.145",
        "194.26.29.122", "103.245.38.123", "198.51.100.1", "203.0.113.5",
    }
    MALICIOUS_TLDS = (".xyz", ".top", ".tk", ".cc", ".biz", ".info")

    def _verdict(self, value: str, *, category: str) -> ThreatIntelResult:
        return ThreatIntelResult(
            source=self.name,
            is_malicious=True,
            confidence=0.9,
            severity="high",
            malware_family="mockware",
            threat_actor="mock-apt",
            tags=["mock-feed", category],
            description=f"Canned mock intelligence flags {value} as malicious",
            category=category,
        )

    async def enrich(self, ioc_type: str, value: str) -> ThreatIntelResult | None:
        value_lower = value.lower()
        if ioc_type == "IP":
            if value_lower in self.KNOWN_MALICIOUS_IPS:
                return self._verdict(value, category="ip-reputation")
            if is_private_ip(value_lower):
                return None
        elif ioc_type in ("DOMAIN", "URL"):
            host = url_host(value) if ioc_type == "URL" else value_lower
            if host in self.KNOWN_MALICIOUS_DOMAINS or host.endswith(self.MALICIOUS_TLDS):
                return self._verdict(host, category="domain-reputation")
        elif ioc_type == "EMAIL":
            domain = value_lower.split("@")[-1]
            if domain in self.KNOWN_MALICIOUS_DOMAINS or domain.endswith(self.MALICIOUS_TLDS):
                return self._verdict(domain, category="email-reputation")
        return ThreatIntelResult(
            source=self.name,
            is_malicious=False,
            confidence=0.6,
            severity="low",
            tags=["mock-feed"],
            description="No known malicious reputation in mock feed",
            category="mock-feed",
        )


class MISPProvider(ThreatIntelProvider):
    """Extension point for MISP. Optional - wire up and inject when configured."""

    name = "misp"

    async def enrich(self, ioc_type: str, value: str) -> ThreatIntelResult | None:
        raise NotImplementedError("MISP provider is not configured")


class OpenCTIProvider(ThreatIntelProvider):
    """Extension point for OpenCTI. Optional - wire up and inject when configured."""

    name = "opencti"

    async def enrich(self, ioc_type: str, value: str) -> ThreatIntelResult | None:
        raise NotImplementedError("OpenCTI provider is not configured")


class ExternalReputationProvider(ThreatIntelProvider):
    """Extension point for external reputation APIs. Optional - configure to enable."""

    name = "external"

    async def enrich(self, ioc_type: str, value: str) -> ThreatIntelResult | None:
        raise NotImplementedError("External reputation provider is not configured")


def build_default_providers() -> list[ThreatIntelProvider]:
    providers: list[ThreatIntelProvider] = [LocalThreatIntelProvider(), MockThreatIntelProvider()]
    if get_settings().THREAT_INTEL_EXTERNAL:
        providers.append(ExternalReputationProvider())
    return providers


class ThreatIntelService:
    def __init__(
        self,
        providers: list[ThreatIntelProvider] | None = None,
        cache: EnrichmentCache | None = None,
    ):
        self.providers = providers if providers is not None else build_default_providers()
        self.cache = cache or EnrichmentCache()

    async def enrich(self, ioc_type: str, value: str) -> ThreatIntelResult | None:
        key = cache_key(ioc_type, value)
        cached = await self.cache.get(key)
        if cached is not None:
            return ThreatIntelResult(**cached)

        result: ThreatIntelResult | None = None
        for provider in self.providers:
            try:
                result = await provider.enrich(ioc_type, value)
            except Exception:
                continue
            if result is not None:
                break

        if result is not None:
            await self.cache.set(key, result.model_dump())
        return result

    async def analyze(self, ioc_type: str, value: str) -> ThreatIntelReport:
        """Return every provider's independent verdict, not just the first
        winner — the VirusTotal / AbuseIPDB 'detections' view."""
        verdicts: list[ThreatIntelResult] = []
        for provider in self.providers:
            try:
                result = await provider.enrich(ioc_type, value)
            except Exception:
                continue
            if result is not None:
                result = result.model_copy(update={"source": provider.name})
                verdicts.append(result)
        malicious = [v for v in verdicts if v.is_malicious]
        return ThreatIntelReport(
            ioc_type=ioc_type,
            value=value,
            verdicts=verdicts,
            is_malicious=len(malicious) > 0,
            malicious_count=len(malicious),
            total_count=len(verdicts),
        )
