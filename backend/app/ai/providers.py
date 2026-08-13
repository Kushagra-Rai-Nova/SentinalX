"""AI provider abstraction.

`AIProvider` is a thin text-completion boundary. Providers are wired through
`build_provider()`, which reads AI_PROVIDER / AI_API_KEY / AI_MODEL and always
returns a usable provider: when no live model is configured it returns the
`DeterministicFallbackProvider`, which represents "no LLM" — the service then
generates evidence-grounded analysis locally (services/ai_investigation.py).

No API key is required for application startup: an unconfigured OpenAI key is
only a problem at call time, and the service treats that as "AI unavailable"
and falls back deterministically.

Only httpx is used for the OpenAI-compatible chat completions endpoints; no
provider SDK is required.
"""

from abc import ABC, abstractmethod

import httpx

from app.config import get_settings


class AIProviderError(Exception):
    """Raised when an AI provider cannot produce a completion."""


class AIProvider(ABC):
    name = "provider"
    model = ""
    deterministic = False

    @abstractmethod
    async def complete(self, system: str, user: str) -> str:
        """Return the raw completion text, or raise AIProviderError."""


class DeterministicFallbackProvider(AIProvider):
    """Represents "no live model". The service generates analysis locally."""

    name = "deterministic"
    model = "sentinelx-rules-v1"
    deterministic = True

    async def complete(self, system: str, user: str) -> str:
        raise AIProviderError(
            "deterministic provider has no model to call; "
            "the service generates evidence-grounded analysis locally"
        )


class _OpenAICompatProvider(AIProvider):
    """Shared chat-completions client for OpenAI-compatible endpoints."""

    def __init__(
        self,
        name: str,
        model: str,
        *,
        base_url: str,
        api_key: str,
        timeout: float = 30.0,
        client: httpx.AsyncClient | None = None,
    ):
        self.name = name
        self.model = model
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._client = client or httpx.AsyncClient(timeout=timeout)

    async def complete(self, system: str, user: str) -> str:
        if not self._api_key:
            raise AIProviderError(f"{self.name}: no API key configured")
        try:
            resp = await self._client.post(
                f"{self._base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self._api_key}"},
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "temperature": 0,
                    "response_format": {"type": "json_object"},
                },
            )
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as e:
            raise AIProviderError(f"{self.name}: request failed: {e}")
        except ValueError as e:
            raise AIProviderError(f"{self.name}: invalid response body: {e}")
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as e:
            raise AIProviderError(f"{self.name}: unexpected response shape: {e}")


class OpenAICompatibleProvider(_OpenAICompatProvider):
    def __init__(
        self,
        model: str,
        *,
        base_url: str = "https://api.openai.com/v1",
        api_key: str = "",
        **kwargs,
    ):
        super().__init__("openai", model, base_url=base_url, api_key=api_key, **kwargs)


class OllamaCompatibleProvider(_OpenAICompatProvider):
    """Local Ollama: OpenAI-compatible endpoint, no key required."""

    def __init__(
        self,
        model: str,
        *,
        base_url: str = "http://localhost:11434/v1",
        **kwargs,
    ):
        super().__init__(
            "ollama", model, base_url=base_url, api_key="ollama", **kwargs
        )


def build_provider(settings=None) -> AIProvider:
    s = settings or get_settings()
    provider_name = (s.AI_PROVIDER or "deterministic").strip().lower()
    model = s.AI_MODEL or ""
    if provider_name == "openai":
        return OpenAICompatibleProvider(model or "gpt-4o-mini", api_key=s.AI_API_KEY or "")
    if provider_name == "ollama":
        return OllamaCompatibleProvider(model or "qwen2.5:7b")
    return DeterministicFallbackProvider()
